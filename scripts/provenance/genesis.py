#!/usr/bin/env python3
"""Write the genesis record and the decision records (operator-run).

Usage:
    genesis.py --baseline COMMIT --review-report F --plan F --key F
        (--statement TEXT | --statement-file F)
        [--recording-commit REV] [--decisions-path docs/specs/DECISIONS.md]
        [--git-repo .] [--signer-id operator] [--out-dir provenance/records]

Shapes: provenance/DESIGN.md sections 3.1 and 3.2.

- Genesis: human/decide by operator; inputs tree:<baseline> (the hash of the
  baseline's tree manifest), review-report:<date>, program-plan; content
  the JCS bytes of {"baseline_commit", "statement"}.
- Decisions: one record per D1..D18 table row and one per paragraph of the
  Amendments section of DECISIONS.md as it is at --recording-commit;
  inputs the genesis record, DECISIONS.md@<recording commit>, and for an
  amendment the decision records it refines (the Dn it names). Decision
  records are retroactive (x-hcpl-retroactive, source git+board).

The review report and the plan are bound by hash only. The key is read
from --key (the operator passes the path); it is never printed, nor is its
path, and nothing is read from the environment. Idempotent.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Sequence
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import release_chain as rc  # noqa: E402
from hornet_cpl import pel  # noqa: E402
from hornet_cpl.types import Context, InputRef, RefType  # noqa: E402

_ROW = re.compile(r"^\|\s*\*\*(D([1-9]|1[0-8]))\*\*\s*\|")
_DREF = re.compile(r"\bD([1-9]|1[0-8])\b")


def parse_decisions(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """The D1..D18 table rows and the Amendments paragraphs of DECISIONS.md.

    Returns ``([(decision id, row text)], [amendment paragraph text])``: a
    row from its leading | to its trailing | without line terminator, and a
    paragraph as its lines joined by LF without a trailing LF.
    """
    rows: list[tuple[str, str]] = []
    amendments: list[str] = []
    in_amendments = False
    paragraph: list[str] = []
    for raw in text.split("\n"):
        line = raw.removesuffix("\r")
        if line.startswith("#"):
            if paragraph:
                amendments.append("\n".join(paragraph))
                paragraph = []
            in_amendments = line.strip().lower() == "## amendments"
            continue
        match = _ROW.match(line)
        if match and not in_amendments:
            rows.append((match.group(1), line.rstrip()))
            continue
        if in_amendments:
            if line.strip():
                paragraph.append(line)
            elif paragraph:
                amendments.append("\n".join(paragraph))
                paragraph = []
    if paragraph:
        amendments.append("\n".join(paragraph))
    return rows, amendments


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--baseline", required=True, help="the baseline commit")
    p.add_argument("--review-report", required=True, help="the review report file")
    p.add_argument("--review-date", default="2026-09-21", help="date in review-report:<date>")
    p.add_argument("--plan", required=True, help="the program plan file")
    statement = p.add_mutually_exclusive_group(required=True)
    statement.add_argument("--statement")
    statement.add_argument("--statement-file")
    p.add_argument("--recording-commit", default="HEAD")
    p.add_argument("--decisions-path", default="docs/specs/DECISIONS.md")
    p.add_argument("--git-repo", default=".")
    p.add_argument("--key", required=True, help="operator private key file (mode 0600)")
    p.add_argument("--signer-id", default="operator")
    p.add_argument("--out-dir", default="provenance/records")
    return p


def _read(path: str, what: str) -> bytes:
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError:
        raise rc.ChainError(f"cannot read the {what} file {path}") from None


def main(argv: Sequence[str] | None = None) -> int:
    return rc.run_main(_main, argv)


def _main(argv: Sequence[str] | None) -> int:
    args = _parser().parse_args(argv)
    repo = args.git_repo
    baseline = rc.resolve_commit(repo, args.baseline)
    recording = rc.resolve_commit(repo, args.recording_commit)
    if args.statement_file:
        statement = _read(args.statement_file, "statement").decode("utf-8")
    else:
        statement = args.statement
    if not statement:
        raise rc.ChainError("the genesis statement is empty")
    review = _read(args.review_report, "review report")
    plan = _read(args.plan, "plan")
    decisions_bytes = rc.git_file_bytes(repo, recording, args.decisions_path)
    rows, amendments = parse_decisions(decisions_bytes.decode("utf-8"))
    if not rows:
        raise rc.ChainError(f"no D1..D18 rows found in {args.decisions_path} at {recording}")

    store = rc.RecordDir(args.out_dir)
    signer = rc.load_signer(args.key, args.signer_id)
    manifester = rc.TreeManifester(repo)

    # Genesis (3.1).
    genesis_rec = rc.build_record(
        step="genesis",
        key="genesis",
        producer_type="human",
        producer_id="operator",
        producer_version="genesis-script@v1",
        operation="decide",
        description="Genesis statement grounding the release chain in the baseline commit",
        content=pel.canonicalize({"baseline_commit": baseline, "statement": statement}),
        inputs=[
            InputRef(
                ref_type=RefType.ARTIFACT,
                ref_id=f"tree:{baseline}",
                hash=pel.content_hash(manifester.manifest(baseline)),
            ),
            rc.document_ref(f"review-report:{args.review_date}", review),
            rc.document_ref("program-plan", plan),
        ],
        context=Context(planning_docs=("program-plan",)),
    )
    genesis_out = rc.emit(store, signer, genesis_rec)
    rc.report(genesis_out, "genesis")
    genesis = genesis_out.record

    # Decisions (3.2), retroactive (section 8).
    doc_ref = rc.document_ref(
        f"{os.path.basename(args.decisions_path)}@{recording}", decisions_bytes
    )
    recorded_at = rc.utc_now()
    when = rc.commit_time(repo, recording)
    by_id: dict[str, dict[str, Any]] = {}
    for decision_id, row in rows:
        record = rc.build_record(
            step="decision",
            key=decision_id,
            producer_type="human",
            producer_id="operator",
            producer_version="decisions-log@v1",
            operation="decide",
            description=f"Operator decision {decision_id} as recorded in DECISIONS.md",
            content=row.encode("utf-8"),
            inputs=[rc.ref_to(genesis), doc_ref],
            timestamp_utc=when,
            retroactive=True,
            recorded_at=recorded_at,
        )
        out = rc.emit(store, signer, record)
        rc.report(out, "decision")
        by_id[decision_id] = out.record
    for number, paragraph in enumerate(amendments, start=1):
        refined = list(dict.fromkeys(f"D{m.group(1)}" for m in _DREF.finditer(paragraph)))
        inputs = [rc.ref_to(genesis), doc_ref]
        inputs += [rc.ref_to(by_id[d]) for d in refined if d in by_id]
        record = rc.build_record(
            step="decision",
            key=f"amendment-{number}",
            producer_type="human",
            producer_id="operator",
            producer_version="decisions-log@v1",
            operation="decide",
            description=f"Amendment {number} of DECISIONS.md",
            content=paragraph.encode("utf-8"),
            inputs=inputs,
            timestamp_utc=when,
            retroactive=True,
            recorded_at=recorded_at,
        )
        rc.report(rc.emit(store, signer, record), "decision")
    return 0


if __name__ == "__main__":
    sys.exit(main())
