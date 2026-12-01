#!/usr/bin/env python3
"""Emit the run, card-work, review and verify records of one card.

Usage:
    emit_card_record.py CARD_KEY --board-json F --key F
        [--git-repo .] [--signer-id harness] [--out-dir provenance/records]
        [--run-payload F] [--review-report F]
        [--verify-report F --verify-tool NAME@VERSION] [--retroactive]

Record shapes are those of provenance/DESIGN.md sections 3.3 to 3.5; the
work record's content is the patch bytes of the card's squash merge
(section 4). Running it again with the same inputs creates no new record.
The private key is read from --key and is never printed (nor is its path).
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import release_chain as rc  # noqa: E402
from hornet_cpl.types import Context  # noqa: E402


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("card_key")
    p.add_argument("--board-json", required=True, help="card metadata JSON")
    p.add_argument("--git-repo", default=".")
    p.add_argument("--key", required=True, help="private key file (mode 0600)")
    p.add_argument("--signer-id", default="harness")
    p.add_argument("--out-dir", default="provenance/records")
    p.add_argument("--run-payload", help="the build orchestrator's result payload bytes")
    p.add_argument("--review-report", help="the review report bytes")
    p.add_argument("--verify-report", help="the JUnit XML report bytes")
    p.add_argument("--verify-tool", help="test tool as NAME@VERSION, e.g. pytest@8.3.4")
    p.add_argument(
        "--retroactive",
        action="store_true",
        help="record past work (x-hcpl-retroactive; sign with the operator key)",
    )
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
    if args.verify_report and not args.verify_tool:
        raise rc.ChainError("--verify-report needs --verify-tool NAME@VERSION")
    if args.verify_tool and "@" not in args.verify_tool:
        raise rc.ChainError("--verify-tool must be NAME@VERSION")
    if args.retroactive and args.signer_id != "operator":
        rc.warn("retroactive records are signed by the operator key (DESIGN.md section 8)")

    card = rc.load_card(args.board_json, args.card_key)
    key = args.card_key
    repo = args.git_repo
    merge = rc.resolve_commit(repo, rc.meta_str(card, "merge_commit") or "")
    model = rc.meta_str(card, "model")
    model_version = rc.meta_str(card, "model_version")
    run_id = rc.meta_str(card, "graph_run_id", required=False)
    decisions: Any = (card.get("metadata") or {}).get("decisions", [])
    after: Any = card.get("after", [])
    if not isinstance(decisions, list) or not all(isinstance(d, str) for d in decisions):
        raise rc.ChainError("metadata.decisions must be a list of decision identifiers")
    if not isinstance(after, list) or not all(isinstance(a, str) for a in after):
        raise rc.ChainError("after must be a list of card keys")

    ask = rc.ask_bytes(card)
    ask_ref = rc.document_ref(f"ask:{key}", ask)
    store = rc.RecordDir(args.out_dir)
    signer = rc.load_signer(args.key, args.signer_id)
    manifester = rc.TreeManifester(repo)
    retro = bool(args.retroactive)
    recorded_at = rc.utc_now() if retro else None
    when = rc.commit_time(repo, merge) if retro else None
    common: dict[str, Any] = {
        "retroactive": retro,
        "recorded_at": recorded_at,
        "timestamp_utc": when,
    }

    # Run (3.3): one per build graph run.
    if args.run_payload:
        payload = _read(args.run_payload, "run payload")
        description = f"One build graph run of card {key}"
        if not run_id:
            description += "; the run's request identifier was not preserved"
        run_rec = rc.build_record(
            step="run",
            key=key,
            producer_type="orchestrator",
            producer_id="build-orchestrator",
            producer_version=rc.meta_str(card, "orchestrator_version", required=False)
            or "build-orchestrator@v1",
            operation="route",
            description=description,
            content=payload,
            inputs=[ask_ref],
            context=rc.provider_context(run_id),
            **common,
        )
        run_out = rc.emit(store, signer, run_rec)
        rc.report(run_out, "run")
        run = run_out.record
    else:
        runs = store.find("run", key)
        if run_id:
            runs = [
                r
                for r in runs
                if any(
                    p.get("request_id") == run_id
                    for p in (r.get("context") or {}).get("provider_refs", [])
                )
            ]
        if not runs:
            raise rc.ChainError(f"no run record for {key}; pass --run-payload")
        run = runs[-1]

    # Card work (3.4).
    inputs = [ask_ref, rc.ref_to(run)]
    inputs += [rc.ref_to(store.one("decision", d)) for d in decisions]
    inputs += [rc.ref_to(store.one("work", a)) for a in after]
    parent = rc.first_parent(repo, merge)
    inputs.append(rc.ref_to(rc.base_record(store, manifester, repo, parent)))
    operation = rc.meta_str(card, "operation", required=False) or (
        "generate" if rc.only_adds(repo, merge) else "edit"
    )
    work_rec = rc.build_record(
        step="work",
        key=key,
        producer_type="agent",
        producer_id=f"build-agent:{model}",
        producer_version=f"{model}@{model_version}",
        operation=operation,
        description=f"Card work of {key}: the patch bytes of the squash merge",
        content=rc.patch_bytes(repo, merge),
        inputs=inputs,
        context=Context(models_used=(f"{model}@{model_version}",)),
        **common,
    )
    work_out = rc.emit(store, signer, work_rec)
    rc.report(work_out, "work")
    work = work_out.record

    # Review (3.5).
    if args.review_report:
        review_model = rc.meta_str(card, "review_model")
        review_version = rc.meta_str(card, "review_model_version")
        review_rec = rc.build_record(
            step="review",
            key=key,
            producer_type="agent",
            producer_id=f"review-agent:{review_model}",
            producer_version=f"{review_model}@{review_version}",
            operation="review",
            description=f"Review of the {key} card work",
            content=_read(args.review_report, "review report"),
            inputs=[rc.ref_to(work), rc.ref_to(run)],
            context=Context(models_used=(f"{review_model}@{review_version}",)),
            **common,
        )
        rc.report(rc.emit(store, signer, review_rec), "review")

    # Verify (3.5).
    if args.verify_report:
        tool = args.verify_tool.split("@", 1)[0]
        verify_rec = rc.build_record(
            step="verify",
            key=key,
            producer_type="tool",
            producer_id=tool,
            producer_version=args.verify_tool,
            operation="verify",
            description=f"Test run of the {key} card work (JUnit XML report)",
            content=_read(args.verify_report, "verify report"),
            inputs=[rc.ref_to(work)],
            context=Context(tools_invoked=(args.verify_tool,)),
            **common,
        )
        rc.report(rc.emit(store, signer, verify_rec), "verify")
    return 0


if __name__ == "__main__":
    sys.exit(main())
