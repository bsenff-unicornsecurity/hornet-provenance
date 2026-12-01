#!/usr/bin/env python3
"""
HORNET CPL tamper campaign: mutate a real bundle every way we can think of.

The campaign runs the multi-agent demo (stubbed model) to get a real, signed
five-record bundle with its key file and artifact, checks that the untouched
bundle verifies, and then applies one mutation at a time and runs
``verify_bundle`` on the result, always with the artifact bytes (the
relying party SHOULD supply them, SECURITY-CONSIDERATIONS section 12):

- every field of every record: removed, flipped, set to null, and every
  object given an extra member; array members removed; arrays reordered
- the records list: every record dropped, every record duplicated, every
  permutation of the five records
- the graph: parents swapped (with and without re-hashing and re-signing),
  ancestors dropped, orphans added (signed by a trusted and by an untrusted key)
- the subject and the artifact: subject hash swapped, artifact substituted,
  truncation to an intermediate record
- the keys: every record re-signed with an untrusted key, the bundle carrying
  the attacker's key in ``keys``, parents re-signed with the other trusted key

Every mutation is expected to be DETECTED (``valid = false``) except a short,
explicit list that the specification documents as accepted by design:

- member reordering and re-serialization: not a change (JCS, PEL 2.1)
- ``subject.name``: informational only (CPL 5.1, SECURITY-CONSIDERATIONS 12)
- a well-formed ``timestamp_token``: outside the signing input (SECURITY-CONSIDERATIONS 8)
- truncation without the artifact bytes (SECURITY-CONSIDERATIONS 12)
- re-signing by another trusted key under its own ``signer_id``
  (SECURITY-CONSIDERATIONS 13): caught only by the relying party's
  attribution check (the ``key_id`` of each record in the report), which the
  campaign runs and reports as "policy"

Usage::

    python demos/tamper/campaign.py [--results PATH] [--full] [--no-write]

Exit status: 0 when every mutation behaved as expected; 1 when a mutation
that must be detected was ACCEPTED (a critical finding); 3 when a
documented by-design mutation was unexpectedly rejected (the table is out of
date).
"""

from __future__ import annotations

import argparse
import copy
import importlib.util
import itertools
import json
import platform
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator

HERE = Path(__file__).resolve().parent
PIPELINE_PATH = HERE.parent / "multi-agent" / "pipeline.py"


def _load_pipeline() -> Any:
    """Import demos/multi-agent/pipeline.py (its directory name is not a package)."""
    name = "hcpl_demo_pipeline"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, PIPELINE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


pipeline = _load_pipeline()

from hornet_cpl import pel  # noqa: E402
from hornet_cpl.chain import MemoryRecordStore, collect, verify_bundle  # noqa: E402
from hornet_cpl.signing import sign_record  # noqa: E402

DETECT = "detect"
BY_DESIGN = "by-design"

STEP_NAMES = ["retrieve", "generate", "summarize", "review", "approve"]


@dataclass
class Mutation:
    """One mutation: the mutated bundle and artifact, and what must happen."""

    category: str
    name: str
    bundle: Any
    artifact: bytes | None
    expect: str = DETECT
    reference: str = ""
    # For re-signing attacks: {record index: expected signer_id}; the
    # relying party's attribution check (SECURITY-CONSIDERATIONS 13).
    expected_signers: dict[int, str] | None = None
    # A different verifier key file (default: the demo's, signer_ids pinned).
    trust: bytes | None = None


@dataclass
class Outcome:
    mutation: Mutation
    valid: bool
    error_code: str | None
    error_path: str | None
    policy: str = ""

    @property
    def ok(self) -> bool:
        if self.mutation.expect == DETECT:
            return not self.valid
        return self.valid


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------


def _walk(value: Any, path: tuple[Any, ...] = ()) -> Iterator[tuple[tuple[Any, ...], Any]]:
    """Yield (path, value) for every node below the root, depth first, in order."""
    if isinstance(value, dict):
        for key, child in value.items():
            yield path + (key,), child
            yield from _walk(child, path + (key,))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield path + (index,), child
            yield from _walk(child, path + (index,))


def _ptr(path: tuple[Any, ...]) -> str:
    return "".join("/" + str(token).replace("~", "~0").replace("/", "~1") for token in path)


def _get(root: Any, path: tuple[Any, ...]) -> Any:
    for token in path:
        root = root[token]
    return root


_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")


def _flip_str(text: str) -> str:
    """Change one character, keeping the character class (hex stays hex, b64 stays b64).

    The result always differs from *text*. (An earlier version mapped an
    upper-case ``B`` to itself, so a signature value or key id with ``B`` at
    the flipped position was not mutated at all and the unchanged record was
    reported as an accepted mutation, intermittently, since the demo keys are
    fresh on every run.)
    """
    if not text:
        return "x"
    if _RFC3339.match(text):
        # Flip the last digit of the year: the result is still a valid
        # timestamp, so the outcome does not depend on the time of day the
        # demo runs (the middle character is in the hour, and "09" -> "0a"
        # would turn a hash or signature failure into invalid_timestamp).
        repl = str((int(text[3]) + 1) % 10)
        return text[:3] + repl + text[4:]
    index = len(text) // 2 if len(text) > 8 else 0
    ch = text[index]
    if ch in "0123456789abcdef":
        repl = "0123456789abcdef"[("0123456789abcdef".index(ch) + 1) % 16]
    elif ch.isupper():
        repl = "B" if ch != "B" else "C"
    elif ch.isalpha():
        repl = "b" if ch != "b" else "c"
    elif ch.isdigit():
        repl = str((int(ch) + 1) % 10)
    else:
        repl = "x" if ch != "x" else "y"
    flipped = text[:index] + repl + text[index + 1 :]
    if flipped == text:  # pragma: no cover - guarded by the cases above
        raise AssertionError(f"_flip_str left {text!r} unchanged")
    return flipped


def _flip(value: Any) -> Any:
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, float):
        return value + 0.5
    if isinstance(value, str):
        return _flip_str(value)
    if value is None:
        return "x"
    raise TypeError(type(value))


def _resign(record: dict[str, Any], signer: Any, signer_id: str | None = None) -> dict[str, Any]:
    """Recompute the record hash and sign with *signer*'s key (optionally as another id)."""
    return sign_record(
        record,
        signer._private_key_b64url,  # the demo's own throwaway key
        signer_id or signer.signer_id,
    )


def _relink(records: list[dict[str, Any]], index: int) -> None:
    """Point every cpl_record ref to records[index] at its current record_hash."""
    target = records[index]
    for record in records:
        for ref in record["input_refs"]:
            if ref["ref_type"] == "cpl_record" and ref["ref_id"] == target["record_id"]:
                ref["hash"] = target["integrity"]["record_hash"]


# ---------------------------------------------------------------------------
# The mutations.
# ---------------------------------------------------------------------------


def field_mutations(bundle: dict[str, Any], artifact: bytes) -> Iterator[Mutation]:
    """Remove, flip, null and extend every field of every record."""
    for index, record in enumerate(bundle["records"]):
        step = f"{index}:{STEP_NAMES[index]}"
        for path, value in list(_walk(record)):
            where = f"records[{step}]{_ptr(path)}"
            # remove the member / array element
            mutated = copy.deepcopy(bundle)
            parent = _get(mutated["records"][index], path[:-1])
            del parent[path[-1]]
            yield Mutation("field: remove", where, mutated, artifact)
            if isinstance(value, (dict, list)):
                if isinstance(value, list) and len(value) >= 2:
                    mutated = copy.deepcopy(bundle)
                    _get(mutated["records"][index], path).reverse()
                    yield Mutation("field: reorder array", where, mutated, artifact)
                if isinstance(value, dict):
                    mutated = copy.deepcopy(bundle)
                    _get(mutated["records"][index], path)["x-attacker-note"] = "injected"
                    yield Mutation("field: add member", where, mutated, artifact)
                    mutated = copy.deepcopy(bundle)
                    target = _get(mutated["records"][index], path)
                    items = list(target.items())
                    target.clear()
                    target.update(reversed(items))
                    yield Mutation(
                        "equivalent: reorder members",
                        where,
                        mutated,
                        artifact,
                        BY_DESIGN,
                        "member order is not significant; JCS canonicalizes it (PEL 2.1)",
                    )
                mutated = copy.deepcopy(bundle)
                parent = _get(mutated["records"][index], path[:-1])
                parent[path[-1]] = type(value)()
                yield Mutation("field: empty container", where, mutated, artifact)
            else:
                mutated = copy.deepcopy(bundle)
                parent = _get(mutated["records"][index], path[:-1])
                parent[path[-1]] = _flip(value)
                yield Mutation("field: flip value", where, mutated, artifact)
            if value is not None:
                mutated = copy.deepcopy(bundle)
                parent = _get(mutated["records"][index], path[:-1])
                parent[path[-1]] = None
                yield Mutation("field: set null", where, mutated, artifact)
        # an unknown top-level member
        mutated = copy.deepcopy(bundle)
        mutated["records"][index]["x-attacker-note"] = "injected"
        yield Mutation("field: add member", f"records[{step}]", mutated, artifact)
        # timestamp tokens are outside the signing input
        mutated = copy.deepcopy(bundle)
        mutated["records"][index]["integrity"]["signature"]["timestamp_token"] = "A" * 64
        yield Mutation(
            "by-design: bogus timestamp_token",
            f"records[{step}]/integrity/signature/timestamp_token (well-formed)",
            mutated,
            artifact,
            BY_DESIGN,
            "the token is excluded from record_hash and the signing input; its presence "
            "never changes valid (SECURITY-CONSIDERATIONS 8, PEL 7.5)",
        )
        mutated = copy.deepcopy(bundle)
        mutated["records"][index]["integrity"]["signature"]["timestamp_token"] = "not base64!"
        yield Mutation(
            "field: malformed timestamp_token",
            f"records[{step}]/integrity/signature/timestamp_token",
            mutated,
            artifact,
        )


def structural_mutations(run: Any) -> Iterator[Mutation]:
    """Drop, duplicate, reorder and add records; swap parents; substitute the subject."""
    bundle, artifact = run.bundle, run.artifact
    records = bundle["records"]
    size = len(records)
    pipeline_signer = run.signers[pipeline.PIPELINE_SIGNER_ID]

    for index in range(size):
        mutated = copy.deepcopy(bundle)
        del mutated["records"][index]
        yield Mutation(
            "records: drop", f"drop records[{index}:{STEP_NAMES[index]}]", mutated, artifact
        )
    for index in range(size):
        mutated = copy.deepcopy(bundle)
        mutated["records"].insert(index + 1, copy.deepcopy(records[index]))
        yield Mutation(
            "records: duplicate",
            f"duplicate records[{index}:{STEP_NAMES[index]}]",
            mutated,
            artifact,
        )
    for perm in itertools.permutations(range(size)):
        if list(perm) == list(range(size)):
            continue
        mutated = copy.deepcopy(bundle)
        mutated["records"] = [copy.deepcopy(records[i]) for i in perm]
        yield Mutation(
            "records: reorder", "order " + "".join(str(i) for i in perm), mutated, artifact
        )
    mutated = copy.deepcopy(bundle)
    mutated["records"] = []
    yield Mutation("records: empty", "records = []", mutated, artifact)

    # Orphans: a real, validly signed record that is not an ancestor.
    orphan_run = pipeline.run_pipeline()
    trusted_orphan = copy.deepcopy(orphan_run.bundle["records"][0])
    trusted_orphan = _resign(trusted_orphan, pipeline_signer)
    for position, label in ((0, "first"), (size - 1, "before terminal"), (size, "last")):
        mutated = copy.deepcopy(bundle)
        mutated["records"].insert(position, copy.deepcopy(trusted_orphan))
        yield Mutation(
            "graph: add orphan", f"trusted-signed orphan inserted {label}", mutated, artifact
        )
    untrusted = pipeline.make_signer(pipeline.PIPELINE_SIGNER_ID)
    mutated = copy.deepcopy(bundle)
    mutated["records"].insert(0, _resign(copy.deepcopy(trusted_orphan), untrusted))
    yield Mutation("graph: add orphan", "untrusted-signed orphan inserted first", mutated, artifact)

    # Swap parents of the review record (index 3): generate -> retrieve.
    def swapped() -> dict[str, Any]:
        mutated = copy.deepcopy(bundle)
        ref = next(
            r for r in mutated["records"][3]["input_refs"] if r["ref_id"] == records[1]["record_id"]
        )
        ref["ref_id"] = records[0]["record_id"]
        ref["hash"] = records[0]["integrity"]["record_hash"]
        return mutated

    yield Mutation(
        "graph: swap parent", "review's parent generate->retrieve, no re-sign", swapped(), artifact
    )
    mutated = swapped()
    mutated["records"][3] = _resign(mutated["records"][3], untrusted)
    yield Mutation(
        "graph: swap parent",
        "review's parent swapped, review re-signed with an untrusted key",
        mutated,
        artifact,
    )
    mutated = swapped()
    mutated["records"][3] = _resign(mutated["records"][3], pipeline_signer)
    yield Mutation(
        "graph: swap parent",
        "review's parent swapped, review re-signed by the pipeline key (insider)",
        mutated,
        artifact,
    )
    mutated = swapped()
    mutated["records"][3] = _resign(mutated["records"][3], pipeline_signer)
    _relink(mutated["records"], 3)
    mutated["records"][4] = _resign(
        mutated["records"][4], pipeline_signer, pipeline.APPROVER_SIGNER_ID
    )
    yield Mutation(
        "graph: swap parent",
        "... and the approval relinked + re-signed by the pipeline key AS demo-approver",
        mutated,
        artifact,
    )
    mutated = swapped()
    mutated["records"][3] = _resign(mutated["records"][3], pipeline_signer)
    _relink(mutated["records"], 3)
    mutated["records"][4] = _resign(mutated["records"][4], pipeline_signer)
    yield Mutation(
        "graph: swap parent",
        "... and the approval relinked + re-signed by the pipeline key as itself",
        mutated,
        artifact,
        BY_DESIGN,
        "a trusted key can sign anything (SECURITY-CONSIDERATIONS 4, 13); attribution "
        "must come from each record's key_id/signer_id",
        expected_signers={4: pipeline.APPROVER_SIGNER_ID},
    )
    # A dropped ancestor with its reference rewritten away (and re-signed by an outsider).
    mutated = copy.deepcopy(bundle)
    del mutated["records"][0]
    mutated["records"][0]["input_refs"] = [
        r for r in mutated["records"][0]["input_refs"] if r["ref_type"] != "cpl_record"
    ]
    mutated["records"][0] = _resign(mutated["records"][0], untrusted)
    yield Mutation(
        "graph: drop ancestor",
        "drop retrieve, strip generate's ref, re-sign generate with an untrusted key",
        mutated,
        artifact,
    )

    # Subject and artifact.
    mutated = copy.deepcopy(bundle)
    mutated["subject"]["content_hash"] = _flip_str(mutated["subject"]["content_hash"])
    yield Mutation("subject", "subject.content_hash flipped", mutated, artifact)
    mutated = copy.deepcopy(bundle)
    mutated["subject"]["content_hash"] = records[1]["integrity"]["content_hash"]
    yield Mutation(
        "subject",
        "subject.content_hash + artifact swapped to the draft (generate output)",
        mutated,
        run.steps[1].content.encode("utf-8"),
    )
    mutated = copy.deepcopy(bundle)
    mutated["subject"]["name"] = "something-else.txt"
    yield Mutation(
        "subject",
        "subject.name changed",
        mutated,
        artifact,
        BY_DESIGN,
        "subject.name is informational only and never affects verification (CPL 5.1)",
    )
    for label, other in (
        ("different text", b"The outage was caused by a DNS failure."),
        ("one byte changed", artifact[:-1] + bytes([artifact[-1] ^ 1])),
        ("trailing newline", artifact + b"\n"),
        ("empty", b""),
    ):
        yield Mutation("artifact: substitute", label, copy.deepcopy(bundle), other)

    # Truncation: a valid bundle for an intermediate record, presented as final.
    store = MemoryRecordStore()
    for record in records:
        store.put(record)
    truncated = collect(records[3]["record_id"], store, pipeline.SUBJECT_NAME)
    yield Mutation("truncation", "bundle for the review record, with artifact", truncated, artifact)
    yield Mutation(
        "truncation",
        "bundle for the review record, WITHOUT artifact",
        copy.deepcopy(truncated),
        None,
        BY_DESIGN,
        "truncation verifies without the artifact bytes (SECURITY-CONSIDERATIONS 12); "
        "relying parties SHOULD supply the artifact",
    )

    # Bundle envelope.
    mutated = copy.deepcopy(bundle)
    mutated["bundle_version"] = "0.3"
    yield Mutation("envelope", "bundle_version 0.2 -> 0.3", mutated, artifact)
    mutated = copy.deepcopy(bundle)
    mutated["x-attacker-note"] = "injected"
    yield Mutation("envelope", "unknown top-level member", mutated, artifact)
    mutated = copy.deepcopy(bundle)
    del mutated["subject"]
    yield Mutation("envelope", "subject removed", mutated, artifact)


def key_mutations(run: Any) -> Iterator[Mutation]:
    """Re-sign with untrusted keys; re-sign parents with the other trusted key."""
    bundle, artifact = run.bundle, run.artifact
    records = bundle["records"]
    pipeline_signer = run.signers[pipeline.PIPELINE_SIGNER_ID]
    approver = run.signers[pipeline.APPROVER_SIGNER_ID]
    for index, record in enumerate(records):
        own_id = record["integrity"]["signature"]["signer_id"]
        attacker = pipeline.make_signer(own_id)
        mutated = copy.deepcopy(bundle)
        mutated["records"][index] = _resign(mutated["records"][index], attacker)
        yield Mutation(
            "keys: untrusted re-sign",
            f"records[{index}:{STEP_NAMES[index]}] re-signed with an untrusted key",
            mutated,
            artifact,
        )
    # The attacker ships its own key inside the bundle and re-signs everything.
    attacker = pipeline.make_signer(pipeline.PIPELINE_SIGNER_ID)
    mutated = copy.deepcopy(bundle)
    mutated["records"] = [_resign(r, attacker) for r in mutated["records"]]
    mutated["keys"] = [
        {
            "key_id": attacker.key_id,
            "algorithm": "ed25519",
            "public_key": attacker.public_key_b64url,
            "signer_id": pipeline.PIPELINE_SIGNER_ID,
        }
    ]
    yield Mutation(
        "keys: untrusted re-sign",
        "every record re-signed by the attacker, attacker key in bundle.keys",
        mutated,
        artifact,
    )
    # Re-sign a record with the OTHER trusted key. With signer_ids pinned in
    # the key file, claiming the original signer_id is signer_mismatch; the
    # same key file WITHOUT signer_id pins accepts it (by design, which is why
    # SECURITY-CONSIDERATIONS 13 says to pin signer_id).
    unpinned = pel.canonicalize(
        [{k: v for k, v in entry.items() if k != "signer_id"} for entry in json.loads(run.key_file)]
    )
    for index, record in enumerate(records):
        own_id = record["integrity"]["signature"]["signer_id"]
        other = approver if own_id == pipeline.PIPELINE_SIGNER_ID else pipeline_signer
        mutated = copy.deepcopy(bundle)
        mutated["records"][index] = _resign(mutated["records"][index], other, own_id)
        yield Mutation(
            "keys: other trusted key",
            f"records[{index}:{STEP_NAMES[index]}] re-signed by {other.signer_id}'s key "
            f"claiming {own_id}",
            mutated,
            artifact,
        )
        yield Mutation(
            "keys: other trusted key, unpinned",
            f"records[{index}:{STEP_NAMES[index]}] re-signed by {other.signer_id}'s key "
            f"claiming {own_id}; key file WITHOUT signer_id pins",
            copy.deepcopy(mutated),
            artifact,
            BY_DESIGN,
            "without a signer_id pin any trusted key may sign as any signer_id (PEL 5.1, "
            "SECURITY-CONSIDERATIONS 13); pin signer_id, or attribute by key_id",
            expected_signers={index: own_id},
            trust=unpinned,
        )
        mutated = copy.deepcopy(bundle)
        mutated["records"][index] = _resign(mutated["records"][index], other)
        yield Mutation(
            "keys: other trusted key",
            f"records[{index}:{STEP_NAMES[index]}] re-signed by {other.signer_id} as itself",
            mutated,
            artifact,
            BY_DESIGN,
            "record_hash excludes the signature, so any pinned key can re-sign a parent "
            "(SECURITY-CONSIDERATIONS 13); detected only by key/signer_id attribution",
            expected_signers={index: own_id},
        )


# ---------------------------------------------------------------------------
# Running and reporting.
# ---------------------------------------------------------------------------


def _policy(report: Any, expected: dict[int, str] | None, key_ids: dict[str, str]) -> str:
    """The relying party's attribution check of SECURITY-CONSIDERATIONS 13."""
    if not expected or not report.valid:
        return ""
    for index, signer_id in expected.items():
        got = report.records[index]["key_id"]
        if got != key_ids[signer_id]:
            actual = next((s for s, k in key_ids.items() if k == got), got)
            return f"caught: /records/{index} signed by {actual}, expected {signer_id}"
    return "NOT caught by attribution check"


def run_campaign(run: Any | None = None) -> tuple[Any, list[Outcome]]:
    run = run or pipeline.run_pipeline()
    baseline = verify_bundle(run.bundle, run.key_file, artifact=run.artifact)
    if not baseline.valid:
        raise RuntimeError(f"the untouched bundle does not verify: {baseline.error_code}")
    key_ids = {signer_id: signer.key_id for signer_id, signer in run.signers.items()}
    generators: list[Callable[[], Iterator[Mutation]]] = [
        lambda: field_mutations(run.bundle, run.artifact),
        lambda: structural_mutations(run),
        lambda: key_mutations(run),
    ]
    outcomes = []
    for generate in generators:
        for mutation in generate():
            trust = run.key_file if mutation.trust is None else mutation.trust
            report = verify_bundle(mutation.bundle, trust, artifact=mutation.artifact)
            outcomes.append(
                Outcome(
                    mutation,
                    report.valid,
                    report.error_code,
                    report.error_path,
                    _policy(report, mutation.expected_signers, key_ids),
                )
            )
    # Re-serialization is not a change: the bundle as other JSON text.
    text = json.dumps(run.bundle, indent=3, sort_keys=True)
    report = verify_bundle(text, run.key_file, artifact=run.artifact)
    outcomes.append(
        Outcome(
            Mutation(
                "equivalent: re-serialize",
                "bundle re-serialized (indent, sorted keys)",
                text,
                run.artifact,
                BY_DESIGN,
                "whitespace and member order are not significant (PEL 2.1)",
            ),
            report.valid,
            report.error_code,
            report.error_path,
        )
    )
    return run, outcomes


def summarize(outcomes: list[Outcome]) -> dict[str, Any]:
    detect = [o for o in outcomes if o.mutation.expect == DETECT]
    design = [o for o in outcomes if o.mutation.expect == BY_DESIGN]
    return {
        "total": len(outcomes),
        "must_detect": len(detect),
        "detected": sum(1 for o in detect if not o.valid),
        # A by-design acceptance that the attribution check does not catch
        # either counts as a miss.
        "missed": [o for o in detect if o.valid]
        + [o for o in design if o.policy.startswith("NOT caught")],
        "by_design": len(design),
        "by_design_mismatch": [o for o in design if not o.valid],
    }


def _grouped(outcomes: list[Outcome]) -> list[tuple[str, int, int, str]]:
    groups: dict[str, list[Outcome]] = {}
    for outcome in outcomes:
        groups.setdefault(outcome.mutation.category, []).append(outcome)
    rows = []
    for category, items in groups.items():
        codes: dict[str, int] = {}
        for item in items:
            key = item.error_code or "(accepted)"
            codes[key] = codes.get(key, 0) + 1
        detected = sum(1 for item in items if not item.valid)
        code_text = ", ".join(f"{c} x{n}" for c, n in sorted(codes.items(), key=lambda kv: -kv[1]))
        rows.append((category, len(items), detected, code_text))
    return rows


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def machine_info() -> str:
    """The interpreter and platform line (stdout only; not in RESULTS.md)."""
    return f"Python {platform.python_version()}, {platform.system()} {platform.machine()}"


def render_markdown(outcomes: list[Outcome]) -> str:
    """The RESULTS.md text; deterministic (no machine or time information)."""
    stats = summarize(outcomes)
    lines = [
        "# Tamper campaign results",
        "",
        "Generated by `python demos/tamper/campaign.py` (HCPL-05-5, evidence for claim K1 in",
        "[docs/CLAIMS.md](../../docs/CLAIMS.md)). Do not edit by hand; re-run the campaign.",
        "",
        "The subject is the five-record bundle of the multi-agent demo (retrieve, generate,",
        "summarize, review, human approve), signed with two throwaway keys (`demo-pipeline`,",
        "`demo-approver`) that the verifier's key file pins with their `signer_id`. Each",
        "mutation is verified with `verify_bundle` and the artifact bytes. The file is",
        "deterministic: the same code gives the same bytes on every machine (the machine",
        "information is printed to stdout only).",
        "",
        f"- mutations run: **{stats['total']}**",
        f"- mutations that must be detected: **{stats['must_detect']}**, detected: "
        f"**{stats['detected']}** "
        f"({100.0 * stats['detected'] / max(stats['must_detect'], 1):.1f}%)",
        f"- documented as accepted by design: **{stats['by_design']}** "
        f"(unexpectedly rejected: {len(stats['by_design_mismatch'])})",
        "",
        "## Accepted by design",
        "",
        "These are the only mutations `verify_bundle` accepts, each documented in the",
        "specification. Where the relying party's attribution check of",
        "SECURITY-CONSIDERATIONS section 13 applies (compare each record's `key_id` with the",
        'key expected for that step), its result is in the "policy" column.',
        "",
        "| Mutation | Target | Result | Policy | Why it is accepted |",
        "|---|---|---|---|---|",
    ]
    seen: set[tuple[str, str]] = set()
    for o in outcomes:
        if o.mutation.expect != BY_DESIGN:
            continue
        key = (o.mutation.category, o.mutation.reference)
        target = o.mutation.name
        if key in seen and o.mutation.category.startswith("equivalent: reorder"):
            continue
        seen.add(key)
        if o.mutation.category.startswith("equivalent: reorder"):
            target = "every object of every record (one row per object below)"
        result = "accepted" if o.valid else f"REJECTED ({o.error_code})"
        lines.append(
            f"| {_cell(o.mutation.category)} | {_cell(target)} | {result} | "
            f"{_cell(o.policy or '-')} | {_cell(o.mutation.reference)} |"
        )
    lines += [
        "",
        "## Summary by mutation class",
        "",
        "| Class | Mutations | Rejected | Error codes |",
        "|---|---|---|---|",
    ]
    for category, count, detected, codes in _grouped(outcomes):
        lines.append(f"| {_cell(category)} | {count} | {detected} | {_cell(codes)} |")
    lines += [
        "",
        "## Every mutation",
        "",
        "| # | Class | Mutation | Expected | valid | error_code | error_path |",
        "|---|---|---|---|---|---|---|",
    ]
    for number, o in enumerate(outcomes, start=1):
        lines.append(
            f"| {number} | {_cell(o.mutation.category)} | {_cell(o.mutation.name)} | "
            f"{o.mutation.expect} | {str(o.valid).lower()} | {o.error_code or '-'} | "
            f"{_cell(o.error_path or '-')} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HORNET CPL tamper campaign")
    parser.add_argument("--results", default=str(HERE / "RESULTS.md"), help="markdown output")
    parser.add_argument("--no-write", action="store_true", help="do not write RESULTS.md")
    parser.add_argument("--full", action="store_true", help="print every mutation")
    args = parser.parse_args(argv)

    _run, outcomes = run_campaign()
    stats = summarize(outcomes)
    print("HORNET CPL tamper campaign over the multi-agent demo bundle")
    # Machine information goes to stdout only, never into RESULTS.md, so
    # the committed results stay identical across machines.
    print(f"  {machine_info()}\n")
    print(f"  {'mutation class':<36} {'n':>5} {'rejected':>9}  error codes")
    for category, count, detected, codes in _grouped(outcomes):
        print(f"  {category:<36} {count:>5} {detected:>9}  {codes}")
    if args.full:
        print(f"\n  {'#':>4}  {'mutation':<90} error_code")
        for number, o in enumerate(outcomes, start=1):
            label = f"[{o.mutation.category}] {o.mutation.name}"
            print(f"  {number:>4}  {label[:90]:<90} {o.error_code or 'ACCEPTED'}")
    print("\n  accepted by design (documented in the spec):")
    for o in outcomes:
        if o.mutation.expect == BY_DESIGN and not o.mutation.category.startswith(
            "equivalent: reorder"
        ):
            policy = f" -> {o.policy}" if o.policy else ""
            print(f"    - {o.mutation.name}{policy}")
    pct = 100.0 * stats["detected"] / max(stats["must_detect"], 1)
    print(
        f"\n  {stats['total']} mutations; {stats['detected']}/{stats['must_detect']} that must be "
        f"detected were detected ({pct:.1f}%); {stats['by_design']} accepted by design"
    )
    if not args.no_write:
        Path(args.results).write_text(render_markdown(outcomes), encoding="utf-8")
        print(f"  table written to {args.results}")
    if stats["missed"]:
        print("\nCRITICAL: mutations that must be detected were ACCEPTED:")
        for o in stats["missed"]:
            print(f"  - [{o.mutation.category}] {o.mutation.name}")
        return 1
    if stats["by_design_mismatch"]:
        print("\nby-design mutations were rejected (update the campaign's expectations):")
        for o in stats["by_design_mismatch"]:
            print(f"  - [{o.mutation.category}] {o.mutation.name}: {o.error_code}")
        return 3
    print("RESULT: 100% of the mutations that must be detected were detected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
