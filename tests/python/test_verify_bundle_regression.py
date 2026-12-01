"""Regression test: verify_bundle reports are unchanged for 200 fuzzed bundles.

``verify_bundle`` reuses canonical bytes per record (the limit check, the
record hash, the signing input). That optimisation must not change any
report. The expected reports in ``data/verify_bundle_reports.json`` were
generated with the implementation before the optimisation (run this file as
a script to regenerate them, which must only ever be done on purpose).

The bundles are a pure function of a fixed seed: a small signed chain,
then zero to three mutations (tampering, re-signing, reordering, odd JSON
values, astral and escaped member names, limits, bytes or parsed input).
Each report is compared by the SHA-256 of its JCS serialization, with the
code and path stored alongside for readable failures.
"""

from __future__ import annotations

import copy
import json
import random
import sys
import uuid
from pathlib import Path
from typing import Any, Callable

import pytest

pytest.importorskip("cryptography")

from hornet_cpl import chain, pel, signing  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "verify_bundle_reports.json"
COUNT = 200
MASTER_SEED = 20260922

SEED = signing.b64url_encode(
    bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
)
OTHER_SEED = signing.b64url_encode(bytes.fromhex("01" * 32))
SIGNER_ID = "example-signer"
SIGNED_AT = "2026-01-19T10:30:00.250Z"
KEY_FILE = pel.canonicalize(
    [
        {
            "key_id": signing.key_id_for(signing.derive_public_key(SEED)),
            "algorithm": "ed25519",
            "public_key": signing.derive_public_key(SEED),
            "signer_id": SIGNER_ID,
        }
    ]
)

# Values chosen to stress the canonicalizer: escapes, astral characters
# (UTF-16 key order differs from code-point order), floats in both
# notations, the integer limits and nesting.
ODD_VALUES: list[Any] = [
    "tab\there",
    'quote " and \\ backslash',
    "\u2028\u2029 separators",
    "\U0001f600 astral",
    "\x00\x1f controls",
    1e21,
    1e-7,
    -0.0,
    0.1 + 0.2,
    2**53 - 1,
    -(2**53 - 1),
    [1, [2, [3, {"a": None}]]],
    {"\U0001f600": 1, "\uffff": 2, "a": 3, "": 4},
    True,
    None,
]
BAD_VALUES: list[Any] = [2**53, float("nan"), "\ud800", {"deep": [[[[[[[[[[[]]]]]]]]]]]}]


def _uuid(rng: random.Random) -> str:
    return "cpl:" + str(uuid.UUID(int=rng.getrandbits(128), version=4))


def _record(
    rng: random.Random, index: int, refs: list[dict[str, Any]], content_hash: str
) -> dict[str, Any]:
    params: dict[str, Any] = {"temperature": rng.choice([0, 0.2, 0.7, 1.5]), "max_tokens": 256}
    if rng.random() < 0.3:
        params["stop_sequences"] = ["\n\n", "END"]
    if rng.random() < 0.3:
        params["provider_specific"] = {"x": rng.choice(ODD_VALUES)}
    record: dict[str, Any] = {
        "cpl_version": "0.2",
        "record_id": _uuid(rng),
        "timestamp_utc": "2026-01-19T10:30:00.000Z",
        "origin": {
            "producer_type": rng.choice(["local_llm", "tool", "orchestrator"]),
            "producer_id": f"producer-{index}",
            "producer_version": "1.0",
            "execution_environment": "local",
        },
        "input_refs": refs,
        "transformation": {
            "operation": rng.choice(["generate", "summarize", "compose"]),
            "parameters": params,
            "parameters_hash": pel.parameters_hash(params),
        },
        "integrity": {"content_hash": content_hash},
    }
    if rng.random() < 0.3:
        record["context"] = {"models_used": ["m\U0001f600", "m-2"]}
    if rng.random() < 0.2:
        record["extensions"] = {
            "x-hcpl-retroactive": {"source": "git+board", "recorded_at": SIGNED_AT}
        }
    elif rng.random() < 0.2:
        record["extensions"] = {"x-acme-note": rng.choice(ODD_VALUES)}
    return signing.sign_record(record, SEED, SIGNER_ID, SIGNED_AT)


def _resign(record: dict[str, Any], seed: str = SEED) -> dict[str, Any]:
    return signing.sign_record(record, seed, SIGNER_ID, SIGNED_AT)


def _set_path(
    rng: random.Random, records: list[dict[str, Any]], value: Any
) -> list[dict[str, Any]]:
    target = rng.choice(records)
    block = rng.choice(["origin", "transformation", "integrity", None])
    holder = target.get(block) if block is not None else target
    if isinstance(holder, dict):
        holder[rng.choice(["x-new", "producer_id", "operation", "\U0001f600k"])] = value
    return records


def _mutations() -> list[Callable[[random.Random, dict[str, Any]], None]]:
    def odd_extension_resigned(rng: random.Random, bundle: dict[str, Any]) -> None:
        records = bundle["records"]
        i = rng.randrange(len(records))
        rec = copy.deepcopy(records[i])
        rec["extensions"] = {"x-acme-odd": rng.choice(ODD_VALUES), "x-acme-\U0001f600": "v"}
        records[i] = _resign(rec)

    def bad_value(rng: random.Random, bundle: dict[str, Any]) -> None:
        _set_path(rng, bundle["records"], rng.choice(BAD_VALUES))

    def odd_value(rng: random.Random, bundle: dict[str, Any]) -> None:
        _set_path(rng, bundle["records"], rng.choice(ODD_VALUES))

    def tamper_signature(rng: random.Random, bundle: dict[str, Any]) -> None:
        sig = rng.choice(bundle["records"])["integrity"]["signature"]
        choice = rng.randrange(6)
        if choice == 0:
            sig["value"] = sig["value"][::-1]
        elif choice == 1:
            sig["timestamp_token"] = "tok"
        elif choice == 2:
            sig["x-extra"] = "signed member"
        elif choice == 3:
            sig["signed_at"] = "2027-01-01T00:00:00.000Z"
        elif choice == 4:
            sig["key_id"] = "k"
        else:
            sig["algorithm"] = "rsa"

    def drop_signature(rng: random.Random, bundle: dict[str, Any]) -> None:
        integrity = rng.choice(bundle["records"])["integrity"]
        if rng.random() < 0.5:
            del integrity["signature"]
        else:
            integrity["signature"] = None

    def tamper_hashes(rng: random.Random, bundle: dict[str, Any]) -> None:
        rec = rng.choice(bundle["records"])
        field = rng.choice(["record_hash", "content_hash"])
        rec["integrity"][field] = "sha256:" + "0" * 64

    def resign_other_key(rng: random.Random, bundle: dict[str, Any]) -> None:
        records = bundle["records"]
        i = rng.randrange(len(records))
        records[i] = _resign(records[i], OTHER_SEED)

    def tamper_parameters_resigned(rng: random.Random, bundle: dict[str, Any]) -> None:
        records = bundle["records"]
        i = rng.randrange(len(records))
        rec = copy.deepcopy(records[i])
        rec["transformation"]["parameters"]["top_k"] = rng.choice([3, -1, 1.5])
        if rng.random() < 0.5:
            rec["transformation"]["parameters_hash"] = pel.parameters_hash(
                rec["transformation"]["parameters"]
            )
        records[i] = _resign(rec)

    def reorder(rng: random.Random, bundle: dict[str, Any]) -> None:
        rng.shuffle(bundle["records"])

    def duplicate(rng: random.Random, bundle: dict[str, Any]) -> None:
        records = bundle["records"]
        records.insert(rng.randrange(len(records) + 1), copy.deepcopy(rng.choice(records)))

    def drop_record(rng: random.Random, bundle: dict[str, Any]) -> None:
        records = bundle["records"]
        if len(records) > 1:
            del records[rng.randrange(len(records))]

    def break_link(rng: random.Random, bundle: dict[str, Any]) -> None:
        for rec in bundle["records"]:
            for ref in rec["input_refs"]:
                if ref["ref_type"] == "cpl_record" and rng.random() < 0.7:
                    ref["hash"] = "sha256:" + "1" * 64
                    return

    def tamper_subject(rng: random.Random, bundle: dict[str, Any]) -> None:
        bundle["subject"]["content_hash"] = rng.choice(
            ["sha256:" + "2" * 64, "nope", pel.content_hash("other")]
        )

    def delete_member(rng: random.Random, bundle: dict[str, Any]) -> None:
        rec = rng.choice(bundle["records"])
        key = rng.choice(list(rec))
        if key != "integrity" or rng.random() < 0.3:
            del rec[key]

    def integrity_not_object(rng: random.Random, bundle: dict[str, Any]) -> None:
        rng.choice(bundle["records"])["integrity"] = rng.choice([[], "x", None])

    def record_not_object(rng: random.Random, bundle: dict[str, Any]) -> None:
        records = bundle["records"]
        records[rng.randrange(len(records))] = rng.choice([[], "x", 1])

    return [
        odd_extension_resigned,
        bad_value,
        odd_value,
        tamper_signature,
        drop_signature,
        tamper_hashes,
        resign_other_key,
        tamper_parameters_resigned,
        reorder,
        duplicate,
        drop_record,
        break_link,
        tamper_subject,
        delete_member,
        integrity_not_object,
        record_not_object,
    ]


def fuzz_case(index: int) -> tuple[Any, bytes | None, dict[str, int] | None]:
    """Return ``(bundle, artifact, limits)`` for fuzz case *index*."""
    rng = random.Random(MASTER_SEED * 1000 + index)
    artifact = f"artifact {index}".encode()
    size = rng.randint(1, 5)
    records: list[dict[str, Any]] = []
    for position in range(size):
        if position == 0:
            refs = [{"ref_type": "user_input", "ref_id": "q", "hash": pel.content_hash("question")}]
        else:
            parent = records[rng.randrange(len(records))] if rng.random() < 0.3 else records[-1]
            refs = [
                {
                    "ref_type": "cpl_record",
                    "ref_id": parent["record_id"],
                    "hash": parent["integrity"]["record_hash"],
                }
            ]
        content_hash = (
            pel.hash_bytes(artifact) if position == size - 1 else pel.content_hash(f"b{position}")
        )
        records.append(_record(rng, position, refs, content_hash))
    bundle: dict[str, Any] = {
        "bundle_version": chain.BUNDLE_VERSION,
        "subject": {"name": "artifact.bin", "content_hash": pel.hash_bytes(artifact)},
        "records": records,
    }
    mutations = _mutations()
    for _ in range(rng.choice([0, 0, 1, 1, 2, 3])):
        try:
            rng.choice(mutations)(rng, bundle)
        except (AttributeError, IndexError, KeyError, TypeError, ValueError):
            # An earlier mutation made this one inapplicable (a record or
            # block that is no longer an object); what was applied stays.
            pass

    limits: dict[str, int] | None = None
    if rng.random() < 0.15:
        sizes = [len(pel.canonicalize(r)) for r in bundle["records"] if _canonicalizes(r)]
        if sizes:
            limits = {"max_record_bytes": max(1, rng.choice(sizes) + rng.choice([-1, 0]))}
    given_artifact: bytes | None = rng.choice([artifact, artifact, None, b"wrong"])
    as_bytes = rng.random() < 0.5 and _canonicalizes(bundle)
    return (
        pel.canonicalize(bundle) if as_bytes else bundle,
        given_artifact,
        limits,
    )


def _canonicalizes(value: Any) -> bool:
    try:
        pel.canonicalize(value)
    except (TypeError, ValueError):
        return False
    return True


def _summary(index: int) -> dict[str, Any]:
    bundle, artifact, limits = fuzz_case(index)
    report = chain.verify_bundle(bundle, KEY_FILE, artifact, limits).to_dict()
    return {
        "valid": report["valid"],
        "error_code": report["error_code"],
        "error_path": report["error_path"],
        "sha256": pel.hash_bytes(pel.canonicalize(report)),
    }


def test_expected_reports_cover_many_outcomes() -> None:
    expected = json.loads(DATA.read_text(encoding="utf-8"))
    assert len(expected) == COUNT
    codes = {entry["error_code"] for entry in expected}
    # The corpus must reach deep into the chain algorithm, not only fail
    # early: valid chains and a spread of distinct failure codes.
    assert None in codes
    assert len(codes) >= 10


@pytest.mark.parametrize("index", range(COUNT))
def test_verify_bundle_report_unchanged(index: int) -> None:
    expected = json.loads(DATA.read_text(encoding="utf-8"))[index]
    assert _summary(index) == expected


if __name__ == "__main__":
    # Regenerate the expected reports (only on purpose, with a trusted SDK).
    DATA.parent.mkdir(exist_ok=True)
    out = [_summary(i) for i in range(COUNT)]
    DATA.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {len(out)} reports to {DATA}", file=sys.stderr)
