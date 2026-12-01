"""Tests for chain collection and bundle verification (hornet_cpl.chain).

Exercises CPL sections 4.3 to 4.7, 5.1 to 5.5 and PEL section 5.1 against
the literal values printed in docs/specs/CPL.md and docs/specs/PEL.md (read
at run time from the repository). Every chain in these tests is built and
signed with a fixed seed whose public key is pinned in the key file, so the
tests are fully self-contained and deterministic.
"""

import copy
import json
import re
import uuid
from pathlib import Path
from typing import Any, Callable

import pytest

from hornet_cpl import chain, pel, signing, trust

REPO_ROOT = Path(__file__).resolve().parents[2]
_FENCE = "```"

CPL_TEXT = (REPO_ROOT / "docs" / "specs" / "CPL.md").read_text(encoding="utf-8")
PEL_TEXT = (REPO_ROOT / "docs" / "specs" / "PEL.md").read_text(encoding="utf-8")


def _section(text: str, start: str, stop: str) -> str:
    """Return the spec section between two ``###`` headers."""
    return text.split("### " + start)[1].split("### " + stop)[0]


def _json_blocks(text: str, start: str, stop: str) -> list[str]:
    """Return the fenced json blocks of one spec section, in order."""
    return re.findall(_FENCE + "json\n(.*?)" + _FENCE, _section(text, start, stop), re.DOTALL)


# The spec example records (CPL 3.8) are signed with this fixed seed; its
# public key is the key pinned in the PEL 5.1 key file.
SEED = signing.b64url_encode(
    bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
)
PUBLIC_KEY = signing.derive_public_key(SEED)
KEY_ID = signing.key_id_for(PUBLIC_KEY)
OTHER_SEED = signing.b64url_encode(bytes.fromhex("00" * 32))
OTHER_KEY_ID = signing.key_id_for(signing.derive_public_key(OTHER_SEED))

KEY_FILE = _json_blocks(PEL_TEXT, "5.1", "5.2")[0]
KEY_BYTES = KEY_FILE.encode()
KEY_STORE = trust.load_key_file(KEY_FILE)
KEY_ENTRY = json.loads(KEY_FILE)[0]
OTHER_ENTRY = dict(KEY_ENTRY)
OTHER_ENTRY["key_id"] = OTHER_KEY_ID
OTHER_ENTRY["public_key"] = signing.derive_public_key(OTHER_SEED)
SIGNED_AT = "2026-01-19T10:30:00.250Z"
ZERO_HASH = "sha256:" + "0" * 64


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------


def _record(
    record_id: str,
    content_hash: str,
    input_refs: list[dict[str, Any]],
    operation: str = "generate",
    parameters: dict[str, Any] | None = None,
    extensions: dict[str, Any] | None = None,
    seed: str = SEED,
) -> dict[str, Any]:
    """Return a signed record (dict) whose parent refs are *input_refs*."""
    params = parameters if parameters is not None else {"temperature": 0.7, "max_tokens": 256}
    record = {
        "cpl_version": "0.2",
        "record_id": record_id,
        "timestamp_utc": "2026-01-19T10:30:00.000Z",
        "origin": {
            "producer_type": "local_llm",
            "producer_id": "ollama:qwen3:30b",
            "producer_version": "q4_k_m",
            "execution_environment": "local",
        },
        "input_refs": input_refs,
        "transformation": {
            "operation": operation,
            "parameters": params,
            "parameters_hash": pel.parameters_hash(params),
        },
        "integrity": {"content_hash": content_hash},
    }
    if extensions is not None:
        record["extensions"] = extensions
    return signing.sign_record(record, seed, "example-signer", SIGNED_AT)


def _chain(
    n: int, artifact: bytes = b"the artifact bytes", retroactive: bool = False, seed: str = SEED
) -> tuple[list[dict[str, Any]], str]:
    """Build a linear chain of *n* signed records plus the subject hash.

    Record 0 references only a user input; each later record references the
    previous one by record_hash. The terminal record's content_hash (and the
    returned subject hash) is H(*artifact*), so subject and artifact binding
    both hold.
    """
    records = []
    parent_id = None
    parent_hash = None
    for index in range(n):
        if index == 0:
            refs: list[dict[str, Any]] = [
                {
                    "ref_type": "user_input",
                    "ref_id": "request:abc123",
                    "hash": pel.content_hash("a user question"),
                }
            ]
        else:
            refs = [{"ref_type": "cpl_record", "ref_id": parent_id, "hash": parent_hash}]
        content_hash = (
            pel.hash_bytes(artifact) if index == n - 1 else pel.content_hash(f"body {index}")
        )
        extensions = (
            {"x-hcpl-retroactive": {"source": "git+board", "recorded_at": SIGNED_AT}}
            if retroactive
            else None
        )
        record = _record(
            "cpl:" + str(uuid.uuid4()), content_hash, refs, extensions=extensions, seed=seed
        )
        records.append(record)
        parent_id = record["record_id"]
        parent_hash = record["integrity"]["record_hash"]
    subject_hash = pel.hash_bytes(artifact)
    return records, subject_hash


def _bundle(
    records: list[dict[str, Any]],
    subject_hash: str,
    name: str = "artifact.bin",
    keys: list[Any] | None = None,
) -> dict[str, Any]:
    """Return a bundle dict over *records* bound to *subject_hash*."""
    bundle = {
        "bundle_version": chain.BUNDLE_VERSION,
        "subject": {"name": name, "content_hash": subject_hash},
        "records": records,
    }
    if keys is not None:
        bundle["keys"] = keys
    return bundle


def _report(
    bundle: Any, trust_arg: Any = KEY_BYTES, artifact: Any = None, limits: Any = None
) -> dict[str, Any]:
    """Return ``verify_bundle(...).to_dict()`` for the given arguments."""
    return chain.verify_bundle(bundle, trust_arg, artifact, limits).to_dict()


# ---------------------------------------------------------------------------
# Valid chains and the report shape
# ---------------------------------------------------------------------------


def test_valid_chain_with_artifact() -> None:
    records, subject_hash = _chain(3, artifact=b"release notes")
    bundle = _bundle(records, subject_hash)
    report = _report(bundle, artifact=b"release notes")
    assert report["valid"] is True
    assert report["error_code"] is None
    assert report["error_path"] is None
    assert report["artifact_checked"] is True
    assert [entry["record_id"] for entry in report["records"]] == [r["record_id"] for r in records]
    assert report["retroactive_records"] == []
    assert report["limits"] == chain.DEFAULT_LIMITS
    for entry in report["records"]:
        assert entry["valid"] is True
        assert entry["signed"] is True
        assert entry["key_id"] == KEY_ID
        assert entry["retroactive"] is False


def test_valid_chain_without_artifact() -> None:
    records, subject_hash = _chain(2)
    report = _report(_bundle(records, subject_hash))
    assert report["valid"] is True
    assert report["artifact_checked"] is False


def test_valid_chain_is_iterative_for_thousands_of_records() -> None:
    artifact = b"large chain artifact"
    records, subject_hash = _chain(3000, artifact=artifact)
    report = _report(_bundle(records, subject_hash), artifact=artifact)
    assert report["valid"] is True
    assert len(report["records"]) == 3000
    assert report["artifact_checked"] is True


def test_retroactive_records_are_reported_not_failed() -> None:
    records, subject_hash = _chain(2, retroactive=True)
    report = _report(_bundle(records, subject_hash))
    assert report["valid"] is True
    assert report["retroactive_records"] == [record["record_id"] for record in records]
    assert all(entry["retroactive"] for entry in report["records"])


def test_spec_example_report_matches_cpl_4_6() -> None:
    bundle_text = _json_blocks(CPL_TEXT, "5.1", "5.2")[0]
    expected = json.loads(_json_blocks(CPL_TEXT, "4.6", "4.7")[0])
    report = _report(json.loads(bundle_text))
    assert report == expected


def test_unchecked_inputs_are_opt_in_and_outside_the_cpl_report() -> None:
    bundle_text = _json_blocks(CPL_TEXT, "5.1", "5.2")[0]
    artifact = b"Release 0.2 binds every input by hash. No search results were found."
    standard = chain.verify_bundle(bundle_text, KEY_BYTES, artifact)
    assert standard.unchecked_inputs is None

    report = chain.verify_bundle(bundle_text, KEY_BYTES, artifact, include_unchecked_inputs=True)
    assert report.valid and report.artifact_checked
    assert report.unchecked_inputs == (
        chain.UncheckedInput(
            "cpl:550e8400-e29b-41d4-a716-446655440000",
            0,
            "user_input",
            "request:abc123",
        ),
        chain.UncheckedInput(
            "cpl:660e8400-e29b-41d4-a716-446655440001",
            1,
            "tool_result",
            "search:query123",
        ),
    )
    assert report.to_dict() == standard.to_dict()

    failed = chain.verify_bundle(
        bundle_text, KEY_BYTES, artifact + b"!", include_unchecked_inputs=True
    )
    assert failed.error_code == "artifact_mismatch"
    assert failed.unchecked_inputs is None


def test_unchecked_inputs_only_list_references_from_the_verified_snapshot() -> None:
    artifact = b"case report"
    subject_hash = pel.hash_bytes(artifact)
    ref = {
        "ref_type": "document",
        "ref_id": "document:case",
        "hash": pel.hash_bytes(b"case document"),
    }
    record_id = "cpl:550e8400-e29b-41d4-a716-446655440000"
    bundle = _bundle([_record(record_id, subject_hash, [ref])], subject_hash)

    class Resolver:
        def resolve(self, key_id: str, at: Any = None) -> str | None:
            bundle["records"][0]["input_refs"][0]["ref_id"] = "document:changed"
            return PUBLIC_KEY if key_id == KEY_ID else None

    report = chain.verify_bundle(bundle, Resolver(), artifact, include_unchecked_inputs=True)
    assert report.valid
    assert report.unchecked_inputs == (
        chain.UncheckedInput(record_id, 0, "document", "document:case"),
    )
    no_refs = _bundle([_record(record_id, subject_hash, [])], subject_hash)
    assert (
        chain.verify_bundle(no_refs, KEY_BYTES, include_unchecked_inputs=True).unchecked_inputs
        == ()
    )


def test_report_has_exactly_the_spec_members() -> None:
    records, subject_hash = _chain(1)
    report = _report(_bundle(records, subject_hash))
    assert set(report) == {
        "valid",
        "error_code",
        "error_path",
        "records",
        "retroactive_records",
        "artifact_checked",
        "limits",
    }
    assert set(report["limits"]) == {
        "max_bundle_bytes",
        "max_records",
        "max_record_bytes",
        "max_input_refs",
        "max_nesting_depth",
    }


def test_trust_as_store_str_bytes_and_resolver() -> None:
    records, subject_hash = _chain(2)
    bundle = _bundle(records, subject_hash)
    for trust_arg in (KEY_STORE, KEY_BYTES, KEY_FILE, KEY_FILE.encode()):
        assert _report(bundle, trust_arg)["valid"] is True

    class Resolver:
        def resolve(self, key_id: str, at: Any = None) -> str | None:
            return PUBLIC_KEY if key_id == KEY_ID else None

    assert _report(bundle, Resolver())["valid"] is True


def test_bundle_keys_do_not_confer_trust() -> None:
    # The chain is signed with the OTHER (untrusted) seed and that key is
    # listed in the bundle ``keys`` member. Keys never confer trust: trust
    # comes only from the ``trust`` argument (holding only SEED's key), so
    # verification must fail with unknown_key.
    records, subject_hash = _chain(2, seed=OTHER_SEED)
    bundle = _bundle(records, subject_hash, keys=[OTHER_ENTRY])
    report = _report(bundle)
    assert report["valid"] is False
    assert report["error_code"] == "unknown_key"


# ---------------------------------------------------------------------------
# Bundle-level failures (CPL 5.4 steps 1 to 5)
# ---------------------------------------------------------------------------


def test_invalid_key_file() -> None:
    records, subject_hash = _chain(1)
    report = _report(_bundle(records, subject_hash), trust_arg=b"not a key file at all")
    assert report["valid"] is False
    assert report["error_code"] == "invalid_key_file"
    assert report["error_path"] is None
    assert report["records"] == []
    assert report["retroactive_records"] == []
    assert report["artifact_checked"] is False


def test_unsupported_bundle_version() -> None:
    records, subject_hash = _chain(1)
    bundle = _bundle(records, subject_hash)
    bundle["bundle_version"] = "9.9"
    report = _report(bundle)
    assert report["error_code"] == "unsupported_bundle_version"
    assert report["error_path"] == "/bundle_version"

    missing = _bundle(records, subject_hash)
    del missing["bundle_version"]
    assert _report(missing)["error_code"] == "unsupported_bundle_version"


def test_top_level_not_an_object() -> None:
    report = _report(json.dumps([1, 2, 3]).encode())
    assert report["error_code"] == "invalid_bundle"
    assert report["error_path"] == ""


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.pop("subject"),
        lambda b: b.pop("records"),
        lambda b: b.update({"bogus": 1}),
        lambda b: b["subject"].update({"extra": 2}),
        lambda b: b["subject"].pop("name"),
        lambda b: b["subject"].update({"name": ""}),
        lambda b: b["subject"].update({"content_hash": "not-a-hash"}),
        lambda b: b["subject"].pop("content_hash"),
        lambda b: b.update({"records": []}),
        lambda b: b.update({"records": "nope"}),
        lambda b: b["records"].__setitem__(0, "not-an-object"),
        lambda b: b.update({"keys": "nope"}),
    ],
    ids=[
        "missing_subject",
        "missing_records",
        "unknown_member",
        "subject_extra_member",
        "subject_missing_name",
        "subject_empty_name",
        "subject_bad_content_hash",
        "subject_missing_content_hash",
        "records_empty",
        "records_not_list",
        "record_element_not_object",
        "keys_not_list",
    ],
)
def test_invalid_bundle_shape(mutate: Callable[[dict[str, Any]], None]) -> None:
    records, subject_hash = _chain(1)
    bundle = _bundle(records, subject_hash)
    mutate(bundle)
    report = _report(bundle)
    assert report["valid"] is False
    assert report["error_code"] == "invalid_bundle"


def test_malformed_keys_entry_and_duplicate_key_id() -> None:
    records, subject_hash = _chain(1)
    bad_entry = dict(KEY_ENTRY)
    bad_entry.pop("public_key")
    bundle = _bundle(records, subject_hash, keys=[bad_entry])
    report = _report(bundle)
    assert report["error_code"] == "invalid_bundle"
    assert report["error_path"] == "/keys/0"

    # A non-object keys entry fails the shape.
    report = _report(_bundle(records, subject_hash, keys=["not-an-object"]))
    assert report["error_code"] == "invalid_bundle"
    assert report["error_path"] == "/keys/0"

    # A keys entry without a usable key_id fails the shape.
    no_key_id = dict(KEY_ENTRY)
    no_key_id.pop("key_id")
    report = _report(_bundle(records, subject_hash, keys=[no_key_id]))
    assert report["error_code"] == "invalid_bundle"
    assert report["error_path"] == "/keys/0"

    dup = _bundle(records, subject_hash, keys=[KEY_ENTRY, dict(KEY_ENTRY)])
    report = _report(dup)
    assert report["error_code"] == "invalid_bundle"
    assert report["error_path"] == "/keys/1"


def test_parse_errors_report_pel_codes() -> None:
    # A depth beyond the default max_nesting_depth is limit_exceeded at "".
    deep = "[" * 300 + "]" * 300
    report = _report(deep.encode())
    assert report["error_code"] == "limit_exceeded"
    assert report["error_path"] == ""

    # Non-finite numbers are rejected by the strict parser.
    report = _report(b"[Infinity]")
    assert report["error_code"] == "number_not_finite"


# ---------------------------------------------------------------------------
# Chain verification failures (CPL 4.5 steps 1 to 10)
# ---------------------------------------------------------------------------


def test_limit_max_records() -> None:
    records, subject_hash = _chain(3)
    report = _report(_bundle(records, subject_hash), limits={"max_records": 2})
    assert report["error_code"] == "limit_exceeded"
    assert report["error_path"] == "/records"
    assert report["artifact_checked"] is False


def test_limit_max_input_refs() -> None:
    # A root with two user inputs and a child referencing it; the root has
    # more than one input_refs entry, so max_input_refs=1 fails on record 0.
    root = _record(
        "cpl:" + str(uuid.uuid4()),
        pel.content_hash("root"),
        [
            {"ref_type": "user_input", "ref_id": "request:1", "hash": pel.content_hash("q1")},
            {"ref_type": "user_input", "ref_id": "request:2", "hash": pel.content_hash("q2")},
        ],
    )
    child = _record(
        "cpl:" + str(uuid.uuid4()),
        pel.hash_bytes(b"child"),
        [
            {
                "ref_type": "cpl_record",
                "ref_id": root["record_id"],
                "hash": root["integrity"]["record_hash"],
            }
        ],
    )
    report = _report(_bundle([root, child], pel.hash_bytes(b"child")), limits={"max_input_refs": 1})
    assert report["error_code"] == "limit_exceeded"
    assert report["error_path"] == "/records/0/input_refs"
    assert report["artifact_checked"] is False


def test_limit_max_record_bytes() -> None:
    records, subject_hash = _chain(1)
    report = _report(_bundle(records, subject_hash), limits={"max_record_bytes": 1})
    assert report["error_code"] == "limit_exceeded"
    assert report["error_path"] == "/records/0"


def test_limit_max_bundle_bytes() -> None:
    records, subject_hash = _chain(1)
    bundle_bytes = json.dumps(_bundle(records, subject_hash)).encode()
    report = _report(bundle_bytes, limits={"max_bundle_bytes": len(bundle_bytes) - 1})
    assert report["error_code"] == "limit_exceeded"
    assert report["error_path"] == ""


def test_limit_nesting_depth_override_is_applied() -> None:
    records, subject_hash = _chain(1)
    report = _report(_bundle(records, subject_hash), limits={"max_nesting_depth": 64})
    assert report["valid"] is True
    assert report["limits"]["max_nesting_depth"] == 64


def test_limits_value_errors() -> None:
    records, subject_hash = _chain(1)
    bundle = _bundle(records, subject_hash)
    for bad in (
        "limits",
        5,
        ["max_records"],
        {"max_records": "3"},
        {"max_records": True},
        {"max_records": 0},
        {"max_records": -1},
        {"unknown_limit": 1},
        {"max_nesting_depth": 257},
    ):
        with pytest.raises(ValueError):
            chain.verify_bundle(bundle, KEY_BYTES, None, bad)


@pytest.mark.parametrize(
    "bad", ["the artifact bytes", 5, memoryview(b"the artifact bytes"), ["x"], {"b": 1}]
)
def test_non_bytes_artifact_is_a_type_error(bad: Any) -> None:
    # A str artifact used to be silently ignored (treated as absent), so a
    # caller passing text got valid with artifact_checked false. Anything but
    # bytes, bytearray or None is now a caller error, raised before anything
    # else (like a malformed limits mapping), even for a malformed bundle.
    records, subject_hash = _chain(1, artifact=b"the artifact bytes")
    for bundle in (_bundle(records, subject_hash), b"not json"):
        with pytest.raises(TypeError, match="artifact must be bytes"):
            chain.verify_bundle(bundle, KEY_BYTES, bad)


def test_bytearray_artifact_is_checked() -> None:
    records, subject_hash = _chain(1, artifact=b"the artifact bytes")
    report = _report(_bundle(records, subject_hash), artifact=bytearray(b"the artifact bytes"))
    assert report["valid"] is True
    assert report["artifact_checked"] is True


def test_per_record_failure_reports_lowest_index() -> None:
    records, subject_hash = _chain(3)
    broken = copy.deepcopy(records[1])
    del broken["integrity"]["signature"]
    records[1] = broken
    report = _report(_bundle(records, subject_hash))
    assert report["valid"] is False
    assert report["error_code"] == "signature_missing"
    assert report["error_path"] == "/records/1/integrity/signature"
    # All records were verified, so the report is complete.
    assert len(report["records"]) == 3


def test_per_record_unknown_key() -> None:
    records, subject_hash = _chain(2)
    # Re-sign the terminal record with an untrusted key.
    unsigned = copy.deepcopy(records[-1])
    del unsigned["integrity"]["signature"]
    records[-1] = signing.sign_record(unsigned, OTHER_SEED, "example-signer", SIGNED_AT)
    report = _report(_bundle(records, subject_hash))
    assert report["error_code"] == "unknown_key"
    assert report["error_path"] == "/records/1/integrity/signature/key_id"


def test_duplicate_record_id() -> None:
    records, subject_hash = _chain(2)
    twin = copy.deepcopy(records[0])
    # Two records sharing the same record_id, at the highest index.
    report = _report(_bundle([records[0], twin, records[1]], subject_hash))
    assert report["error_code"] == "duplicate_record_id"
    assert report["error_path"] == "/records/1/record_id"


def test_missing_ancestor() -> None:
    # The child references a record_id that is not in the bundle; both records
    # are individually valid (signed before the dangling ref was chosen), so
    # the failure is the chain-level completeness step, not a record failure.
    root = _record(
        "cpl:" + str(uuid.uuid4()),
        pel.content_hash("root"),
        [{"ref_type": "user_input", "ref_id": "request:abc123", "hash": pel.content_hash("q")}],
    )
    phantom = "cpl:" + str(uuid.uuid4())
    child = _record(
        "cpl:" + str(uuid.uuid4()),
        pel.hash_bytes(b"child"),
        [{"ref_type": "cpl_record", "ref_id": phantom, "hash": ZERO_HASH}],
    )
    report = _report(_bundle([root, child], pel.hash_bytes(b"child")))
    assert report["error_code"] == "missing_ancestor"
    assert report["error_path"] == "/records/1/input_refs/0/ref_id"


def test_cycle_detected() -> None:
    # Two records referencing each other (a 2-cycle), both otherwise valid.
    id_a = "cpl:" + str(uuid.uuid4())
    id_b = "cpl:" + str(uuid.uuid4())
    a = _record(
        id_a, pel.content_hash("a"), [{"ref_type": "cpl_record", "ref_id": id_b, "hash": ZERO_HASH}]
    )
    b = _record(
        id_b, pel.hash_bytes(b"x"), [{"ref_type": "cpl_record", "ref_id": id_a, "hash": ZERO_HASH}]
    )
    report = _report(_bundle([a, b], pel.hash_bytes(b"x")))
    assert report["error_code"] == "cycle_detected"
    assert report["error_path"] == "/records"


def test_self_reference_is_a_cycle() -> None:
    rid = "cpl:" + str(uuid.uuid4())
    rec = _record(
        rid, pel.hash_bytes(b"x"), [{"ref_type": "cpl_record", "ref_id": rid, "hash": ZERO_HASH}]
    )
    report = _report(_bundle([rec], pel.hash_bytes(b"x")))
    assert report["error_code"] == "cycle_detected"


def test_input_hash_mismatch() -> None:
    # The child references the root with a hash that does not equal the
    # root's record_hash; both records are individually valid, so the failure
    # is the chain-level hash-linkage step.
    root = _record(
        "cpl:" + str(uuid.uuid4()),
        pel.content_hash("root"),
        [{"ref_type": "user_input", "ref_id": "request:abc123", "hash": pel.content_hash("q")}],
    )
    child = _record(
        "cpl:" + str(uuid.uuid4()),
        pel.hash_bytes(b"child"),
        [{"ref_type": "cpl_record", "ref_id": root["record_id"], "hash": ZERO_HASH}],
    )
    report = _report(_bundle([root, child], pel.hash_bytes(b"child")))
    assert report["error_code"] == "input_hash_mismatch"
    assert report["error_path"] == "/records/1/input_refs/0/hash"


def test_not_topological() -> None:
    records, subject_hash = _chain(2)
    # Reverse the order: the child now precedes its parent.
    report = _report(_bundle(list(reversed(records)), subject_hash))
    assert report["error_code"] == "not_topological"
    assert report["error_path"] == "/records/0"


def test_orphan_record() -> None:
    records, subject_hash = _chain(2)
    # An unrelated valid record (its only parent is a user input) is an orphan.
    orphan = _record(
        "cpl:" + str(uuid.uuid4()),
        pel.content_hash("orphan"),
        [{"ref_type": "user_input", "ref_id": "request:orphan", "hash": ZERO_HASH}],
    )
    report = _report(_bundle([records[0], orphan, records[1]], subject_hash))
    assert report["error_code"] == "orphan_record"
    assert report["error_path"] == "/records/1"


def test_subject_mismatch() -> None:
    records, _ = _chain(2)
    report = _report(_bundle(records, ZERO_HASH))
    assert report["error_code"] == "subject_mismatch"
    assert report["error_path"] == "/subject/content_hash"


def test_artifact_mismatch() -> None:
    records, subject_hash = _chain(2, artifact=b"the real bytes")
    report = _report(_bundle(records, subject_hash), artifact=b"the wrong bytes")
    assert report["error_code"] == "artifact_mismatch"
    assert report["error_path"] == "/subject/content_hash"
    assert report["artifact_checked"] is True


def test_artifact_checked_only_when_step_10_reached() -> None:
    # A failure before step 10 leaves artifact_checked false even with bytes.
    records, _ = _chain(2)
    report = _report(_bundle(records, ZERO_HASH), artifact=b"anything")
    assert report["error_code"] == "subject_mismatch"
    assert report["artifact_checked"] is False


def test_accepts_bytes_str_and_parsed_bundle() -> None:
    records, subject_hash = _chain(2)
    bundle = _bundle(records, subject_hash)
    assert _report(json.dumps(bundle))["valid"] is True
    assert _report(json.dumps(bundle).encode())["valid"] is True
    assert _report(bundle)["valid"] is True


# ---------------------------------------------------------------------------
# collect (CPL 5.3) and the record stores
# ---------------------------------------------------------------------------


def test_collect_memory_store() -> None:
    records, _ = _chain(3)
    store = chain.MemoryRecordStore()
    for record in records:
        store.put(record)
    terminal = records[-1]
    bundle = chain.collect(terminal, store, "out.bin")
    assert bundle["bundle_version"] == chain.BUNDLE_VERSION
    assert bundle["subject"] == {
        "name": "out.bin",
        "content_hash": terminal["integrity"]["content_hash"],
    }
    # Kahn order from the roots: the root first, the terminal last.
    ids = [record["record_id"] for record in bundle["records"]]
    assert ids[0] == records[0]["record_id"]
    assert ids[-1] == terminal["record_id"]
    assert len(ids) == 3
    # The collected bundle verifies.
    assert chain.verify_bundle(bundle, KEY_BYTES).to_dict()["valid"] is True


def test_collect_from_record_id_subject() -> None:
    records, _ = _chain(2)
    store = chain.MemoryRecordStore(records)
    bundle = chain.collect(records[-1]["record_id"], store, "by-id.bin")
    assert bundle["subject"]["name"] == "by-id.bin"
    assert chain.verify_bundle(bundle, KEY_BYTES).to_dict()["valid"] is True


def test_collect_directory_store(tmp_path: Path) -> None:
    records, _ = _chain(3)
    store = chain.DirectoryRecordStore(str(tmp_path / "records"))
    for record in records:
        store.put(record)
    fetched = store.get(records[0]["record_id"])
    assert fetched is not None
    assert fetched["record_id"] == records[0]["record_id"]
    bundle = chain.collect(records[-1], store, "dir.bin")
    assert chain.verify_bundle(bundle, KEY_BYTES).to_dict()["valid"] is True
    # Files are named <record_id with ':' -> '_'>.json.
    names = {name for name in tmp_path.joinpath("records").iterdir() if name.suffix == ".json"}
    assert len(names) == 3


def test_collect_missing_ancestor() -> None:
    records, _ = _chain(2)
    store = chain.MemoryRecordStore([records[-1]])  # the parent is absent
    with pytest.raises(chain.CollectError) as exc:
        chain.collect(records[-1], store, "x.bin")
    assert exc.value.code == "missing_ancestor"
    assert exc.value.record_id == records[0]["record_id"]
    assert isinstance(exc.value, ValueError)


def test_collect_cycle_detected() -> None:
    id_a = "cpl:" + str(uuid.uuid4())
    id_b = "cpl:" + str(uuid.uuid4())
    a = _record(
        id_a, pel.content_hash("a"), [{"ref_type": "cpl_record", "ref_id": id_b, "hash": ZERO_HASH}]
    )
    b = _record(
        id_b, pel.content_hash("b"), [{"ref_type": "cpl_record", "ref_id": id_a, "hash": ZERO_HASH}]
    )
    store = chain.MemoryRecordStore([a, b])
    with pytest.raises(chain.CollectError) as exc:
        chain.collect(a, store, "x.bin")
    assert exc.value.code == "cycle_detected"


def test_collect_absent_subject_id() -> None:
    store = chain.MemoryRecordStore()
    with pytest.raises(chain.CollectError) as exc:
        chain.collect("cpl:" + "1" * 36, store, "x.bin")
    assert exc.value.code == "missing_ancestor"


def _plain_record(record_id: str, *refs: str) -> dict[str, Any]:
    """Return an unsigned record dict whose ``cpl_record`` refs are *refs*."""
    return {
        "cpl_version": "0.2",
        "record_id": record_id,
        "input_refs": [
            {"ref_type": "cpl_record", "ref_id": ref_id, "hash": ZERO_HASH} for ref_id in refs
        ],
        "integrity": {"content_hash": pel.content_hash("body " + record_id)},
    }


def test_collect_reference_back_to_subject_is_cycle() -> None:
    # A parent that refers back to the subject (absent from the store) is a
    # cycle, not a missing ancestor; the smallest stuck id is named (CPL 5.3).
    subject = _plain_record("cpl:subject", "cpl:parent")
    store = chain.MemoryRecordStore([_plain_record("cpl:parent", "cpl:subject")])
    with pytest.raises(chain.CollectError) as exc:
        chain.collect(subject, store, "x.bin")
    assert exc.value.code == "cycle_detected"
    assert exc.value.record_id == "cpl:parent"


def test_collect_self_referencing_subject_not_in_store_is_cycle() -> None:
    subject = _plain_record("cpl:itself", "cpl:itself")
    with pytest.raises(chain.CollectError) as exc:
        chain.collect(subject, chain.MemoryRecordStore(), "x.bin")
    assert exc.value.code == "cycle_detected"
    assert exc.value.record_id == "cpl:itself"


def test_collect_cycle_through_subject_smallest_id_and_missing_unchanged() -> None:
    # A longer cycle through the subject: both ancestor ids are stuck and
    # the smallest is named.
    subject = _plain_record("cpl:subject", "cpl:mid")
    store = chain.MemoryRecordStore(
        [_plain_record("cpl:mid", "cpl:low"), _plain_record("cpl:low", "cpl:subject")]
    )
    with pytest.raises(chain.CollectError) as exc:
        chain.collect(subject, store, "x.bin")
    assert exc.value.code == "cycle_detected"
    assert exc.value.record_id == "cpl:low"

    # A missing ancestor is still missing_ancestor (not a cycle).
    subject2 = _plain_record("cpl:subject", "cpl:mid")
    store2 = chain.MemoryRecordStore([_plain_record("cpl:mid", "cpl:absent")])
    with pytest.raises(chain.CollectError) as exc:
        chain.collect(subject2, store2, "x.bin")
    assert exc.value.code == "missing_ancestor"
    assert exc.value.record_id == "cpl:absent"


def test_collect_uses_subject_as_given_never_a_store_copy() -> None:
    # The store holds a different record with the subject's record_id; the
    # bundle's last record is the subject as given, never the store copy
    # (CPL 5.3, informative note).
    subject = _plain_record("cpl:subject", "cpl:parent")
    decoy = _plain_record("cpl:subject")
    decoy["zz"] = 1
    store = chain.MemoryRecordStore([_plain_record("cpl:parent"), decoy])
    bundle = chain.collect(subject, store, "x.bin")
    assert bundle["records"][-1] == subject
    assert len(bundle["records"]) == 2


def test_collect_subject_type_handling() -> None:
    # A subject that is neither a record, a record_id, nor a dict raises TypeError.
    with pytest.raises(TypeError):
        chain.collect(42, chain.MemoryRecordStore(), "x.bin")

    # An object exposing to_dict() is accepted and used as the terminal record.
    records, _ = _chain(1)

    class _Wrapper:
        def to_dict(self) -> dict[str, Any]:
            return records[0]

    bundle = chain.collect(_Wrapper(), chain.MemoryRecordStore(records), "wrap.bin")
    assert bundle["subject"]["content_hash"] == records[0]["integrity"]["content_hash"]


def test_collect_name_and_keys() -> None:
    records, _ = _chain(1)
    store = chain.MemoryRecordStore(records)
    with pytest.raises(ValueError):
        chain.collect(records[0], store, "")
    bundle = chain.collect(records[0], store, "k.bin", keys=[KEY_ENTRY])
    assert bundle["keys"] == [KEY_ENTRY]


def test_store_put_rejects_invalid_records() -> None:
    store = chain.MemoryRecordStore()
    with pytest.raises(TypeError):
        store.put("not a record")
    with pytest.raises(TypeError):
        store.put({"no_record_id": 1})
    dstore = chain.DirectoryRecordStore("/tmp/never-created-dir")
    with pytest.raises(TypeError):
        dstore.put(42)
    with pytest.raises(TypeError):
        dstore.put({"no_record_id": 1})


def test_record_store_protocol_is_runtime_checkable() -> None:
    assert isinstance(chain.MemoryRecordStore(), chain.RecordStore)
    assert isinstance(chain.DirectoryRecordStore("/tmp/x"), chain.RecordStore)
    assert not isinstance(object(), chain.RecordStore)


def test_store_get_returns_deep_copies() -> None:
    records, _ = _chain(1)
    store = chain.MemoryRecordStore(records)
    first = store.get(records[0]["record_id"])
    assert first is not None
    first["origin"]["producer_id"] = "mutated"
    second = store.get(records[0]["record_id"])
    assert second is not None
    assert second["origin"]["producer_id"] != "mutated"


def test_diamond_chain_verifies() -> None:
    # A diamond (two parents feeding one child) is a valid DAG.
    art = b"diamond artifact"
    root1 = _record(
        "cpl:" + str(uuid.uuid4()),
        pel.content_hash("r1"),
        [{"ref_type": "user_input", "ref_id": "u:1", "hash": ZERO_HASH}],
    )
    root2 = _record(
        "cpl:" + str(uuid.uuid4()),
        pel.content_hash("r2"),
        [{"ref_type": "user_input", "ref_id": "u:2", "hash": ZERO_HASH}],
    )
    child = _record(
        "cpl:" + str(uuid.uuid4()),
        pel.hash_bytes(art),
        [
            {
                "ref_type": "cpl_record",
                "ref_id": root1["record_id"],
                "hash": root1["integrity"]["record_hash"],
            },
            {
                "ref_type": "cpl_record",
                "ref_id": root2["record_id"],
                "hash": root2["integrity"]["record_hash"],
            },
        ],
    )
    report = _report(_bundle([root1, root2, child], pel.hash_bytes(art)), artifact=art)
    assert report["valid"] is True
