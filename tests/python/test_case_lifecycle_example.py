"""Check that the example's scope and private evidence boundaries hold."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

FILE = Path(__file__).resolve().parents[2] / "examples" / "integrations" / "case_lifecycle.py"
SPEC = importlib.util.spec_from_file_location("case_lifecycle", FILE)
assert SPEC is not None and SPEC.loader is not None
EXAMPLE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXAMPLE)


def test_case_receipts_and_scope():
    bundle, keys, artifact, terminal = EXAMPLE.build_case()
    expectations = {
        "expected_tenant": EXAMPLE.TENANT_ID,
        "expected_case": EXAMPLE.CASE_ID,
        "expected_terminal": terminal,
    }
    EXAMPLE.verify_case(bundle, keys, artifact, **expectations)
    with pytest.raises(ValueError, match="unexpected scope"):
        EXAMPLE.verify_case(
            bundle, keys, artifact, **{**expectations, "expected_tenant": "tenant-other"}
        )
    with pytest.raises(ValueError, match="unexpected terminal record"):
        EXAMPLE.verify_case(
            bundle, keys, artifact, **{**expectations, "expected_terminal": "earlier-export"}
        )
    with pytest.raises(ValueError, match="artifact_mismatch"):
        EXAMPLE.verify_case(bundle, keys, artifact + b"\n", **expectations)

    records = EXAMPLE.validator.parse_strict(bundle)["records"]
    assert len(records) == 5
    decisions = [r for r in records if r["transformation"]["operation"] == "decide"]
    assert EXAMPLE.extensions.parents(decisions[1])[-1] == (
        decisions[0]["record_id"],
        "supersedes",
    )
    assert b'"salt"' not in bundle
    assert b'"escalate"' not in bundle
    assert EXAMPLE.extensions.transition_of(records[-2])["to"] == "closed"


def test_scope_rejects_one_mixed_tenant_under_the_same_signer():
    emitter = EXAMPLE.CPLEmitter()
    private_key, public_key = EXAMPLE.generate_keypair()
    signer = EXAMPLE.Signer(private_key, signer_id="demo")
    keys = EXAMPLE.pel.canonicalize(
        [
            {
                "algorithm": "ed25519",
                "key_id": EXAMPLE.key_id_for(public_key),
                "public_key": public_key,
                "signer_id": "demo",
            }
        ]
    )

    previous = emitter.emit(
        producer_type="tool",
        producer_id="demo-intake",
        operation="retrieve",
        content=b"alert",
        extensions={
            EXAMPLE.CASE_CONTEXT: {"tenant_id": "tenant-other", "case_id": EXAMPLE.CASE_ID}
        },
        signer=signer,
    )
    artifact = b"report"
    terminal = emitter.emit(
        producer_type="tool",
        producer_id="demo-export",
        operation="compose",
        content=artifact,
        parent_records=[previous],
        extensions={
            EXAMPLE.CASE_CONTEXT: {"tenant_id": EXAMPLE.TENANT_ID, "case_id": EXAMPLE.CASE_ID}
        },
        signer=signer,
    )
    store = EXAMPLE.MemoryRecordStore()
    store.put(previous)
    bundle = EXAMPLE.pel.canonicalize(EXAMPLE.collect(terminal, store, name="case.json"))
    assert EXAMPLE.verify_bundle(bundle, keys, artifact=artifact).valid
    with pytest.raises(ValueError, match="unexpected scope"):
        EXAMPLE.verify_case(
            bundle,
            keys,
            artifact,
            expected_tenant=EXAMPLE.TENANT_ID,
            expected_case=EXAMPLE.CASE_ID,
            expected_terminal=terminal.record_id,
        )
