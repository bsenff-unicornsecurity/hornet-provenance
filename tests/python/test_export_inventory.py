"""The signed declaration is checked independently of CPL chain validity."""

from __future__ import annotations

import json
from typing import Any

import pytest
from hornet_cpl import (
    EXPORT_INVENTORY,
    SIGNING_AVAILABLE,
    CPLEmitter,
    MemoryRecordStore,
    Signer,
    build_export_inventory,
    collect,
    generate_keypair,
    key_id_for,
    pel,
    verify_export_inventory,
)
from hornet_cpl.cli import main

pytestmark = pytest.mark.skipif(not SIGNING_AVAILABLE, reason="cryptography is required")
ARTIFACT = b"synthetic report"


@pytest.fixture
def signed_case():
    private, public = generate_keypair()
    signer = Signer(private, "example-publisher")
    keys = pel.canonicalize(
        [{"key_id": key_id_for(public), "public_key": public, "algorithm": "ed25519"}]
    )
    emitter = CPLEmitter()
    included = emitter.emit("tool", "example", "retrieve", b"included", signer=signer)
    absent = emitter.emit("tool", "example", "retrieve", b"missing", signer=signer)

    def bundle(inventory: Any) -> bytes:
        terminal = emitter.emit(
            "tool",
            "example",
            "compose",
            ARTIFACT,
            parent_records=[included],
            extensions={EXPORT_INVENTORY: inventory} if inventory is not None else None,
            signer=signer,
        )
        return pel.canonicalize(collect(terminal, MemoryRecordStore([included]), "report.txt"))

    return keys, included, absent, bundle


def test_compares_the_signed_declaration_with_the_ancestors(signed_case):
    keys, included, absent, bundle = signed_case
    good = build_export_inventory([included])
    valid = verify_export_inventory(bundle(good), keys, artifact=ARTIFACT)
    assert valid.valid and valid.chain.artifact_checked
    assert valid.inventory is not None and valid.inventory.error_code is None

    mismatch = verify_export_inventory(bundle(build_export_inventory([absent])), keys)
    assert not mismatch.valid and mismatch.chain.valid
    assert mismatch.inventory.to_dict() == {
        "errorCode": "inventory_mismatch",
        "missing": [absent.record_id],
        "extra": [included.record_id],
        "hashMismatch": [],
    }

    wrong_hash = [{"record_id": included.record_id, "record_hash": absent.integrity.record_hash}]
    bad_commitment = verify_export_inventory(bundle(wrong_hash), keys)
    assert not bad_commitment.valid and bad_commitment.chain.valid
    assert bad_commitment.inventory.hash_mismatch == (included.record_id,)


def test_invalid_and_unverified_declarations_fail_closed(signed_case):
    keys, included, _, bundle = signed_case
    good = build_export_inventory([included])
    for invalid in (None, good * 2, [{**good[0], "extra": "value"}]):
        report = verify_export_inventory(bundle(invalid), keys)
        assert not report.valid and report.chain.valid
        assert report.inventory.error_code == "invalid_inventory"
    with pytest.raises(ValueError, match="duplicate record"):
        build_export_inventory([included, included])

    changed = verify_export_inventory(bundle(good), keys, artifact=b"changed")
    assert not changed.valid and changed.chain.error_code == "artifact_mismatch"
    assert changed.inventory is None
    oversized = verify_export_inventory(bundle(good), keys, limits={"max_bundle_bytes": 1})
    assert oversized.chain.error_code == "limit_exceeded" and oversized.inventory is None

    unsigned = CPLEmitter().emit(
        "tool",
        "example",
        "compose",
        ARTIFACT,
        extensions={
            EXPORT_INVENTORY: [],
            "x-hcpl-profile": {"signing": "chained-only"},
        },
    )
    report = verify_export_inventory(
        pel.canonicalize(collect(unsigned, MemoryRecordStore(), "report.txt")), keys
    )
    assert not report.valid and report.inventory is None
    assert report.chain.error_code == "profile_not_accepted"


def test_cli_keeps_normative_report_and_emits_inventory_only_when_requested(
    signed_case, tmp_path, capsysbinary
):
    keys, included, absent, bundle = signed_case
    artifact_path, keys_path, bundle_path = [
        tmp_path / name for name in ("artifact.txt", "keys.json", "bundle.json")
    ]
    artifact_path.write_bytes(ARTIFACT)
    keys_path.write_bytes(keys)
    bundle_path.write_bytes(bundle(build_export_inventory([included, absent])))
    args = [
        "verify-chain",
        "--bundle",
        str(bundle_path),
        "--keys",
        str(keys_path),
        "--artifact",
        str(artifact_path),
        "--json",
    ]
    assert main(args) == 0
    plain = json.loads(capsysbinary.readouterr().out)
    args += ["--verify-export-inventory"]
    assert main(args) == 1
    rejected = json.loads(capsysbinary.readouterr().out)
    assert rejected["valid"] is False and rejected["chain"] == plain
    assert rejected["inventory"]["missing"] == [absent.record_id]

    bundle_path.write_bytes(bundle(build_export_inventory([included])))
    assert main(args) == 0
    assert json.loads(capsysbinary.readouterr().out)["valid"] is True

    terminal = json.loads(bundle_path.read_bytes())["records"][-1]
    terminal_args = [
        "--required-signer",
        "example-publisher",
        "--expected-terminal-id",
        terminal["record_id"],
        "--expected-terminal-hash",
        terminal["integrity"]["record_hash"],
    ]
    assert main(args + terminal_args) == 0
    assert json.loads(capsysbinary.readouterr().out)["scopePolicy"]["valid"] is True
    assert main(args + terminal_args[:-1] + ["sha256:" + "0" * 64]) == 1
    assert (
        json.loads(capsysbinary.readouterr().out)["inventory"]["errorCode"] == "terminal_mismatch"
    )
    assert main(args + ["--accept-profile", "chained-only"]) == 2
    returned = capsysbinary.readouterr()
    assert not returned.out and b"--accept-profile" in returned.err
