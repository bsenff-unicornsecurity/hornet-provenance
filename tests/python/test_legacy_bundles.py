"""Replay immutable bundles produced by the historical wire 0.2 SDK."""

import json
from pathlib import Path

import pytest

from hornet_cpl import pel, verify_bundle

ROOT = Path(__file__).resolve().parents[1] / "compatibility" / "v0.2"
MANIFEST = json.loads((ROOT / "MANIFEST.json").read_bytes())


@pytest.mark.parametrize("fixture", MANIFEST["fixtures"], ids=lambda fixture: fixture["id"])
def test_frozen_wire_02_bundle(fixture):
    directory = ROOT / fixture["id"]
    files = {name: (directory / name).read_bytes() for name in fixture["files"]}
    for name, expected in fixture["files"].items():
        assert pel.hash_bytes(files[name]) == expected, name

    bundle = files["bundle.json"]
    keys = files["public-keys.json"]
    artifact = files["artifact.json"]
    report = verify_bundle(bundle, keys, artifact=artifact)
    assert report.valid and report.artifact_checked
    assert len(report.records) == fixture["record_count"]
    assert all(record["signed"] for record in report.records)
    assert report.records[-1]["record_id"] == fixture["terminal_record_id"]
    assert pel.canonicalize(report.to_dict()) == files["report.json"]
    assert verify_bundle(bundle, keys, artifact=artifact + b"\n").error_code == "artifact_mismatch"
    assert verify_bundle(bundle, b"[]", artifact=artifact).error_code == "unknown_key"
