"""Verify the offline model-turn example and its recorded evidence order."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from hornet_cpl import pel, verify_bundle

REPO = Path(__file__).resolve().parents[2]


def test_offline_model_attempt_and_tool_chain(tmp_path):
    pytest.importorskip("cryptography")
    out = tmp_path / "proof"
    proc = subprocess.run(
        [sys.executable, "examples/model-turn/offline.py", "--out", str(out)],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=True,
    )  # nosec B603
    assert "Verified 5 signed model and tool receipts" in proc.stdout
    assert {path.name for path in out.iterdir()} == {
        "reply.txt",
        "reply.txt.provenance.json",
        "public-keys.json",
    }
    artifact = (out / "reply.txt").read_bytes()
    bundle = (out / "reply.txt.provenance.json").read_bytes()
    report = verify_bundle(bundle, (out / "public-keys.json").read_bytes(), artifact=artifact)
    assert report.valid and report.artifact_checked
    assert all(record["signed"] for record in report.records)
    records = json.loads(bundle)["records"]
    timeout, observed, request, result, terminal = records
    for prior, current in zip(records, records[1:]):
        assert current["input_refs"] == [
            {
                "ref_type": "cpl_record",
                "ref_id": prior["record_id"],
                "hash": prior["integrity"]["record_hash"],
            }
        ]

    def attempt(record):
        fields = record["extensions"]["x-example-model-attempt"]
        return fields["turn_id"], fields["ordinal"], fields["status"], fields["content_kind"]

    assert attempt(timeout) == ("example-turn-1", 1, "timeout", "status-jcs")
    assert attempt(observed) == ("example-turn-1", 2, "tool_requested", "decoded-text-utf8")
    assert attempt(terminal) == ("example-turn-2", 1, "completed", "decoded-text-utf8")
    assert "context" not in timeout
    assert "context" not in terminal
    assert observed["context"]["provider_refs"] == [
        {"provider": "example-provider", "request_id": "example-request-42"}
    ]
    assert artifact == b"Maintenance was approved.\n"
    assert timeout["integrity"]["content_hash"] == pel.hash_bytes(b'{"status":"timeout"}')
    assert observed["integrity"]["content_hash"] == pel.hash_bytes(
        "Check maintenance for Cafe\u0301.\n".encode("utf-8")
    )
    assert request["transformation"]["operation"] == "plan"
    assert result["transformation"]["operation"] == "retrieve"
    assert request["integrity"]["content_hash"] == pel.hash_bytes(
        b'{"event":"example-42","tool":"maintenance"}'
    )
    assert result["integrity"]["content_hash"] == pel.hash_bytes(b'{"maintenance":"approved"}')
    for record in (timeout, observed, terminal):
        assert record["transformation"]["hash_alg"] == "hmac-sha256"
        assert record["transformation"]["hash_key_id"] == "example-prompt-key"
    assert timeout["transformation"]["input_hash"] == observed["transformation"]["input_hash"]
    assert terminal["transformation"]["input_hash"] != timeout["transformation"]["input_hash"]
    assert b"Private synthetic" not in bundle
