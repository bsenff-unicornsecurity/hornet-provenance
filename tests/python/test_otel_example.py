"""Tests for the OpenTelemetry GenAI trace to CPL records example (HCPL-05-7c).

Runs the example as a subprocess against ``examples/otel/trace.json`` and
re-checks the emitted records against the raw trace with the SDK.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

pytest.importorskip("cryptography")

REPO = Path(__file__).resolve().parents[2]
EXAMPLE = REPO / "examples" / "otel" / "otel_to_cpl.py"
TRACE = REPO / "examples" / "otel" / "trace.json"

sys.path.insert(0, str(REPO / "src" / "python"))

from hornet_cpl import (  # noqa: E402
    ChainReport,
    MemoryRecordStore,
    collect,
    pel,
    verify_bundle,
)

PREFIX = "a1b2c3d4e5f600"
ROOT = PREFIX + "01"


def _load_module() -> ModuleType:
    name = "otel_to_cpl_example"
    if name in sys.modules:
        return sys.modules[name]  # type: ignore[return-value]
    spec = importlib.util.spec_from_file_location(name, EXAMPLE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # Registered before exec_module: the example's dataclass needs it.
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


MODULE = _load_module()


def _spans() -> list[MODULE.Span]:
    return MODULE.load_spans(TRACE)


def _attributes() -> dict[str, dict[str, str]]:
    spans = {s.span_id: s for s in _spans()}
    return {
        sid: {k: v for k, v in s.attributes.items() if isinstance(v, str)}
        for sid, s in spans.items()
    }


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(EXAMPLE), *args],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=REPO,
    )


def _no_leak(text: str) -> None:
    for span in _spans():
        for key, value in span.attributes.items():
            if key in MODULE.CONTENT_ATTRIBUTES and isinstance(value, str):
                assert value not in text, key
                assert json.dumps(value)[1:-1] not in text, key
    assert "A-1001" not in text
    assert "DHL" not in text


def test_example_subprocess_out(tmp_path: Path) -> None:
    result = _run([str(TRACE), "--out", str(tmp_path)])
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    out = result.stdout
    assert f"span {ROOT} 'invoke_agent order-assistant' -> " in out
    assert "agent compose inputs=4" in out
    assert "records: 5 from 6 spans" in out
    assert f"chain {ROOT}: 5 records, verified: True" in out
    assert f"chain {ROOT} with one record tampered, verified: False" in out
    assert "content attribute values in the records: 0\n" in out
    assert sorted(p.name for p in tmp_path.iterdir()) == [f"bundle-{ROOT}.json", "keys.json"]
    bundle_text = (tmp_path / f"bundle-{ROOT}.json").read_text("utf-8")
    _no_leak(bundle_text)
    _no_leak(out)


def test_example_no_out_writes_nothing(tmp_path: Path) -> None:
    result = _run([str(TRACE)])
    assert result.returncode == 0, result.stderr
    assert "verified: True" in result.stdout
    assert list(tmp_path.iterdir()) == []


def test_producer_types_and_operations(tmp_path: Path) -> None:
    _run([str(TRACE), "--out", str(tmp_path)])
    bundle = json.loads((tmp_path / f"bundle-{ROOT}.json").read_text("utf-8"))
    records = {r["extensions"]["x-otel-span"]["span_id"]: r for r in bundle["records"]}
    expected = {
        ROOT: ("agent", "compose"),
        PREFIX + "02": ("external_llm", "generate"),
        PREFIX + "04": ("tool", "retrieve"),
        PREFIX + "05": ("external_llm", "generate"),
        PREFIX + "06": ("local_llm", "generate"),
    }
    assert sorted(records) == sorted(expected)
    for span_id, (producer_type, operation) in expected.items():
        origin = records[span_id]["origin"]
        assert origin["producer_type"] == producer_type, span_id
        assert records[span_id]["transformation"]["operation"] == operation, span_id


def _recorded_parent(
    span: MODULE.Span, by_id: dict[str, MODULE.Span], mapped: set[str]
) -> str | None:
    parent = span.parent_span_id
    while parent is not None:
        if parent in mapped:
            return parent
        ancestor = by_id.get(parent)
        if ancestor is None:
            return None
        parent = ancestor.parent_span_id
    return None


def test_input_refs_match_recorded_children(tmp_path: Path) -> None:
    _run([str(TRACE), "--out", str(tmp_path)])
    bundle = json.loads((tmp_path / f"bundle-{ROOT}.json").read_text("utf-8"))
    records = {r["extensions"]["x-otel-span"]["span_id"]: r for r in bundle["records"]}
    spans = _spans()
    by_id = {s.span_id: s for s in spans}
    mapped = {
        s.span_id for s in spans if s.attributes.get("gen_ai.operation.name") in MODULE.MAPPING
    }
    for span in spans:
        if span.span_id not in mapped:
            continue
        children = [
            s.span_id
            for s in spans
            if s.span_id in mapped and _recorded_parent(s, by_id, mapped) == span.span_id
        ]
        expected = [
            ("cpl_record", records[cid]["record_id"], records[cid]["integrity"]["record_hash"])
            for cid in children
        ]
        got = [
            (ref["ref_type"], ref["ref_id"], ref["hash"])
            for ref in records[span.span_id]["input_refs"]
        ]
        assert got == expected, span.span_id


def test_hashes_bind_the_raw_content(tmp_path: Path) -> None:
    _run([str(TRACE), "--out", str(tmp_path)])
    bundle = json.loads((tmp_path / f"bundle-{ROOT}.json").read_text("utf-8"))
    records = {r["extensions"]["x-otel-span"]["span_id"]: r for r in bundle["records"]}
    attributes = _attributes()
    chat = records[PREFIX + "02"]["transformation"]
    assert chat.get("input_hash") == pel.prompt_hash(
        attributes[PREFIX + "02"]["gen_ai.input.messages"]
    )
    assert chat.get("system_prompt_hash") == pel.prompt_hash(
        attributes[PREFIX + "02"]["gen_ai.system_instructions"]
    )
    assert records[PREFIX + "02"]["integrity"]["content_hash"] == pel.content_hash(
        attributes[PREFIX + "02"]["gen_ai.output.messages"]
    )
    tool = records[PREFIX + "04"]["transformation"]
    assert tool.get("input_hash") == pel.prompt_hash(
        attributes[PREFIX + "04"]["gen_ai.tool.call.arguments"]
    )
    assert records[PREFIX + "04"]["integrity"]["content_hash"] == pel.content_hash(
        attributes[PREFIX + "04"]["gen_ai.tool.call.result"]
    )
    assert records[PREFIX + "06"]["integrity"]["content_hash"] == pel.content_hash("")


def _records_from_tmp(tmp_path: Path) -> tuple[dict[str, Any], bytes]:
    bundle = json.loads((tmp_path / f"bundle-{ROOT}.json").read_text("utf-8"))
    records = {r["extensions"]["x-otel-span"]["span_id"]: r for r in bundle["records"]}
    keys = (tmp_path / "keys.json").read_bytes()
    return records, keys


def test_bundle_verifies_and_rejects_tampering(tmp_path: Path) -> None:
    _run([str(TRACE), "--out", str(tmp_path)])
    records, keys = _records_from_tmp(tmp_path)
    store = MemoryRecordStore(records.values())
    bundle = collect(records[ROOT]["record_id"], store, "test-chain")
    report: ChainReport = verify_bundle(bundle, keys)
    assert report.valid, report.to_dict()
    assert sorted(report.retroactive_records) == sorted(
        record["record_id"] for record in bundle["records"]
    )
    for index in range(len(bundle["records"])):
        tampered = copy.deepcopy(bundle)
        tampered["records"][index]["origin"]["producer_id"] += "-tampered"
        bad = verify_bundle(tampered, keys)
        assert not bad.valid, index
        assert bad.error_code == "record_hash_mismatch", index
