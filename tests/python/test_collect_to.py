"""
Tests for the streaming bundle collection ``hornet_cpl.chain.collect_to``
(CPL 5.3, informative note on paged collection).

``collect_to`` must write exactly the JCS bytes of the bundle ``collect``
returns. The fixture is the ``chain-valid-review-loop-relations`` vector,
whose records are already in collect order, so the expected bytes are the
JCS bytes of that vector's bundle in every SDK.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from hornet_cpl import CPLEmitter, MemoryRecordStore, chain, pel

VECTOR = (
    Path(__file__).resolve().parents[2]
    / "test-vectors/v0.2/chain/positive/chain-valid-review-loop-relations.json"
)


def _bundle() -> dict[str, Any]:
    vector = json.loads(VECTOR.read_text(encoding="utf-8"))
    bundle: dict[str, Any] = json.loads(vector["bundle"]["utf8"])
    return bundle


class _PagedStore:
    """A store with ``get_many`` that records the size of every call."""

    def __init__(self, records: list[dict[str, Any]]) -> None:
        self._inner = MemoryRecordStore(records)
        self.calls: list[int] = []

    def get(self, record_id: str) -> dict[str, Any] | None:
        self.calls.append(1)
        return self._inner.get(record_id)

    def get_many(self, record_ids: list[str]) -> dict[str, Any]:
        self.calls.append(len(record_ids))
        found = {rid: self._inner.get(rid) for rid in record_ids}
        return {rid: record for rid, record in found.items() if record is not None}


@pytest.mark.parametrize("page_size", [1, 2, 3, 256])
def test_collect_to_writes_the_bundle_collect_returns(page_size: int) -> None:
    bundle = _bundle()
    records = bundle["records"]
    store = _PagedStore(records)
    out = io.BytesIO()
    count = chain.collect_to(records[-1], store, "answer.txt", out, page_size=page_size)
    assert count == len(records) == 8
    assert out.getvalue() == pel.canonicalize(bundle)
    assert out.getvalue() == pel.canonicalize(
        chain.collect(records[-1], MemoryRecordStore(records), "answer.txt")
    )
    assert max(store.calls) <= page_size


def test_collect_to_with_keys_and_a_get_only_store() -> None:
    bundle = _bundle()
    records = bundle["records"]
    keys = [{"key_id": "k", "algorithm": "ed25519", "public_key": "p"}]
    out = io.BytesIO()
    chain.collect_to(records[-1]["record_id"], MemoryRecordStore(records), "a", out, keys)
    expected = chain.collect(records[-1]["record_id"], MemoryRecordStore(records), "a", keys)
    assert out.getvalue() == pel.canonicalize(expected)


def test_collect_to_missing_ancestor_and_arguments() -> None:
    records = _bundle()["records"]
    with pytest.raises(chain.CollectError) as info:
        chain.collect_to(records[-1], MemoryRecordStore(records[3:]), "a", io.BytesIO())
    assert info.value.code == "missing_ancestor"
    with pytest.raises(ValueError):
        chain.collect_to(records[-1], MemoryRecordStore(records), "a", io.BytesIO(), page_size=0)
    with pytest.raises(ValueError):
        chain.collect_to(records[-1], MemoryRecordStore(records), "", io.BytesIO())


def test_collect_to_detects_a_store_that_changed_between_passes() -> None:
    emitter = CPLEmitter()
    root = emitter.emit(producer_type="tool", producer_id="t", operation="generate", content="a")
    tip = emitter.emit(
        producer_type="tool",
        producer_id="t",
        operation="compose",
        content="b",
        parent_records=[root],
    )
    other = emitter.emit(
        producer_type="tool",
        producer_id="t",
        operation="generate",
        content="c",
        record_id=root.record_id,
    )

    class _Flaky:
        def __init__(self) -> None:
            self.reads = 0

        def get(self, record_id: str) -> dict[str, Any] | None:
            self.reads += 1
            return (root if self.reads == 1 else other).to_dict()

    with pytest.raises(chain.CollectError) as info:
        chain.collect_to(tip, _Flaky(), "a", io.BytesIO())
    assert (info.value.code, info.value.record_id) == ("store_changed", root.record_id)
