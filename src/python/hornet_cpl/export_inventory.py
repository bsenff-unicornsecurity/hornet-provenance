"""Verify the signed inventory of an export's declared receipt set."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal, TypedDict

from .chain import BundleScopePolicy, ChainReport, _verify_bundle_chain
from .record import CPLRecord
from .validator import _RECORD_ID_RE, _is_hash, parse_strict

EXPORT_INVENTORY = "x-hcpl-export-inventory"


class InventoryEntry(TypedDict):
    """A record ID and record hash captured for the signed export."""

    record_id: str
    record_hash: str


@dataclass(frozen=True)
class InventoryResult:
    """The policy result for a bundle whose chain verified."""

    error_code: Literal["invalid_inventory", "inventory_mismatch", "terminal_mismatch"] | None = (
        None
    )
    missing: tuple[str, ...] = ()
    extra: tuple[str, ...] = ()
    hash_mismatch: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize to the cross-SDK inventory report."""
        return {
            "errorCode": self.error_code,
            "missing": list(self.missing),
            "extra": list(self.extra),
            "hashMismatch": list(self.hash_mismatch),
        }


@dataclass(frozen=True)
class ExportInventoryReport:
    """The combined verdict and its independent chain and policy reports."""

    valid: bool
    chain: ChainReport
    inventory: InventoryResult | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the reports without changing the CPL chain format."""
        return {
            "valid": self.valid,
            "chain": self.chain.to_dict(),
            "inventory": (self.inventory.to_dict() if self.inventory is not None else None),
        }


def build_export_inventory(records: Iterable[CPLRecord]) -> list[InventoryEntry]:
    """Capture the expected ancestor IDs and hashes before emitting an export."""
    entries: list[InventoryEntry] = [
        {"record_id": record.record_id, "record_hash": record.integrity.record_hash}
        for record in records
    ]
    if len({entry["record_id"] for entry in entries}) != len(entries):
        raise ValueError("duplicate record in export inventory")
    return sorted(entries, key=lambda entry: entry["record_id"])


def _read_inventory(value: Any, terminal_id: str, max_records: int) -> dict[str, str] | None:
    if not isinstance(value, list) or len(value) > max_records:
        return None
    expected: dict[str, str] = {}
    for item in value:
        if not isinstance(item, dict) or item.keys() != {"record_id", "record_hash"}:
            return None
        record_id, record_hash = item["record_id"], item["record_hash"]
        if (
            not isinstance(record_id, str)
            or _RECORD_ID_RE.fullmatch(record_id) is None
            or record_id == terminal_id
            or record_id in expected
            or not _is_hash(record_hash)
        ):
            return None
        expected[record_id] = record_hash
    return expected


def verify_export_inventory(
    bundle: bytes,
    trust: Any,
    *,
    artifact: bytes | bytearray | None = None,
    limits: dict[str, int] | None = None,
    scope_policy: BundleScopePolicy | None = None,
    expected_terminal: tuple[str, str] | None = None,
    include_unchecked_inputs: bool = False,
    require_inventory: bool = True,
) -> ExportInventoryReport:
    """Verify CPL and compare the signed inventory with the export's ancestry.

    Bundle bytes are immutable, so both verifications examine the same input.
    The result attests to the selected signer's declared inventory for this
    export. Events absent from that declaration are outside the comparison.
    """
    if not isinstance(bundle, bytes):
        raise TypeError("export bundle must be bytes")
    # Use the actual buffer even if a bytes subclass overrides conversion.
    if type(bundle) is not bytes:
        bundle = memoryview(bundle).tobytes()
    if expected_terminal is not None and (
        _RECORD_ID_RE.fullmatch(expected_terminal[0]) is None or not _is_hash(expected_terminal[1])
    ):
        raise ValueError("expected terminal requires a record ID and SHA-256 record hash")
    chain = _verify_bundle_chain(
        bundle, trust, artifact, limits, None, include_unchecked_inputs, scope_policy
    )
    if not chain.valid:
        return ExportInventoryReport(False, chain, None)
    records = parse_strict(bundle, chain.limits["max_nesting_depth"])["records"]
    terminal = records[-1]
    if expected_terminal is not None and expected_terminal != (
        terminal["record_id"],
        terminal["integrity"]["record_hash"],
    ):
        return ExportInventoryReport(False, chain, InventoryResult("terminal_mismatch"))
    scope_valid = chain.scope_policy is None or chain.scope_policy.valid
    if not require_inventory:
        return ExportInventoryReport(scope_valid, chain, None)
    expected = _read_inventory(
        terminal.get("extensions", {}).get(EXPORT_INVENTORY),
        terminal["record_id"],
        chain.limits["max_records"] - 1,
    )
    if expected is None or chain.records[-1]["signed"] is not True:
        return ExportInventoryReport(False, chain, InventoryResult("invalid_inventory"))

    actual = {record["record_id"]: record["integrity"]["record_hash"] for record in records[:-1]}
    missing = tuple(sorted(expected.keys() - actual.keys()))
    extra = tuple(sorted(actual.keys() - expected.keys()))
    hash_mismatch = tuple(
        sorted(
            record_id
            for record_id in expected.keys() & actual.keys()
            if expected[record_id] != actual[record_id]
        )
    )
    valid = not (missing or extra or hash_mismatch)
    return ExportInventoryReport(
        valid and scope_valid,
        chain,
        InventoryResult(None if valid else "inventory_mismatch", missing, extra, hash_mismatch),
    )
