"""
Chain collection and bundle verification (CPL sections 4 and 5).

This module implements the producer side of CPL 5.3 (:func:`collect`,
and :func:`collect_to`, which streams the same bundle bytes with only the
record ids in memory, backed by the record stores :class:`MemoryRecordStore`
and :class:`DirectoryRecordStore`) and the verifier side of CPL 5.4: load the
verifier's key file, apply the bundle size and strict-parse rules (PEL
2.2), check the bundle shape of CPL 5.1, and run the chain verification
algorithm of CPL 4.5 with the report shape of CPL 4.6.

All hashing and canonicalization comes from :mod:`hornet_cpl.pel`, trust
loading from :mod:`hornet_cpl.trust` (via :func:`hornet_cpl.validator.load_trust`),
and every per-record check from :mod:`hornet_cpl.validator`; this module
hashes nothing itself. Every walk over records is iterative (explicit
stacks and a heap), so a chain of 100000 records neither recurses nor does
quadratic work.

:func:`verify_bundle` never raises for a bundle, a trust argument, an
artifact or a valid limit set: every input yields a
:class:`ChainReport`. A malformed *limits* mapping (CPL 4.4: unknown
name, a value that is not a positive int, or ``max_nesting_depth`` above
256) is a caller error and raises :class:`ValueError` before anything
else.
"""

from __future__ import annotations

import heapq
import json
import os
import re
from dataclasses import dataclass, field, replace
from typing import Any, Protocol, runtime_checkable

from . import pel
from .signing import PELError, _declared_signing
from .trust import load_key_file
from .types import EXT_PATTERN
from .validator import (
    _validate_record,
    check_value,
    document_order_key,
    load_trust,
    parse_strict,
    pointer,
)

__all__ = [
    "BUNDLE_VERSION",
    "DEFAULT_LIMITS",
    "SIGNING_PROFILES",
    "BundleScopePolicy",
    "BundleScopeResult",
    "ChainReport",
    "ScopedBundleReport",
    "CollectError",
    "DirectoryRecordStore",
    "MemoryRecordStore",
    "DEFAULT_PAGE_SIZE",
    "RecordStore",
    "UncheckedInput",
    "collect",
    "collect_to",
    "verify_bundle",
    "verify_scoped_bundle",
]

#: The bundle format version (CPL 5.1).
BUNDLE_VERSION: str = "0.2"

#: The default limits of CPL 4.4.
DEFAULT_LIMITS: dict[str, int] = {
    "max_bundle_bytes": 268435456,
    "max_records": 100000,
    "max_record_bytes": 1048576,
    "max_input_refs": 1024,
    "max_nesting_depth": 256,
}

#: Records fetched per store call by :func:`collect_to` (CPL 5.3, note).
DEFAULT_PAGE_SIZE: int = 256

#: The signing profiles of CPL 3.14 a chain verifier can accept (CPL 4.5).
SIGNING_PROFILES: tuple[str, ...] = ("signed", "chained-only")

# The five limit names of CPL 4.4, in table order.
_LIMIT_NAMES: tuple[str, ...] = (
    "max_bundle_bytes",
    "max_records",
    "max_record_bytes",
    "max_input_refs",
    "max_nesting_depth",
)

# A bundle ``subject.content_hash`` pattern (CPL 5.1).
_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

# The bundle members of CPL 5.1.
_BUNDLE_MEMBERS = frozenset({"bundle_version", "subject", "records", "keys"})
_SUBJECT_MEMBERS = frozenset({"name", "content_hash"})


def _new_container_like(value: Any) -> Any:
    """Return an empty ``dict`` or ``list`` matching *value*'s container kind."""
    return {} if isinstance(value, dict) else []


def _deep_copy(value: Any) -> Any:
    """Return a deep copy of the JSON value *value*.

    The walk is iterative (an explicit stack) so a value of any depth
    cannot raise ``RecursionError``. Containers that are shared by several
    references are copied once and reused (the ``copies`` map is keyed by
    the id of the *original* object).
    """
    if not isinstance(value, (dict, list)):
        return value
    root = _new_container_like(value)
    copies: dict[int, Any] = {id(value): root}
    stack: list[tuple[Any, Any]] = [(value, root)]
    while stack:
        original, built = stack.pop()
        items = original.items() if isinstance(original, dict) else enumerate(original)
        for index, item in items:
            if not isinstance(item, (dict, list)):
                if isinstance(built, dict):
                    built[index] = item
                else:
                    built.append(item)
                continue
            existing = copies.get(id(item))
            if existing is None:
                fresh = _new_container_like(item)
                copies[id(item)] = fresh
                if isinstance(built, dict):
                    built[index] = fresh
                else:
                    built.append(fresh)
                stack.append((item, fresh))
            else:
                if isinstance(built, dict):
                    built[index] = existing
                else:
                    built.append(existing)
    return root


def _is_dict(value: Any) -> bool:
    """Return True when *value* is a ``dict``."""
    return isinstance(value, dict)


def _record_id_of(record: Any) -> str | None:
    """Return ``record_id`` of *record* when it is a string, else ``None``."""
    if not isinstance(record, dict):
        return None
    value = record.get("record_id")
    return value if isinstance(value, str) else None


def _is_retroactive(record: Any) -> bool:
    """Return True when *record* is a retroactive record (CPL 4.3).

    That is: *record* is an object whose ``extensions`` is an object
    containing ``x-hcpl-retroactive``.
    """
    if not isinstance(record, dict):
        return False
    extensions = record.get("extensions")
    return isinstance(extensions, dict) and "x-hcpl-retroactive" in extensions


def _cpl_ref_ids(record: Any) -> list[str]:
    """Return the distinct ``ref_id`` strings of the ``cpl_record`` entries
    of ``record.input_refs``, in entry order (CPL 4.2)."""
    if not isinstance(record, dict):
        return []
    refs = record.get("input_refs")
    if not isinstance(refs, list):
        return []
    found: list[str] = []
    seen: set[str] = set()
    for entry in refs:
        if not isinstance(entry, dict) or entry.get("ref_type") != "cpl_record":
            continue
        ref_id = entry.get("ref_id")
        if isinstance(ref_id, str) and ref_id not in seen:
            seen.add(ref_id)
            found.append(ref_id)
    return found


def _record_content_hash(record: Any) -> str | None:
    """Return ``integrity.content_hash`` of *record* when it is a string."""
    if not isinstance(record, dict):
        return None
    integrity = record.get("integrity")
    if not isinstance(integrity, dict):
        return None
    value = integrity.get("content_hash")
    return value if isinstance(value, str) else None


@runtime_checkable
class RecordStore(Protocol):
    """A lookup from a ``record_id`` to the stored record (CPL 5.3).

    A store may also offer ``get_many(record_ids)``, returning a mapping
    from each found ``record_id`` to its record (absent ids omitted);
    :func:`collect_to` then fetches a page of records per call instead of
    one.
    """

    def get(self, record_id: str) -> dict[str, Any] | None:
        """Return the record with ``record_id``, or ``None`` when absent."""
        ...


class MemoryRecordStore:
    """An in-memory :class:`RecordStore` keyed by ``record_id``.

    Records are stored as deep copies: a :meth:`get` returns a fresh deep
    copy, so mutating the result never affects the store.
    """

    def __init__(self, records: Any = ()) -> None:
        """Create the store, optionally pre-populated from *records*.

        Args:
            records: An iterable of records; each is a ``dict`` or an
                object with a ``to_dict()`` method (for example a
                :class:`hornet_cpl.record.CPLRecord`), keyed by its string
                ``record_id``.

        Raises:
            ValueError: if a record has no string ``record_id``.
        """
        self._records: dict[str, dict[str, Any]] = {}
        for record in records:
            self.put(record)

    def put(self, record: Any) -> None:
        """Store *record* (a ``dict`` or anything with ``to_dict()``).

        The record is keyed by its string ``record_id`` and deep-copied. This
        replaces an existing ID. For an outbox, use an atomic write-once
        store with the put-if-absent-or-identical rule in the model-turn example.

        Raises:
            TypeError: if the record is not a ``dict`` (or an object with a
                ``to_dict()`` method) or has no string ``record_id``.
        """
        data = record.to_dict() if hasattr(record, "to_dict") else record
        if not isinstance(data, dict):
            raise TypeError("a record must be a dict or carry a to_dict() method")
        record_id = data.get("record_id")
        if not isinstance(record_id, str):
            raise TypeError("a record must carry a string record_id")
        self._records[record_id] = _deep_copy(data)

    def get(self, record_id: str) -> dict[str, Any] | None:
        """Return a deep copy of the stored record, or ``None``."""
        data = self._records.get(record_id)
        return _deep_copy(data) if data is not None else None


class DirectoryRecordStore:
    """A :class:`RecordStore` backed by one ``.json`` file per record.

    :meth:`put` writes ``pel.canonicalize(record)`` to
    ``<path>/<record_id with ':' replaced by '_'>.json``. :meth:`get`
    first reads the file named after *record_id*; when it is absent it
    returns the first ``*.json`` file in the directory (sorted by name)
    whose value is an object carrying that ``record_id``; unreadable or
    unparsable files are skipped.
    """

    def __init__(self, path: str) -> None:
        """Create the store rooted at directory *path* (created on put).

        Args:
            path: The directory that holds one file per record.
        """
        self._path = path

    def put(self, record: Any) -> None:
        """Write *record* to its file (creating the directory).

        Args:
            record: A ``dict`` or an object with a ``to_dict()`` method.

        Raises:
            TypeError: if the record is not a ``dict`` (or an object with a
                ``to_dict()`` method) or has no string ``record_id``.
        """
        data = record.to_dict() if hasattr(record, "to_dict") else record
        if not isinstance(data, dict):
            raise TypeError("a record must be a dict or carry a to_dict() method")
        record_id = data.get("record_id")
        if not isinstance(record_id, str):
            raise TypeError("a record must carry a string record_id")
        os.makedirs(self._path, exist_ok=True)
        filename = record_id.replace(":", "_") + ".json"
        with open(os.path.join(self._path, filename), "wb") as handle:
            handle.write(pel.canonicalize(data))

    def get(self, record_id: str) -> dict[str, Any] | None:
        """Return the parsed record for *record_id*, or ``None``."""
        candidate = os.path.join(self._path, record_id.replace(":", "_") + ".json")
        value = self._read(candidate)
        if value is not None and isinstance(value, dict) and value.get("record_id") == record_id:
            copied: dict[str, Any] = _deep_copy(value)
            return copied
        try:
            names = sorted(name for name in os.listdir(self._path) if name.endswith(".json"))
        except OSError:
            return None
        for name in names:
            value = self._read(os.path.join(self._path, name))
            if (
                value is not None
                and isinstance(value, dict)
                and value.get("record_id") == record_id
            ):
                copied = _deep_copy(value)
                return copied
        return None

    def _read(self, filename: str) -> Any:
        """Return ``parse_strict`` of *filename*, or ``None`` on any failure."""
        try:
            with open(filename, "rb") as handle:
                data = handle.read()
        except OSError:
            return None
        try:
            return parse_strict(data)
        except Exception:  # noqa: BLE001 - unparsable files are skipped
            return None


class CollectError(ValueError):
    """A :func:`collect` or :func:`collect_to` failure (CPL 5.3).

    Attributes:
        code: ``"missing_ancestor"`` or ``"cycle_detected"``; also
            ``"store_changed"`` from :func:`collect_to`.
        record_id: The record at fault: the missing ancestor, or the
            smallest stuck ``record_id`` when a cycle is detected.
    """

    def __init__(self, code: str, record_id: str, message: str = "") -> None:
        """Create the error with *code* and the offending *record_id*."""
        text = message or f"{code}: {record_id}"
        super().__init__(text)
        self.code = code
        self.record_id = record_id


def _collect_ancestry(terminal: dict[str, Any], store: RecordStore) -> list[dict[str, Any]]:
    """Gather the terminal record and its complete ancestry (CPL 5.3).

    Follows the ``cpl_record`` ``input_refs`` ``ref_id``s through *store*
    with an explicit stack (each record once) and returns the records in
    Kahn order from the roots, ties broken by ascending ``record_id``.

    The terminal record is given, so its ``record_id`` is treated as
    already resolved before the walk (CPL 5.3, informative note): a
    ``cpl_record`` ``ref_id`` equal to it is never looked up in *store*
    and the terminal record as given is used, never a store copy. The
    Kahn ordering then reports the back-reference as ``cycle_detected``,
    as for any cycle.

    Raises:
        CollectError: with code ``"missing_ancestor"`` when a referenced
            record is absent from the store, or ``"cycle_detected"`` when
            the reference graph has a cycle (including a reference back
            to the terminal record; ``record_id`` is the smallest stuck
            id).
    """
    if not isinstance(terminal, dict):
        raise CollectError(
            "missing_ancestor", str(terminal), "the terminal record is not an object"
        )
    terminal_id = _record_id_of(terminal)
    records: dict[str, dict[str, Any]] = {}
    seen: set[str] = set()
    # The terminal's id is already resolved: a cpl_record ref_id equal to
    # it is never looked up in the store, and the terminal as given is
    # used, never a store copy (CPL 5.3, informative note).
    enqueued: set[str] = {terminal_id} if terminal_id is not None else set()
    stack: list[dict[str, Any]] = [terminal]
    while stack:
        record = stack.pop()
        record_id = _record_id_of(record)
        if record_id is None or record_id in seen:
            continue
        seen.add(record_id)
        records[record_id] = record
        for ref_id in _cpl_ref_ids(record):
            if ref_id in enqueued:
                continue
            enqueued.add(ref_id)
            parent = store.get(ref_id)
            if parent is None:
                raise CollectError("missing_ancestor", ref_id)
            records[ref_id] = parent
            stack.append(parent)

    indegree: dict[str, int] = {}
    children: dict[str, list[str]] = {record_id: [] for record_id in records}
    for record_id, record in records.items():
        parents = _cpl_ref_ids(record)
        indegree[record_id] = len(parents)
        for parent_id in parents:
            children[parent_id].append(record_id)

    roots = [record_id for record_id, count in indegree.items() if count == 0]
    order = _kahn_order(roots, children, indegree)
    if len(order) != len(records):
        stuck = min(
            record_id for record_id, count in indegree.items() if record_id not in frozenset(order)
        )
        raise CollectError("cycle_detected", stuck)
    return [records[record_id] for record_id in order]


def _kahn_order(
    roots: list[str],
    children: dict[str, list[str]],
    indegree: dict[str, int],
) -> list[str]:
    """Return the Kahn order from *roots*, ties broken by ascending id.

    A min-heap over the ready ids keeps the smallest ``record_id`` first;
    the walk is a simple heap loop, never a recursive one.
    """
    remaining: dict[str, int] = dict(indegree)
    ready: list[str] = list(roots)
    heapq.heapify(ready)
    order: list[str] = []
    while ready:
        record_id = heapq.heappop(ready)
        order.append(record_id)
        for child in children.get(record_id, ()):
            count = remaining[child] - 1
            remaining[child] = count
            if count == 0:
                heapq.heappush(ready, child)
    return order


def collect(
    subject: Any,
    store: RecordStore,
    name: str,
    keys: Any = None,
) -> dict[str, Any]:
    """Collect a complete bundle for the subject chain (CPL 5.3).

    Args:
        subject: The terminal record (a ``dict`` or an object with a
            ``to_dict()`` method) or its ``record_id`` string, which is
            looked up in *store* (absent: ``CollectError``
            ``missing_ancestor`` for it).
        store: The record store to follow ``cpl_record`` references through.
        name: The ``subject.name`` of the bundle; a non-empty string.
        keys: Optional ``keys`` member for the bundle (a deep copy is
            stored); omitted from the bundle when ``None``.

    Returns:
        ``{"bundle_version": "0.2", "subject": {"name",
        "content_hash"}, "records": [...]}`` with the records in Kahn
        order from the roots, ties broken by ascending ``record_id``; the
        terminal record is last, and ``content_hash`` is its
        ``integrity.content_hash``.

    The subject is given, so it is always present (CPL 5.3, informative
    note): a ``cpl_record`` reference back to it from one of its
    ancestors (or from itself) is a cycle (``cycle_detected``, even when
    *store* does not hold the subject), and the subject as given is used
    in the bundle, never a copy looked up in *store*.

    Raises:
        ValueError: if *name* is not a non-empty string, or a record has
            no string ``record_id``.
        TypeError: if the subject resolves to something that is neither a
            record object nor a ``dict``.
        CollectError: ``missing_ancestor`` when a referenced record (or
            the subject id) is absent from *store*, ``cycle_detected``
            when the reference graph has a cycle (``record_id`` is the
            smallest stuck id).
    """
    if not isinstance(name, str) or not name:
        raise ValueError("name must be a non-empty string")
    terminal: Any = subject
    if isinstance(subject, str):
        terminal = store.get(subject)
        if terminal is None:
            raise CollectError("missing_ancestor", subject)
    if hasattr(terminal, "to_dict"):
        terminal = terminal.to_dict()
    if not isinstance(terminal, dict):
        raise TypeError("the subject must be a record, a record_id or a dict")
    ordered = _collect_ancestry(terminal, store)
    bundle: dict[str, Any] = {
        "bundle_version": BUNDLE_VERSION,
        "subject": {"name": name, "content_hash": _record_content_hash(terminal)},
        "records": [_deep_copy(record) for record in ordered],
    }
    if keys is not None:
        bundle["keys"] = _deep_copy(keys)
    return bundle


def _fetch_page(store: Any, record_ids: list[str]) -> dict[str, Any]:
    """Fetch *record_ids* from *store*: one ``get_many`` call when the store
    has one, otherwise one ``get`` per id. Absent ids are omitted."""
    get_many = getattr(store, "get_many", None)
    if callable(get_many):
        found = get_many(list(record_ids))
        return {rid: found[rid] for rid in record_ids if rid in found and found[rid] is not None}
    out: dict[str, Any] = {}
    for record_id in record_ids:
        record = store.get(record_id)
        if record is not None:
            out[record_id] = record
    return out


def _record_hash_of(record: Any) -> Any:
    """Return ``integrity.record_hash`` of *record*, or ``None``."""
    integrity = record.get("integrity") if isinstance(record, dict) else None
    return integrity.get("record_hash") if isinstance(integrity, dict) else None


def collect_to(
    subject: Any,
    store: RecordStore,
    name: str,
    out: Any,
    keys: Any = None,
    page_size: int = DEFAULT_PAGE_SIZE,
) -> int:
    """Write the bundle :func:`collect` would return to *out*, without
    holding the records in memory (CPL 5.3).

    Two passes over *store*. The first walks the ancestry a page at a time
    and keeps, per record, only its ``cpl_record`` parent ids and its
    ``integrity.record_hash``; the Kahn order is computed from those. The
    second fetches the records again, a page at a time in that order, and
    writes each one's JCS bytes as it arrives. For a terminal record with a
    string ``record_id`` the bytes written are exactly
    ``pel.canonicalize(collect(subject, store, name, keys))``.

    Args:
        subject: The terminal record or its ``record_id`` (as for
            :func:`collect`).
        store: The record store; ``get(record_id)`` is required and
            ``get_many(record_ids)`` is used when present.
        name: The ``subject.name`` of the bundle; a non-empty string.
        out: A binary writer: anything with ``write(bytes)``.
        keys: Optional ``keys`` member for the bundle.
        page_size: Records fetched per store call; a positive ``int``.

    Returns:
        The number of records written.

    Raises:
        ValueError: if *name* is not a non-empty string or *page_size* is not
            a positive ``int``.
        TypeError: if the subject is neither a record nor a ``dict``.
        CollectError: ``missing_ancestor`` (the smallest missing id of the
            first page that misses one), ``cycle_detected`` (as for
            :func:`collect`), or ``store_changed`` when a record read in the
            second pass is absent or differs, by ``record_hash`` or parents,
            from the first pass (nothing consistent can be written then;
            *out* holds a partial bundle).
    """
    if not isinstance(name, str) or not name:
        raise ValueError("name must be a non-empty string")
    if isinstance(page_size, bool) or not isinstance(page_size, int) or page_size < 1:
        raise ValueError("page_size must be a positive int")
    terminal: Any = subject
    if isinstance(subject, str):
        terminal = store.get(subject)
        if terminal is None:
            raise CollectError("missing_ancestor", subject)
    if hasattr(terminal, "to_dict"):
        terminal = terminal.to_dict()
    if not isinstance(terminal, dict):
        raise TypeError("the subject must be a record, a record_id or a dict")
    terminal_id = _record_id_of(terminal)
    if terminal_id is None:
        raise CollectError(
            "missing_ancestor", str(terminal_id), "the terminal record has no record_id"
        )

    # Pass 1: parents and record hashes only, a page at a time.
    parents: dict[str, list[str]] = {}
    hashes: dict[str, Any] = {}
    enqueued: set[str] = {terminal_id}
    pending: list[str] = []

    def ingest(record_id: str, record: Any) -> None:
        refs = _cpl_ref_ids(record)
        parents[record_id] = refs
        hashes[record_id] = _record_hash_of(record)
        for ref_id in refs:
            if ref_id not in enqueued:
                enqueued.add(ref_id)
                pending.append(ref_id)

    ingest(terminal_id, terminal)
    while pending:
        page, pending[:] = pending[:page_size], pending[page_size:]
        fetched = _fetch_page(store, page)
        missing = sorted(record_id for record_id in page if record_id not in fetched)
        if missing:
            raise CollectError("missing_ancestor", missing[0])
        for record_id in page:
            ingest(record_id, fetched[record_id])

    children: dict[str, list[str]] = {record_id: [] for record_id in parents}
    indegree: dict[str, int] = {}
    for record_id, refs in parents.items():
        indegree[record_id] = len(refs)
        for parent_id in refs:
            children[parent_id].append(record_id)
    roots = [record_id for record_id, count in indegree.items() if count == 0]
    order = _kahn_order(roots, children, indegree)
    if len(order) != len(parents):
        placed = frozenset(order)
        raise CollectError("cycle_detected", min(rid for rid in parents if rid not in placed))

    # Pass 2: the JCS bytes of the bundle, members in JCS order
    # (bundle_version, keys, records, subject), records streamed.
    out.write(b'{"bundle_version":' + pel.canonicalize(BUNDLE_VERSION))
    if keys is not None:
        out.write(b',"keys":' + pel.canonicalize(keys))
    out.write(b',"records":[')
    for start in range(0, len(order), page_size):
        page = order[start : start + page_size]
        fetched = _fetch_page(store, [rid for rid in page if rid != terminal_id])
        for index, record_id in enumerate(page):
            record = terminal if record_id == terminal_id else fetched.get(record_id)
            if (
                not isinstance(record, dict)
                or _record_hash_of(record) != hashes[record_id]
                or _cpl_ref_ids(record) != parents[record_id]
            ):
                raise CollectError("store_changed", record_id)
            separator = b"," if start + index > 0 else b""
            out.write(separator + pel.canonicalize(record))
    subject_member = {"name": name, "content_hash": _record_content_hash(terminal)}
    out.write(b'],"subject":' + pel.canonicalize(subject_member) + b"}")
    return len(order)


@dataclass(frozen=True)
class UncheckedInput:
    """An external input reference whose referenced bytes were not compared."""

    record_id: str
    input_index: int
    ref_type: str
    ref_id: str


@dataclass(frozen=True)
class BundleScopePolicy:
    """Require a string field in a signed extension of every record."""

    extension: str | None = None
    field: str | None = None
    expected_value: str | None = None
    signer_id: str | None = None

    def __post_init__(self) -> None:
        fields = (self.extension, self.field, self.expected_value)
        scoped = any(value is not None for value in fields)
        if scoped and (
            not isinstance(self.extension, str)
            or EXT_PATTERN.fullmatch(self.extension) is None
            or not self.field
            or not self.expected_value
            or not isinstance(self.field, str)
            or not isinstance(self.expected_value, str)
        ):
            raise ValueError("scope policy requires an extension name and non-empty string values")
        if (not scoped and self.signer_id is None) or (
            self.signer_id is not None
            and (not isinstance(self.signer_id, str) or not self.signer_id)
        ):
            raise ValueError("scope policy requires a non-empty signer or extension")


@dataclass(frozen=True)
class BundleScopeResult:
    """An application policy result, separate from the CPL 4.6 report."""

    valid: bool
    error_code: str | None = None
    error_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the application policy result."""
        return {"valid": self.valid, "errorCode": self.error_code, "errorPath": self.error_path}


@dataclass(frozen=True)
class ChainReport:
    """The verification report (CPL 4.6).

    Attributes:
        valid: True only when every step of the verification passed.
        error_code: The failing step's code, or ``None`` when valid.
        error_path: The RFC 6901 JSON Pointer into the bundle, or ``None``
            when valid or when the code is ``invalid_key_file``.
        records: One entry per bundle record in order (``record_id``,
            ``retroactive`` plus the PEL 5.3 result), when the chain
            verification reached its step 2; otherwise empty.
        retroactive_records: The ``record_id``s of the retroactive
            records in list order, when step 2 was reached; otherwise
            empty.
        artifact_checked: True only when artifact bytes were supplied and
            the artifact step (4.5 step 10) was reached (also when it
            fails).
        limits: The limits actually applied, by the names of CPL 4.4.
        unchecked_inputs: External inputs in record and input order after
            successful verification with coverage requested. None means
            coverage was not requested or verification failed. This SDK
            metadata is outside the CPL 4.6 serialized report.
        scope_policy: Signed application scope result on a valid chain,
            also separate from the CPL 4.6 serialized report.
    """

    valid: bool
    error_code: str | None
    error_path: str | None
    records: tuple[dict[str, Any], ...] = ()
    retroactive_records: tuple[str, ...] = ()
    artifact_checked: bool = False
    limits: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_LIMITS))
    unchecked_inputs: tuple[UncheckedInput, ...] | None = None
    scope_policy: BundleScopeResult | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return the CPL 4.6 object: exactly the seven members, in order."""
        return {
            "valid": self.valid,
            "error_code": self.error_code,
            "error_path": self.error_path,
            "records": [dict(entry) for entry in self.records],
            "retroactive_records": list(self.retroactive_records),
            "artifact_checked": self.artifact_checked,
            "limits": dict(self.limits),
        }


@dataclass(frozen=True)
class ScopedBundleReport:
    """The combined verdict and its separate chain and scope results."""

    valid: bool
    chain: ChainReport
    scope_policy: BundleScopeResult | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the combined verdict without altering the chain report."""
        return {
            "valid": self.valid,
            "chain": self.chain.to_dict(),
            "scopePolicy": self.scope_policy.to_dict() if self.scope_policy is not None else None,
        }


def _scope_result(
    records: list[Any], entries: tuple[dict[str, Any], ...], policy: BundleScopePolicy
) -> BundleScopeResult:
    for index, (record, entry) in enumerate(zip(records, entries)):
        if entry["signed"] is not True:
            return BundleScopeResult(
                False, "unsigned_record", f"/records/{index}/integrity/signature"
            )
        if policy.extension is not None and policy.field is not None:
            extensions = record.get("extensions")
            extension = extensions.get(policy.extension) if isinstance(extensions, dict) else None
            if (
                not isinstance(extension, dict)
                or extension.get(policy.field) != policy.expected_value
            ):
                path = pointer(("records", index, "extensions", policy.extension, policy.field))
                return BundleScopeResult(False, "extension_mismatch", path)
        signer = record["integrity"]["signature"]["signer_id"]
        if policy.signer_id is not None and signer != policy.signer_id:
            return BundleScopeResult(
                False, "signer_mismatch", f"/records/{index}/integrity/signature/signer_id"
            )
    return BundleScopeResult(True)


def _report(
    valid: bool,
    error_code: str | None,
    error_path: str | None,
    limits: dict[str, int],
    records: tuple[dict[str, Any], ...] = (),
    retroactive: tuple[str, ...] = (),
    artifact_checked: bool = False,
    unchecked_inputs: tuple[UncheckedInput, ...] | None = None,
    scope_policy: BundleScopeResult | None = None,
) -> ChainReport:
    """Build a :class:`ChainReport` (a fresh *limits* copy is stored)."""
    return ChainReport(
        valid=valid,
        error_code=error_code,
        error_path=error_path,
        records=records,
        retroactive_records=retroactive,
        artifact_checked=artifact_checked,
        limits=dict(limits),
        unchecked_inputs=unchecked_inputs,
        scope_policy=scope_policy,
    )


def _valid_limits(overrides: Any) -> dict[str, int]:
    """Merge *overrides* into the defaults, enforcing the CPL 4.4 rules.

    ``None`` yields the defaults unchanged.

    Raises:
        ValueError: a caller error, raised before anything else -- when
            *overrides* is not a mapping, when it names a member other
            than the five of CPL 4.4, when a value is not a positive
            ``int`` (``bool`` excluded), or when ``max_nesting_depth``
            is greater than 256 (it may be lowered, never raised).
    """
    if overrides is None:
        return dict(DEFAULT_LIMITS)
    if not isinstance(overrides, dict):
        # Spec-mandated ValueError (a caller error), so not a TypeError.
        raise ValueError("limits must be a mapping of limit names to positive ints")  # noqa: TRY004
    limits = dict(DEFAULT_LIMITS)
    for name, value in overrides.items():
        if name not in _LIMIT_NAMES:
            raise ValueError(f"unknown limit {name!r}")
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"limit {name!r} must be a positive int, got {value!r}")
        limits[name] = value
    if limits["max_nesting_depth"] > pel.MAX_NESTING_DEPTH:
        raise ValueError(f"max_nesting_depth may not exceed {pel.MAX_NESTING_DEPTH} (CPL 4.4)")
    return limits


def _find_key_entry(entry: Any) -> str | None:
    """Return ``key_id`` when *entry* is a valid key-file entry (PEL 5.1),
    else ``None`` (the entry is validated by loading ``[entry]`` as a file)."""
    if not isinstance(entry, dict):
        return None
    key_id = entry.get("key_id")
    if not isinstance(key_id, str) or not key_id:
        return None
    try:
        load_key_file(json.dumps([entry]))
    except Exception:  # noqa: BLE001 - a malformed entry fails the shape
        return None
    return key_id


def _shape_findings(bundle: dict[str, Any]) -> list[tuple[tuple[Any, ...], str]]:
    """Collect every shape violation of *bundle* (CPL 5.4 step 5).

    Returns the findings as ``(path tokens, pointer)`` pairs; the caller
    picks the first in document order. Record contents are not checked
    here.
    """
    findings: list[tuple[tuple[Any, ...], str]] = []
    for member in bundle:
        if member not in _BUNDLE_MEMBERS:
            findings.append(((member,), pointer((member,))))
    subject = bundle.get("subject")
    if not isinstance(subject, dict):
        findings.append((("subject",), "/subject"))
    else:
        for member in subject:
            if member not in _SUBJECT_MEMBERS:
                findings.append((("subject", member), pointer(("subject", member))))
        name = subject.get("name")
        if not isinstance(name, str) or not name:
            findings.append((("subject", "name"), "/subject/name"))
        content_hash = subject.get("content_hash")
        if not isinstance(content_hash, str) or _HASH_RE.fullmatch(content_hash) is None:
            findings.append((("subject", "content_hash"), "/subject/content_hash"))
    records = bundle.get("records")
    if not isinstance(records, list) or not records:
        findings.append((("records",), "/records"))
    else:
        for index, record in enumerate(records):
            if not isinstance(record, dict):
                findings.append((("records", index), pointer(("records", index))))
    if "keys" in bundle:
        keys = bundle["keys"]
        if not isinstance(keys, list):
            findings.append((("keys",), "/keys"))
        else:
            seen: set[str] = set()
            for index, entry in enumerate(keys):
                key_id = _find_key_entry(entry)
                if key_id is None or key_id in seen:
                    findings.append((("keys", index), pointer(("keys", index))))
                else:
                    seen.add(key_id)
    return findings


def _accepted_profiles(accept_profiles: Any) -> frozenset[str]:
    """Return the accepted signing profiles (CPL 4.5): ``signed`` plus every
    name in *accept_profiles* (``None``: none).

    Raises:
        ValueError: when *accept_profiles* is not ``None`` or an iterable
            (not a string) of names from :data:`SIGNING_PROFILES`.
    """
    accepted = {"signed"}
    if accept_profiles is None:
        return frozenset(accepted)
    if isinstance(accept_profiles, (str, bytes, bytearray)) or not hasattr(
        accept_profiles, "__iter__"
    ):
        raise ValueError("accept_profiles must be a list of profile names")
    for name in accept_profiles:
        if name not in SIGNING_PROFILES:
            raise ValueError(f"unknown signing profile {name!r}")
        accepted.add(name)
    return frozenset(accepted)


def _chain(
    records: list[Any],
    store: Any,
    subject_hash: str,
    artifact: bytes | None,
    limits: dict[str, int],
    accepted: frozenset[str] = frozenset({"signed"}),
) -> tuple[str | None, str | None, tuple[dict[str, Any], ...], tuple[str, ...], bool]:
    """Run the chain verification algorithm (CPL 4.5) on *records*.

    Returns ``(error_code, error_path, record entries, retroactive
    record_ids, artifact_checked)``; ``error_code`` is ``None`` when the
    chain is valid. The steps run in order, the first failure ending the
    walk; everything is iterative.
    """
    size = len(records)

    # Step 1: limits (a miss ends the walk; step 10 is not reached). The
    # canonical member texts of each record are kept for step 2, which
    # reuses them for the record hash and the signing input instead of
    # canonicalizing the record again (the bytes are identical).
    if size > limits["max_records"]:
        return "limit_exceeded", "/records", (), (), False
    canonical: list[pel.CanonicalRecord | None] = []
    for index, record in enumerate(records):
        refs = record.get("input_refs") if isinstance(record, dict) else None
        if isinstance(refs, list) and len(refs) > limits["max_input_refs"]:
            return "limit_exceeded", f"/records/{index}/input_refs", (), (), False
        try:
            prepared = pel.CanonicalRecord(record) if isinstance(record, dict) else None
            if prepared is not None:
                record_bytes = prepared.size
            else:
                record_bytes = len(pel.canonicalize(record))
        except Exception:  # noqa: BLE001 - uncanonicalizable is a limit miss
            return "limit_exceeded", f"/records/{index}", (), (), False
        if record_bytes > limits["max_record_bytes"]:
            return "limit_exceeded", f"/records/{index}", (), (), False
        canonical.append(prepared)

    # Step 2: per-record verification (PEL 5.2, steps 2 to 12), all of
    # them, in list order, with require_signature set and no content;
    # not set for a record that declares the chained-only profile when the
    # verifier accepts it (CPL 3.14).
    entries: list[dict[str, Any]] = []
    retroactive: list[str] = []
    lowest_failure: tuple[int, str, str | None] | None = None
    chained_ok = "chained-only" in accepted
    for index, record in enumerate(records):
        require = not (chained_ok and _declared_signing(record) == "chained-only")
        result = _validate_record(record, store, None, require, canonical[index])
        record_id = _record_id_of(record)
        entry = {
            "record_id": record_id,
            "retroactive": _is_retroactive(record),
            **result.to_dict(),
        }
        entries.append(entry)
        if record_id is not None and _is_retroactive(record):
            retroactive.append(record_id)
        if not result.valid and lowest_failure is None:
            lowest_failure = (
                index,
                result.error_code or "invalid_field",
                result.error_path,
            )
    if lowest_failure is not None:
        index, code, path = lowest_failure
        return code, f"/records/{index}" + (path or ""), tuple(entries), tuple(retroactive), False

    # Step 3: unique record_id (j is the smallest index whose record_id
    # also occurs at a lower index).
    seen_ids: set[str] = set()
    for index, record in enumerate(records):
        record_id = _record_id_of(record)
        if record_id is None:
            continue
        if record_id in seen_ids:
            return (
                "duplicate_record_id",
                f"/records/{index}/record_id",
                tuple(entries),
                tuple(retroactive),
                False,
            )
        seen_ids.add(record_id)

    # Step 4: completeness (every cpl_record ref_id resolves into R).
    by_id: dict[str, dict[str, Any]] = {}
    for record in records:
        record_id = _record_id_of(record)
        if record_id is not None:
            by_id[record_id] = record
    for index, record in enumerate(records):
        refs = record.get("input_refs") if isinstance(record, dict) else None
        if not isinstance(refs, list):
            continue
        for offset, entry in enumerate(refs):
            if not isinstance(entry, dict) or entry.get("ref_type") != "cpl_record":
                continue
            ref_id = entry.get("ref_id")
            if not isinstance(ref_id, str) or ref_id not in by_id:
                return (
                    "missing_ancestor",
                    f"/records/{index}/input_refs/{offset}/ref_id",
                    tuple(entries),
                    tuple(retroactive),
                    False,
                )

    # Step 5: acyclicity (Kahn's algorithm over the ref_id edges; a
    # self-reference counts).
    indegree: dict[str, int] = {}
    children: dict[str, list[str]] = {}
    for record in records:
        record_id = _record_id_of(record)
        if record_id is not None:
            children.setdefault(record_id, [])
    for record in records:
        record_id = _record_id_of(record)
        if record_id is None:
            continue
        parents = _cpl_ref_ids(record)
        indegree[record_id] = len(parents)
        for parent in parents:
            children[parent].append(record_id)
    order = _kahn_order(
        [record_id for record_id, count in indegree.items() if count == 0],
        children,
        indegree,
    )
    if len(order) < len(indegree):
        return (
            "cycle_detected",
            "/records",
            tuple(entries),
            tuple(retroactive),
            False,
        )

    # Step 6: hash linkage (the entry hash equals the parent's
    # integrity.record_hash).
    for index, record in enumerate(records):
        refs = record.get("input_refs") if isinstance(record, dict) else None
        if not isinstance(refs, list):
            continue
        for offset, entry in enumerate(refs):
            if not isinstance(entry, dict) or entry.get("ref_type") != "cpl_record":
                continue
            ref_id = entry.get("ref_id")
            if not isinstance(ref_id, str):
                continue
            parent_record = by_id[ref_id]
            integrity = parent_record.get("integrity") if isinstance(parent_record, dict) else None
            if not isinstance(integrity, dict) or entry.get("hash") != integrity.get("record_hash"):
                return (
                    "input_hash_mismatch",
                    f"/records/{index}/input_refs/{offset}/hash",
                    tuple(entries),
                    tuple(retroactive),
                    False,
                )

    # Step 7: topological order (every parent at a lower index).
    position: dict[str, int] = {}
    for index, record in enumerate(records):
        record_id = _record_id_of(record)
        if record_id is not None and record_id not in position:
            position[record_id] = index
    for index, record in enumerate(records):
        for parent in _cpl_ref_ids(record):
            parent_index = position.get(parent)
            if parent_index is not None and parent_index >= index:
                return (
                    "not_topological",
                    f"/records/{index}",
                    tuple(entries),
                    tuple(retroactive),
                    False,
                )

    # Step 8: orphans (every other record is an ancestor of the last).
    last = records[-1]
    ancestors: set[str] = set()
    frontier: list[str] = []
    for ref_id in _cpl_ref_ids(last):
        if ref_id in by_id and ref_id not in ancestors:
            ancestors.add(ref_id)
            frontier.append(ref_id)
    while frontier:
        ref_id = frontier.pop()
        for parent in _cpl_ref_ids(by_id[ref_id]):
            if parent in by_id and parent not in ancestors:
                ancestors.add(parent)
                frontier.append(parent)
    for index, record in enumerate(records[:-1]):
        record_id = _record_id_of(record)
        if record_id is not None and record_id not in ancestors:
            return (
                "orphan_record",
                f"/records/{index}",
                tuple(entries),
                tuple(retroactive),
                False,
            )

    # Step 9: subject binding (the terminal content_hash equals S).
    if _record_content_hash(last) != subject_hash:
        return (
            "subject_mismatch",
            "/subject/content_hash",
            tuple(entries),
            tuple(retroactive),
            False,
        )

    # Step 10: artifact binding (H(artifact) equals S), only with bytes.
    if artifact is not None and pel.hash_bytes(artifact) != subject_hash:
        return (
            "artifact_mismatch",
            "/subject/content_hash",
            tuple(entries),
            tuple(retroactive),
            True,
        )

    # Step 11: valid (retroactive records are listed, never a failure).
    return None, None, tuple(entries), tuple(retroactive), artifact is not None


def verify_bundle(
    bundle: Any,
    trust: Any,
    artifact: bytes | bytearray | None = None,
    limits: Any = None,
    accept_profiles: Any = None,
    *,
    include_unchecked_inputs: bool = False,
    scope_policy: BundleScopePolicy | None = None,
) -> ChainReport:
    """Verify a bundle (CPL 5.4) and return the report (CPL 4.6).

    The steps, in order; the first failure ends verification (fail
    closed) and is reported, never raised: load the key file
    (``invalid_key_file``); the bundle size (``limit_exceeded``); the
    strict parse (the PEL 2.5 codes); the top-level shape and the bundle
    version; the bundle shape of CPL 5.1 (``invalid_bundle`` /
    ``unsupported_bundle_version``); then the chain verification
    algorithm of CPL 4.5 with ``R = records``, the loaded key file as the
    trust store (``bundle.keys`` never confers trust), ``S =
    subject.content_hash`` and the artifact bytes.

    Args:
        bundle: The bundle as ``bytes``/``bytearray`` or ``str`` (UTF-8
            encoded), or an already-parsed value.
        trust: The trust argument of step 1 (see
            :func:`hornet_cpl.validator.load_trust`: a key file as
            ``bytes``/``str``, a :class:`~hornet_cpl.trust.TrustStore`, a
            key resolver, or ``None`` for no trusted keys).
        artifact: The artifact bytes (``bytes`` or ``bytearray``),
            compared exactly as given; ``None`` skips the artifact step.
            Anything else (a ``str`` included: encode text first) raises
            ``TypeError``, a caller error raised before anything else.
        limits: Overrides of :data:`DEFAULT_LIMITS` (CPL 4.4); an
            unknown name, a value that is not a positive int, or a
            ``max_nesting_depth`` above 256 raises ``ValueError``
            (a caller error, raised before anything else).
        accept_profiles: The signing profiles accepted besides ``signed``
            (CPL 3.14, 4.5): ``None`` (the default) or a list of names
            from :data:`SIGNING_PROFILES`; ``["chained-only"]`` accepts
            unsigned records that declare that profile, and only those.
            Anything else raises ``ValueError`` (a caller error, raised
            before anything else). The report does not change shape: a
            record verified under the chained-only profile has
            ``signed`` false.
        include_unchecked_inputs: On success, list each non-cpl_record
            input reference in report.unchecked_inputs. The verifier checks
            the reference as part of the record but never compares the
            referenced bytes, even when artifact binding succeeds.
        scope_policy: Optional signed application scope required after successful
            CPL verification.

    Returns:
        The :class:`ChainReport` with the applied limits, one entry per
        record when the chain verification reached its step 2, and
        ``artifact_checked`` true only when *artifact* was given and
        step 10 was reached (also when it fails).

    Raises:
        TypeError: when *artifact* is neither ``None`` nor
            ``bytes``/``bytearray``.
        ValueError: for a malformed *limits* mapping or *accept_profiles*.
    """
    report = _verify_bundle_chain(
        bundle, trust, artifact, limits, accept_profiles, include_unchecked_inputs, scope_policy
    )
    scope = report.scope_policy
    if scope is not None and not scope.valid:
        return replace(
            report, valid=False, error_code=scope.error_code, error_path=scope.error_path
        )
    return report


def _verify_bundle_chain(
    bundle: Any,
    trust: Any,
    artifact: bytes | bytearray | None,
    limits: Any,
    accept_profiles: Any,
    include_unchecked_inputs: bool,
    scope_policy: BundleScopePolicy | None,
) -> ChainReport:
    # A non-bytes artifact and a malformed limits mapping are caller errors
    # and propagate (CPL 4.4); everything below fails closed into a report.
    if artifact is not None and not isinstance(artifact, (bytes, bytearray)):
        raise TypeError(f"artifact must be bytes, bytearray or None, not {type(artifact).__name__}")
    applied = _valid_limits(limits)
    accepted = _accepted_profiles(accept_profiles)
    if scope_policy is not None:
        if not isinstance(scope_policy, BundleScopePolicy):
            raise TypeError("scope_policy must be a BundleScopePolicy")
        scope_policy = BundleScopePolicy(
            scope_policy.extension,
            scope_policy.field,
            scope_policy.expected_value,
            scope_policy.signer_id,
        )
    max_depth = applied["max_nesting_depth"]
    try:
        # Step 1 (5.4): load the key file.
        try:
            store = load_trust(trust)
        except PELError as exc:
            return _report(False, exc.code or "invalid_key_file", None, applied)

        # Steps 2 to 3 (5.4): the size, then the parse (or the value
        # check for an already-parsed bundle; no size step there).
        if isinstance(bundle, (bytes, bytearray)):
            data = bytes(bundle)
            if len(data) > applied["max_bundle_bytes"]:
                return _report(False, "limit_exceeded", "", applied)
            try:
                value = parse_strict(data, max_depth)
            except PELError as exc:
                return _report(False, exc.code or "invalid_json", "", applied)
        elif isinstance(bundle, str):
            encoded = bundle.encode("utf-8")
            if len(encoded) > applied["max_bundle_bytes"]:
                return _report(False, "limit_exceeded", "", applied)
            try:
                value = parse_strict(encoded, max_depth)
            except PELError as exc:
                return _report(False, exc.code or "invalid_json", "", applied)
        else:
            code = check_value(bundle, max_depth)
            if code is not None:
                return _report(False, code, "", applied)
            # Snapshot the verified inputs if a caller-supplied key resolver
            # changes its original parsed bundle during verification.
            value = (
                _deep_copy(bundle)
                if include_unchecked_inputs or scope_policy is not None
                else bundle
            )

        # Step 4 (5.4): the top-level object and the bundle version.
        if not isinstance(value, dict):
            return _report(False, "invalid_bundle", "", applied)
        bundle_version = value.get("bundle_version")
        if not isinstance(bundle_version, str) or bundle_version != BUNDLE_VERSION:
            return _report(False, "unsupported_bundle_version", "/bundle_version", applied)

        # Step 5 (5.4): the shape of CPL 5.1, first violation in document
        # order.
        findings = _shape_findings(value)
        if findings:
            findings.sort(key=lambda item: document_order_key(item[0]))
            return _report(False, "invalid_bundle", findings[0][1], applied)

        records = value.get("records")
        subject = value.get("subject")
        subject_hash = subject.get("content_hash") if isinstance(subject, dict) else None
        if not isinstance(records, list) or not isinstance(subject_hash, str):
            # Unreachable after step 5 (both shapes were checked there),
            # kept for the fail-closed guarantee.
            return _report(False, "invalid_bundle", "", applied)

        # Step 6 (5.4): the chain verification algorithm (CPL 4.5).
        code, path, entries, retroactive, checked = _chain(
            records,
            store,
            subject_hash,
            bytes(artifact) if artifact is not None else None,
            applied,
            accepted,
        )
        if code is not None:
            return _report(False, code, path, applied, entries, retroactive, checked)
        unchecked = None
        if include_unchecked_inputs:
            unchecked = tuple(
                UncheckedInput(record["record_id"], index, ref["ref_type"], ref["ref_id"])
                for record in records
                for index, ref in enumerate(record["input_refs"])
                if ref["ref_type"] != "cpl_record"
            )
        scope = _scope_result(records, entries, scope_policy) if scope_policy is not None else None
        return _report(True, None, None, applied, entries, retroactive, checked, unchecked, scope)
    except Exception:  # noqa: BLE001 - verification never throws, fail closed
        return _report(False, "invalid_bundle", "", applied)


def verify_scoped_bundle(
    bundle: Any,
    trust: Any,
    artifact: bytes | bytearray | None = None,
    limits: Any = None,
    accept_profiles: Any = None,
    *,
    scope_policy: BundleScopePolicy,
    include_unchecked_inputs: bool = False,
) -> ScopedBundleReport:
    """Verify the CPL bundle and require the signed application scope to pass."""
    chain = _verify_bundle_chain(
        bundle, trust, artifact, limits, accept_profiles, include_unchecked_inputs, scope_policy
    )
    scope = chain.scope_policy
    return ScopedBundleReport(chain.valid and scope is not None and scope.valid, chain, scope)
