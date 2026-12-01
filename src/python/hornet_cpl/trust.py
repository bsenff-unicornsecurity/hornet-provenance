"""
Pinned-key trust for HORNET CPL (v0.2, decision D4).

Trust comes only from a key file supplied by the verifier (PEL 5.1): a JSON
array of entries, each pinning one Ed25519 public key addressed by its stable
``key_id`` and optionally bound to a ``signer_id`` and a validity window.
Keys carried inside records or bundles do not confer trust.

``key_id`` uses the derivation of :func:`hornet_cpl.pel.key_id`
(``"ed25519:" + base64url-without-padding(SHA-256(public_key))`` over the
full 43-character digest); :meth:`TrustStore.add` enforces that a pinned
key's declared key_id matches the derived one and that the key is a
canonical point encoding that is not small-order (PEL 4.6).

This module never imports ``cryptography``: key loading, point checks and
key_id derivation are pure standard library, so a provenance-only consumer
keeps working without the optional ``sign`` extra.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Protocol, runtime_checkable

from .pel import MAX_NESTING_DEPTH, is_unsafe_integral_float
from .pel import key_id as _pel_key_id
from .signing import (
    InvalidKeyFileError,
    _is_valid_timestamp,
    b64url_decode,
    is_canonical_point,
    is_small_order,
)

__all__ = ["KeyResolver", "PinnedKey", "TrustStore", "load_key_file"]

# The members a key file entry may carry (PEL 5.1); anything else fails the
# file. ``label`` belongs to this module's own JSON format (``to_json``), not
# to the key file.
_KEY_FILE_FIELDS: frozenset[str] = frozenset(
    {"key_id", "algorithm", "public_key", "signer_id", "not_before", "not_after"}
)

# Largest integer literal accepted by the strict parser (PEL 2.2, rule 4).
_MAX_SAFE_INT = 2**53 - 1

# PEL 2.2 rule 1: the only characters allowed around a JSON text.
_JSON_WHITESPACE = " \t\n\r"


@runtime_checkable
class KeyResolver(Protocol):
    """
    Protocol for key-id -> public-key lookups.

    Implementations return the base64url raw (32-byte) Ed25519 public key for
    a key_id, or ``None`` if the key is unknown or outside its validity
    window.
    """

    def resolve(self, key_id: str, at: datetime | None = None) -> str | None:
        """
        Return the base64url public key for ``key_id``, or ``None``.

        Args:
            key_id: The key identifier to look up.
            at: Optional reference time (timezone-aware). When given, the
                key's validity window is honoured; when ``None``, windows
                are ignored.
        """
        ...


@dataclass(frozen=True)
class PinnedKey:
    """
    A pinned Ed25519 public key with an optional validity window.

    Attributes:
        key_id: Stable key identifier
            (``"ed25519:" + base64url-without-padding(SHA-256(raw))``, the
            full 43-character digest, so 51 characters total). Must match the
            public key; enforced by ``TrustStore.add``.
        public_key: base64url-encoded (without padding) raw 32-byte Ed25519
            public key.
        not_before: Optional earliest time the key is valid (timezone-aware).
        not_after: Optional latest time the key is valid (timezone-aware,
            inclusive).
        label: Optional human-readable label (not security-relevant).
        signer_id: Optional ``signer_id`` this key may sign as (PEL 5.1);
            when pinned, verification fails otherwise.
    """

    key_id: str
    public_key: str
    not_before: datetime | None = None
    not_after: datetime | None = None
    label: str | None = None
    signer_id: str | None = None


def _require_aware(value: datetime | None, field: str) -> None:
    """Reject timezone-unaware datetimes for a PinnedKey field."""
    if value is not None and (value.tzinfo is None or value.utcoffset() is None):
        raise ValueError(f"PinnedKey.{field} must be timezone-aware, got {value!r}")


def _rfc3339_z(dt: datetime) -> str:
    """Render a datetime as an RFC 3339 UTC timestamp with a 'Z' suffix."""
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_rfc3339(text: str) -> datetime:
    """
    Parse an RFC 3339 timestamp into a timezone-aware UTC datetime.

    Raises:
        ValueError: if the text is not a valid ISO-8601 timestamp with a
            recognized UTC offset or 'Z' suffix.
    """
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"invalid RFC 3339 timestamp {text!r}: {exc}") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"timestamp {text!r} must carry a UTC offset or 'Z' suffix")
    return dt.astimezone(timezone.utc)


def _scan_max_depth(text: str) -> int:
    """Return the maximum container nesting depth of a JSON text.

    Counts ``[``/``{`` outside of string literals in a single pass, so it
    never recurses and cannot raise ``RecursionError`` on a deep document
    (PEL 2.2: the depth check runs before parsing). A syntax error in the
    text does not matter here: the depth scan is best-effort, and a
    malformed document is rejected later anyway.
    """
    depth = 0
    max_depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            max_depth = max(max_depth, depth)
        elif ch in "]}":
            depth -= 1
    return max_depth


def _reject_constant(token: str) -> Any:
    """Reject the non-JSON tokens ``NaN``/``Infinity``/``-Infinity`` (PEL 2.2, rule 3)."""
    raise InvalidKeyFileError(f"non-finite number {token!r} is not valid JSON")


def _reject_non_finite_float(text: str) -> float:
    """Reject a float literal that is not finite (PEL 2.2, rule 3) or whose
    value canonicalizes to an out-of-range integer (rule 4).

    ``json`` passes the raw float literal (a string) to this hook, so the
    magnitude check is applied to the parsed value.
    """
    value = float(text)
    # NaN is the only value that compares unequal to itself.
    if value != value or value in (float("inf"), float("-inf")):  # noqa: PLR0124
        raise InvalidKeyFileError(f"number {text!r} is not finite")
    if is_unsafe_integral_float(value):
        raise InvalidKeyFileError(f"number {text} is an integer outside +/-({2**53 - 1})")
    return value


def _integer_in_range(text: str) -> int:
    """Enforce the integer-literal range of PEL 2.2, rule 4.

    ``json`` passes the raw integer literal (a string) to this hook.
    """
    value = int(text)
    if not -_MAX_SAFE_INT <= value <= _MAX_SAFE_INT:
        raise InvalidKeyFileError(f"integer literal {text} is outside +/-({2**53 - 1})")
    return value


def _reject_lone_surrogates(value: Any, path: str) -> Any:
    """Recursively reject lone surrogates in strings (PEL 2.2, rule 5)."""
    if isinstance(value, str):
        for ch in value:
            if 0xD800 <= ord(ch) <= 0xDFFF:
                raise InvalidKeyFileError(f"lone surrogate U+{ord(ch):04X} at {path or '/'}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            _reject_lone_surrogates(item, f"{path}/{i}")
    elif isinstance(value, dict):
        for key, item in value.items():
            _reject_lone_surrogates(key, f"{path}/{key}")
            _reject_lone_surrogates(item, f"{path}/{key}")
    return value


def _strict_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject objects with duplicate member names (PEL 2.2, rule 2)."""
    seen: set[str] = set()
    for name, _ in pairs:
        if name in seen:
            raise InvalidKeyFileError(f"duplicate member name {name!r}")
        seen.add(name)
    return dict(pairs)


def _optional_timestamp(entry: dict[str, Any], field: str) -> datetime | None:
    """Validate an optional CPL 3.1 timestamp member of a key file entry.

    Absent members yield ``None``. A member that is present must be a
    non-null CPL 3.1 timestamp string; ``null`` is a rejected value, not
    an abbreviation for "absent".
    """
    if field not in entry:
        return None
    value = entry[field]
    if not isinstance(value, str) or not _is_valid_timestamp(value):
        raise InvalidKeyFileError(
            f"key file member {field!r} must be a CPL 3.1 timestamp "
            f"(YYYY-MM-DDTHH:MM:SS.mmmZ), got {value!r}"
        )
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def _strict_load(text: str) -> Any:
    """Parse *text* per PEL 2.2, raising ``InvalidKeyFileError`` on any failure."""
    if text.startswith("\ufeff"):
        raise InvalidKeyFileError("document begins with a byte order mark")
    if _scan_max_depth(text) > MAX_NESTING_DEPTH:
        raise InvalidKeyFileError(f"nesting depth exceeds MAX_NESTING_DEPTH ({MAX_NESTING_DEPTH})")
    # PEL 2.2 rule 1: only JSON whitespace (space, tab, LF, CR) may surround
    # the document; str.strip() would also accept Unicode whitespace.
    body = text.lstrip(_JSON_WHITESPACE)
    try:
        data, end = json.JSONDecoder(
            object_pairs_hook=_strict_pairs_hook,
            parse_constant=_reject_constant,
            parse_float=_reject_non_finite_float,
            parse_int=_integer_in_range,
        ).raw_decode(body)
    except InvalidKeyFileError:
        raise
    except (json.JSONDecodeError, RecursionError) as exc:
        raise InvalidKeyFileError(f"invalid JSON: {exc}") from exc
    if body[end:].strip(_JSON_WHITESPACE):
        raise InvalidKeyFileError("document is not exactly one JSON text")
    return _reject_lone_surrogates(data, "")


def _validate_public_key(public_key: str) -> bytes:
    """Strictly decode a public key (PEL 4.4) and enforce the 4.6 point rules."""
    try:
        raw = b64url_decode(public_key, 32)
    except (TypeError, ValueError) as exc:
        raise InvalidKeyFileError(f"public_key fails strict decoding: {exc}") from exc
    if not is_canonical_point(raw):
        raise InvalidKeyFileError("public_key is not a canonical Ed25519 point encoding")
    if is_small_order(raw):
        raise InvalidKeyFileError("public_key matches the small-order table of PEL 4.6")
    return raw


def _entry_to_pinned_key(entry: Any) -> PinnedKey:
    """Validate one key file entry (PEL 5.1) and build its PinnedKey."""
    if not isinstance(entry, dict):
        raise InvalidKeyFileError(f"key file entry must be an object, got {entry!r}")

    unknown = set(entry) - _KEY_FILE_FIELDS
    if unknown:
        raise InvalidKeyFileError(f"key file entry has unknown members: {sorted(unknown)}")

    for field in ("key_id", "algorithm", "public_key"):
        if field not in entry or entry[field] is None:
            raise InvalidKeyFileError(f"key file entry lacks required member {field!r}")

    key_id = entry["key_id"]
    algorithm = entry["algorithm"]
    public_key = entry["public_key"]
    if not isinstance(key_id, str) or not key_id:
        raise InvalidKeyFileError("key file member 'key_id' must be a non-empty string")
    if algorithm != "ed25519":
        raise InvalidKeyFileError(f"algorithm must be 'ed25519', got {algorithm!r}")
    if not isinstance(public_key, str) or not public_key:
        raise InvalidKeyFileError("key file member 'public_key' must be a non-empty string")

    # A present signer_id must be a non-empty string; null is a wrong type,
    # not an abbreviation for "absent" (PEL 5.1).
    signer_id = entry.get("signer_id")
    if "signer_id" in entry and (not isinstance(signer_id, str) or not signer_id):
        raise InvalidKeyFileError("key file member 'signer_id' must be a non-empty string")

    not_before = _optional_timestamp(entry, "not_before")
    not_after = _optional_timestamp(entry, "not_after")
    if not_before is not None and not_after is not None and not_before > not_after:
        raise InvalidKeyFileError("not_before is later than not_after")

    raw = _validate_public_key(public_key)
    derived = _pel_key_id(raw)
    if key_id != derived:
        raise InvalidKeyFileError(
            f"key_id {key_id!r} does not match the derived key_id {derived!r} "
            "for the given public_key"
        )

    return PinnedKey(
        key_id=key_id,
        public_key=public_key,
        not_before=not_before,
        not_after=not_after,
        signer_id=signer_id,
    )


class TrustStore:
    """
    In-memory store of pinned Ed25519 public keys, keyed by key_id.

    Implements ``KeyResolver``. Pinned keys may carry a validity window and a
    pinned ``signer_id``; ``resolve`` honours the window when a reference
    time is given.

    Usage::

        store = TrustStore()
        store.add(PinnedKey(key_id=..., public_key=...))
        public_key = store.resolve(key_id, at=datetime.now(timezone.utc))

    Load a verifier-supplied key file (PEL 5.1) with
    :func:`load_key_file`.
    """

    def __init__(self) -> None:
        self._keys: dict[str, PinnedKey] = {}

    def __len__(self) -> int:
        """Number of pinned keys."""
        return len(self._keys)

    def __contains__(self, key_id: object) -> bool:
        """True if ``key_id`` is a pinned key (ignores validity windows)."""
        return key_id in self._keys

    def add(self, key: PinnedKey) -> None:
        """
        Pin a public key in the store.

        Args:
            key: The pinned key to add.

        Raises:
            ValueError: if ``key.public_key`` is not strict base64url of
                32 bytes, is not a canonical point encoding or matches the
                small-order table of PEL 4.6, if ``key.key_id`` does not
                match the key_id derived from ``key.public_key``, if
                ``not_before``/``not_after`` is timezone-unaware or
                ``not_before`` is later than ``not_after``, or if
                ``key.key_id`` is already pinned.
        """
        raw = _validate_public_key(key.public_key)
        derived_key_id = _pel_key_id(raw)
        if key.key_id != derived_key_id:
            raise ValueError(
                f"key_id {key.key_id!r} does not match the derived key_id "
                f"{derived_key_id!r} for the given public key"
            )
        _require_aware(key.not_before, "not_before")
        _require_aware(key.not_after, "not_after")
        if (
            key.not_before is not None
            and key.not_after is not None
            and key.not_before > key.not_after
        ):
            raise ValueError("not_before is later than not_after")
        if key.key_id in self._keys:
            raise ValueError(f"key_id {key.key_id!r} is already pinned")
        self._keys[key.key_id] = key

    def get(self, key_id: str) -> PinnedKey | None:
        """
        Return the pinned key entry for ``key_id``, or ``None``.

        The lookup is by exact key_id string match and ignores validity
        windows (PEL 5.2, step 9); window and signer checks are the
        verifier's job (steps 10 to 11).
        """
        return self._keys.get(key_id)

    def find_legacy(self, legacy_key_id: str) -> list[PinnedKey]:
        """Return the pinned keys whose legacy (v0.1) key identifier is
        *legacy_key_id* (PEL 4.2, note), sorted by ``key_id``.

        A legacy identifier keeps 96 bits of the key digest, so more than one
        match is possible in principle; callers treat any count other than
        one as unresolved. The v0.2 ``key_id`` of a match is its ``key_id``.
        """
        # Every pinned key_id is derived from its public key (add), so its
        # first 24 characters are the legacy identifier.
        matches = [key for key in self._keys.values() if key.key_id[:24] == legacy_key_id]
        return sorted(matches, key=lambda key: key.key_id)

    def remove(self, key_id: str) -> None:
        """
        Remove a pinned key.

        Args:
            key_id: The key to remove.

        Raises:
            KeyError: if ``key_id`` is not pinned.
        """
        del self._keys[key_id]

    def resolve(self, key_id: str, at: datetime | None = None) -> str | None:
        """
        Return the base64url public key for ``key_id``, or ``None``.

        Args:
            key_id: The key identifier to look up.
            at: Optional reference time (timezone-aware). When given, the
                key is only resolvable while
                ``not_before <= at <= not_after`` (missing bounds are
                unbounded; both bounds inclusive). When ``None``, validity
                windows are ignored.

        Returns:
            The base64url raw Ed25519 public key, or ``None`` if the key is
            unknown or outside its validity window at ``at``.

        Raises:
            ValueError: if ``at`` is given but timezone-unaware.
        """
        if at is not None and (at.tzinfo is None or at.utcoffset() is None):
            raise ValueError(f"at must be timezone-aware, got {at!r}")

        key = self._keys.get(key_id)
        if key is None:
            return None

        if at is not None:
            if key.not_before is not None and at < key.not_before:
                return None
            if key.not_after is not None and at > key.not_after:
                return None

        return key.public_key

    def to_json(self) -> str:
        """
        Serialize the store.

        Format::

            {"keys": [{"key_id": ..., "public_key": ..., "not_before": ...,
                        "not_after": ..., "label": ..., "signer_id": ...},
                       ...]}

        Timestamps are RFC 3339 with a 'Z' suffix (UTC); absent bounds,
        labels and signer_ids are ``null``.
        """
        payload = {
            "keys": [
                {
                    "key_id": key.key_id,
                    "public_key": key.public_key,
                    "not_before": (_rfc3339_z(key.not_before) if key.not_before else None),
                    "not_after": _rfc3339_z(key.not_after) if key.not_after else None,
                    "label": key.label,
                    "signer_id": key.signer_id,
                }
                for key in self._keys.values()
            ]
        }
        return json.dumps(payload, indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> TrustStore:
        """
        Build a store from the JSON format produced by ``to_json``.

        Args:
            text: JSON text of the form
                ``{"keys": [{"key_id", "public_key", "not_before",
                "not_after", "label", "signer_id"}, ...]}``.

        Returns:
            A new ``TrustStore`` containing the parsed keys.

        Raises:
            ValueError: if the JSON is malformed or a key entry is invalid
                (wrong type, bad key_id/public_key pairing, unknown field).
        """
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid trust store JSON: {exc}") from exc

        if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
            raise ValueError(  # noqa: TRY004 - data-format error, not an API type error
                f"trust store JSON must be an object with a 'keys' list, "
                f"got {type(data).__name__}"
            )

        store = cls()
        for entry in data["keys"]:
            if not isinstance(entry, dict):
                raise ValueError(  # noqa: TRY004 - data-format error, not an API type error
                    f"trust store key entry must be an object, got {entry!r}"
                )

            unknown = set(entry) - {
                "key_id",
                "public_key",
                "not_before",
                "not_after",
                "label",
                "signer_id",
            }
            if unknown:
                raise ValueError(f"trust store key entry has unknown fields: {sorted(unknown)}")

            key_id = entry.get("key_id")
            public_key = entry.get("public_key")
            if not isinstance(key_id, str) or not isinstance(public_key, str):
                raise ValueError(  # noqa: TRY004 - data-format error, not an API type error
                    "trust store key entry must carry string 'key_id' and 'public_key'"
                )

            not_before = entry.get("not_before")
            not_after = entry.get("not_after")
            for field, value in (("not_before", not_before), ("not_after", not_after)):
                if value is not None and not isinstance(value, str):
                    raise ValueError(f"trust store '{field}' must be a string or null")
            not_before = _parse_rfc3339(not_before) if not_before is not None else None
            not_after = _parse_rfc3339(not_after) if not_after is not None else None
            label = entry.get("label")
            if label is not None and not isinstance(label, str):
                raise ValueError("trust store 'label' must be a string or null")
            signer_id = entry.get("signer_id")
            if signer_id is not None and not isinstance(signer_id, str):
                raise ValueError("trust store 'signer_id' must be a string or null")

            store.add(
                PinnedKey(
                    key_id=key_id,
                    public_key=public_key,
                    not_before=not_before,
                    not_after=not_after,
                    label=label,
                    signer_id=signer_id,
                )
            )
        return store

    def _normalized(self) -> TrustStore:
        """Return a copy whose datetimes are normalized to UTC (for equality)."""
        copy = TrustStore()
        for key_id, key in self._keys.items():
            copy._keys[key_id] = replace(
                key,
                not_before=(key.not_before.astimezone(timezone.utc) if key.not_before else None),
                not_after=(key.not_after.astimezone(timezone.utc) if key.not_after else None),
            )
        return copy

    def __eq__(self, other: object) -> bool:
        if isinstance(other, TrustStore):
            return self._normalized()._keys == other._normalized()._keys
        return NotImplemented


def load_key_file(data: bytes | str) -> TrustStore:
    """
    Load a pinned-key trust store from a key file (PEL 5.1).

    The file is a JSON array of entries; each entry is an object with
    exactly the members ``key_id``, ``algorithm``, ``public_key`` and the
    optional ``signer_id``, ``not_before``, ``not_after``. Any failure --
    not UTF-8, a byte order mark, not exactly one JSON text, nesting depth
    above ``pel.MAX_NESTING_DEPTH``, duplicate member names,
    NaN/Infinity, a lone surrogate, an unknown member, a null or empty
    value, a bad timestamp, a non-array document, a non-object entry, a
    missing required member, a wrong type or format, an algorithm other
    than ``"ed25519"``, a public key that fails strict decoding or is not
    32 bytes, a public key that is not a canonical point encoding or
    matches the small-order table, a key_id that does not match the
    derived one, two entries with the same key_id, or ``not_before``
    later than ``not_after`` -- raises :class:`InvalidKeyFileError` and
    nothing else. Timestamps become timezone-aware UTC datetimes. An
    empty array (``"[]"``) is valid and trusts nothing.

    Args:
        data: The key file content as bytes or text.

    Returns:
        A new ``TrustStore`` holding the pinned keys.

    Raises:
        InvalidKeyFileError: if the file fails any rule of PEL 5.1.
    """
    if isinstance(data, bytes):
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidKeyFileError(f"key file is not valid UTF-8: {exc}") from exc
    elif isinstance(data, str):
        text = data
    else:
        raise InvalidKeyFileError(f"key file must be bytes or str, got {type(data).__name__}")

    document = _strict_load(text)
    if not isinstance(document, list):
        raise InvalidKeyFileError(
            f"key file must be a JSON array of entries, got {type(document).__name__}"
        )

    store = TrustStore()
    pinned_keys = [_entry_to_pinned_key(entry) for entry in document]
    seen: set[str] = set()
    for key in pinned_keys:
        if key.key_id in seen:
            raise InvalidKeyFileError(f"key file has duplicate key_id {key.key_id!r}")
        seen.add(key.key_id)
        store.add(key)
    return store
