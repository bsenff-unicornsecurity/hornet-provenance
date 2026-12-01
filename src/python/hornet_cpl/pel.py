"""
PEL canonicalization, hashing and key identifiers (PEL sections 2 to 4.2).

``canonicalize`` serializes a JSON-compatible Python value into its canonical
byte form (RFC 8785, JSON Canonicalization Scheme):

- Objects: keys sorted by their UTF-16 code-unit sequence (NOT Python
  code-point order), no whitespace.
- Strings: serialized like ECMAScript ``JSON.stringify`` -- only ``'"'``,
  ``'\\\\'`` and U+0000-U+001F are escaped (short forms ``\\b \\f \\n \\r \\t``,
  otherwise ``\\u00xx`` with lowercase hex); all other characters are emitted
  raw.
- Numbers: serialized with the ECMAScript Number-to-String algorithm --
  shortest round-trip digits, exponent form when the decimal exponent is
  >= 21 or <= -7 (written ``e+21`` / ``e-7``), ``-0`` serialized as ``0``,
  and integral floats without a trailing ``.0``.
- ``bool`` maps to ``true``/``false`` (checked before ``int``), ``None`` to
  ``null``.
- Output is UTF-8 encoded.
- A value whose nesting depth exceeds ``MAX_NESTING_DEPTH`` is rejected with
  ``ValueError`` (PEL 2.2, ``limit_exceeded``); ``[]``/``{}`` have depth 1,
  a scalar has depth 0, and a container has depth 1 plus the largest depth
  of its elements or member values.

The hashing helpers implement PEL section 3: ``hash_bytes`` (3.1),
``content_hash`` (3.2), ``parameters_hash`` (3.3), ``record_hash`` (3.4) and
``prompt_hash`` (3.6). ``key_id`` implements the key identifier of PEL 4.2.
Every hash value is ``"sha256:"`` followed by 64 lowercase hexadecimal
digits; the keyed prompt-hash mode is ``"hmac-sha256:"`` plus the HMAC-SHA256
digest.

Raises:
- ``ValueError`` for NaN/Infinity, for integers outside +/-(2**53 - 1), for
  strings or keys containing lone surrogates, for nesting depth above
  ``MAX_NESTING_DEPTH``, for keys shorter than 32 bytes in ``prompt_hash``,
  and for public keys other than 32 bytes in ``key_id``.
- ``TypeError`` for non-``str`` keys, for unsupported value types, and for
  non-``bytes``/non-``str``/non-``dict`` arguments to the hashing helpers.

Standard library only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import re
from typing import Any

__all__ = [
    "EMPTY_HASH",
    "MAX_NESTING_DEPTH",
    "canonicalize",
    "content_hash",
    "hash_bytes",
    "key_id",
    "parameters_hash",
    "prompt_hash",
    "record_hash",
]

# ECMAScript numbers are IEEE-754 double-precision floats; integers beyond
# 2**53 - 1 cannot round-trip and are rejected.
_MAX_SAFE_INT = 2**53 - 1


def is_unsafe_integral_float(value: float) -> bool:
    """Whether the finite float *value* canonicalizes to an out-of-range integer.

    JCS writes every double of magnitude above 2**53 - 1 and below 1e21 as an
    integer literal, and PEL 2.2 rule 4 rejects such a literal, so the value
    itself is ``integer_out_of_range`` whatever token it was parsed from
    (``1e16``, ``9007199254740992.0``). From 1e21 up JCS uses exponent form.
    """
    return math.isfinite(value) and _MAX_SAFE_INT < abs(value) < 1e21


# Maximum nesting depth of any value passed to ``canonicalize`` (PEL 2.2).
# A scalar has depth 0; an array or object has depth 1 plus the largest
# depth of its elements or member values.
MAX_NESTING_DEPTH: int = 256

# H(empty byte string), PEL 3.1.
EMPTY_HASH: str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# Minimum length of the HMAC key for the keyed prompt-hash mode (PEL 3.6).
_MIN_HMAC_KEY_BYTES = 32

# Length of a canonical Ed25519 public key (RFC 8032 section 5.1.5).
_ED25519_KEY_BYTES = 32

_SHORT_ESCAPES = {
    0x08: "\\b",
    0x0C: "\\f",
    0x0A: "\\n",
    0x0D: "\\r",
    0x09: "\\t",
}


def _utf16_key(key: str) -> bytes:
    """Return the UTF-16 code-unit sequence of *key* as big-endian bytes.

    Sorting object keys by this key yields the RFC 8785 / ECMAScript
    ordering (UTF-16 code units), which differs from Python code-point
    order for astral characters (U+10000 and above): big-endian bytes of
    fixed-width 16-bit units compare exactly like the unit sequences.
    ``surrogatepass`` keeps a lone surrogate as its own unit (it is
    rejected later, when the key is serialized).
    """
    return key.encode("utf-16-be", "surrogatepass")


# A character that _string_to_json must escape or reject: '"', '\\',
# U+0000-U+001F, or a surrogate code point.
_STRING_SLOW_PATH = re.compile(r'[\x00-\x1f"\\\ud800-\udfff]')


def _ensure_no_lone_surrogates(text: str) -> None:
    """Raise ``ValueError`` if *text* contains a lone surrogate."""
    for ch in text:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            raise ValueError(f"lone surrogate U+{ord(ch):04X} is not allowed")


def _string_to_json(text: str) -> str:
    """Serialize *text* with ECMAScript ``JSON.stringify`` escaping.

    Only ``'"'``, ``'\\\\'`` and U+0000-U+001F are escaped; short forms are
    used for backspace, form feed, newline, carriage return and tab, and
    ``\\u00xx`` (lowercase hex) for the remaining control characters. All
    other characters, including U+2028/U+2029, are emitted raw.
    """
    if _STRING_SLOW_PATH.search(text) is None:
        # Nothing to escape or reject: the text is emitted raw.
        return '"' + text + '"'
    _ensure_no_lone_surrogates(text)
    out: list[str] = ['"']
    for ch in text:
        cp = ord(ch)
        if cp == 0x22 or cp == 0x5C:
            out.append("\\" + ch)
        elif cp < 0x20:
            short = _SHORT_ESCAPES.get(cp)
            if short is None:
                short = f"\\u{cp:04x}"
            out.append(short)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _float_to_json(value: float) -> str:
    """Serialize *value* with the ECMAScript Number-to-String algorithm.

    ``repr`` already produces the shortest round-trip digits (the same digit
    selection the spec requires), so the work here is reformatting those
    digits: exponent form when the ``d.ddd`` decimal exponent ``E`` is
    >= 21 or <= -7 (written ``e+21`` / ``e-7``), plain form otherwise,
    with integral values written without a trailing ``.0``.
    """
    if math.isnan(value) or math.isinf(value):
        raise ValueError(f"non-finite number {value!r} is not allowed")
    if value == 0.0:
        # Both +0.0 and -0.0 serialize as "0".
        return "0"

    negative = value < 0
    text = repr(abs(value))
    if "e" in text:
        mantissa, exp_text = text.split("e", 1)
    else:
        mantissa, exp_text = text, None
    if "." in mantissa:
        integer_part, fraction = mantissa.split(".", 1)
    else:
        integer_part, fraction = mantissa, ""
    # repr writes integral floats as "<int>.0"; the zero is not a
    # significant digit, so drop it.
    if fraction == "0":
        fraction = ""
    digits = int(integer_part + fraction)
    k = len(str(digits))
    if exp_text is not None:
        # repr's exponent form is always d[.ddd]: one digit before the point.
        exponent = int(exp_text)
    else:
        # Point position in integer_part + fraction, minus one, minus the
        # index of the first significant digit (leading "0"s, which only
        # occur when integer_part == "0").
        if integer_part == "0":
            first_digit = 1 + (len(fraction) - len(fraction.lstrip("0")))
        else:
            first_digit = 0
        exponent = len(integer_part) - 1 - first_digit
    if exponent >= 21 or exponent <= -7:
        digit_text = str(digits)
        mantissa_text = digit_text[0] + "." + digit_text[1:] if k > 1 else digit_text
        sign = "+" if exponent > 0 else "-"
        body = f"{mantissa_text}e{sign}{abs(exponent)}"
    else:
        point_pos = exponent + 1  # significant digits left of the point
        digit_text = str(digits)
        if point_pos <= 0:
            body = "0." + "0" * (-point_pos) + digit_text
        elif point_pos >= k:
            body = digit_text + "0" * (point_pos - k)
        else:
            body = digit_text[:point_pos] + "." + digit_text[point_pos:]
    return ("-" if negative else "") + body


def _number_to_json(number: float) -> str:
    """Serialize an ``int`` or ``float`` to canonical JSON text."""
    if isinstance(number, int):
        if not -_MAX_SAFE_INT <= number <= _MAX_SAFE_INT:
            raise ValueError(f"integer {number} is outside +/-({2**53 - 1})")
        return str(number)
    if is_unsafe_integral_float(float(number)):
        raise ValueError(f"number {number!r} canonicalizes to an integer outside +/-({2**53 - 1})")
    return _float_to_json(float(number))


def _serialize(value: Any, depth: int = 0) -> str:
    """Recursively serialize *value* to canonical JSON text.

    ``depth`` is the nesting depth of *value* (``canonicalize`` passes 1 so
    that a top-level array or object has depth 1): a scalar has depth 0; an
    array or object has depth 1 plus the largest depth of its elements or
    member values. A container deeper than ``MAX_NESTING_DEPTH`` raises
    ``ValueError`` before its contents are descended into, which bounds the
    recursion so that ``RecursionError`` cannot occur for any input,
    including self-referencing structures.
    """
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return _number_to_json(value)
    if isinstance(value, float):
        return _number_to_json(value)
    if isinstance(value, str):
        return _string_to_json(value)
    if isinstance(value, list):
        if depth > MAX_NESTING_DEPTH:
            raise ValueError(
                f"nesting depth {depth} exceeds MAX_NESTING_DEPTH ({MAX_NESTING_DEPTH})"
            )
        return "[" + ",".join(_serialize(item, depth + 1) for item in value) + "]"
    if isinstance(value, dict):
        if depth > MAX_NESTING_DEPTH:
            raise ValueError(
                f"nesting depth {depth} exceeds MAX_NESTING_DEPTH ({MAX_NESTING_DEPTH})"
            )
        items = []
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"object keys must be str, got {type(key).__name__}")
            items.append((key, item))
        items.sort(key=lambda pair: _utf16_key(pair[0]))
        return (
            "{"
            + ",".join(
                _string_to_json(key) + ":" + _serialize(item, depth + 1) for key, item in items
            )
            + "}"
        )
    raise TypeError(f"unsupported type: {type(value).__name__}")


def canonicalize(value: Any) -> bytes:
    """Return the RFC 8785 canonical JSON serialization of *value* as UTF-8 bytes.

    Accepted types: ``None``, ``bool``, ``int``, ``float``, ``str``,
    ``list`` and ``dict`` with ``str`` keys; anything else raises
    ``TypeError``. A value whose nesting depth exceeds ``MAX_NESTING_DEPTH``
    raises ``ValueError`` (PEL 2.2 ``limit_exceeded``). See the module
    docstring for the exact serialization rules.
    """
    return _serialize(value, 1).encode("utf-8")


def hash_bytes(data: bytes | bytearray) -> str:
    """Return ``H(b)`` (PEL 3.1): ``"sha256:"`` plus the lowercase hex digest.

    ``data`` may be ``bytes`` or ``bytearray``; any other type raises
    ``TypeError``.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"expected bytes or bytearray, got {type(data).__name__}")
    return "sha256:" + hashlib.sha256(data).hexdigest()


def content_hash(content: bytes | str) -> str:
    """Return the content hash (PEL 3.2) of *content*.

    Bytes are hashed exactly as given. A ``str`` is hashed as its exact
    UTF-8 encoding: no Unicode normalization, no line-ending translation,
    no stripping, no byte order mark handling. A ``str`` containing a lone
    surrogate raises ``ValueError`` (its UTF-8 encoding does not exist);
    other types raise ``TypeError``. Empty content gives ``EMPTY_HASH``.
    """
    if isinstance(content, str):
        try:
            return hash_bytes(content.encode("utf-8"))
        except UnicodeEncodeError:
            raise ValueError("content contains a lone surrogate; UTF-8 encoding is impossible")
    if isinstance(content, (bytes, bytearray)):
        return hash_bytes(content)
    raise TypeError(f"expected bytes or str, got {type(content).__name__}")


def parameters_hash(parameters: dict[str, Any] | None) -> str:
    """Return the parameters hash (PEL 3.3).

    ``None`` gives ``EMPTY_HASH``. A ``dict`` gives ``H(canonicalize(parameters))``
    of the object exactly as passed: all members including
    ``provider_specific``, no defaults added, nothing removed (``{}`` gives
    ``H(b"{}")``). Any other type raises ``TypeError``.
    """
    if parameters is None:
        return EMPTY_HASH
    if not isinstance(parameters, dict):
        raise TypeError(f"expected dict or None, got {type(parameters).__name__}")
    return hash_bytes(canonicalize(parameters))


def record_hash(record: dict[str, Any]) -> str:
    """Return the record hash (PEL 3.4) of *record*.

    ``H(canonicalize(R'))`` where ``R'`` is the record with exactly the
    members ``integrity.record_hash`` and ``integrity.signature`` deleted
    (not set to null); ``integrity`` itself stays, even if it becomes
    empty. Every other member, including ``extensions`` and unknown
    members, is covered.

    The argument is not mutated and not deep-copied: ``R'`` is built from
    shallow copies of the top-level dict and of ``integrity``. A record
    that is too deep therefore raises the ``ValueError`` of
    ``canonicalize`` rather than ``RecursionError``.

    ``TypeError`` is raised when ``record`` is not a dict, or when
    ``integrity`` is present and not a dict.
    """
    if not isinstance(record, dict):
        raise TypeError(f"expected dict, got {type(record).__name__}")
    stripped = dict(record)
    integrity = _record_hash_integrity(record)
    if integrity is not None:
        stripped["integrity"] = integrity
    return hash_bytes(canonicalize(stripped))


def _record_hash_integrity(record: dict[str, Any]) -> dict[str, Any] | None:
    """Return ``integrity`` without ``record_hash`` and ``signature`` (PEL 3.4).

    ``None`` when the record has no ``integrity`` member; ``TypeError`` when
    it is not a dict.
    """
    if "integrity" not in record:
        return None
    integrity = record["integrity"]
    if not isinstance(integrity, dict):
        raise TypeError(f"integrity must be a dict, got {type(integrity).__name__}")
    return {
        key: value for key, value in integrity.items() if key not in ("record_hash", "signature")
    }


class CanonicalRecord:
    """The canonical form of one record, serialized once per top-level member.

    A JCS object is ``{`` + its members in UTF-16 key order, each written as
    ``key:value``, joined by ``,`` + ``}``; the text of one member does not
    depend on the others. So the canonical bytes of the record with one
    top-level member replaced (the record hash drops two members of
    ``integrity``, the signing input two members of ``integrity.signature``)
    are the stored member texts with only that member re-serialized, and
    they are byte-identical to :func:`canonicalize` of the modified record.

    This is how ``verify_bundle`` checks the record size, computes the
    record hash and builds the signing input with one serialization of the
    large members. The record must not be mutated while this object is in
    use.

    Raises (on construction): exactly what ``canonicalize(record)`` raises.
    """

    __slots__ = ("_order", "_parts", "_record", "_record_hash", "size")

    def __init__(self, record: dict[str, Any]) -> None:
        if not isinstance(record, dict):
            raise TypeError(f"expected dict, got {type(record).__name__}")
        members: list[tuple[str, Any]] = []
        for key, item in record.items():
            if not isinstance(key, str):
                raise TypeError(f"object keys must be str, got {type(key).__name__}")
            members.append((key, item))
        members.sort(key=lambda pair: _utf16_key(pair[0]))
        self._record = record
        self._order: tuple[str, ...] = tuple(key for key, _ in members)
        # A top-level object has depth 1, so its member values have depth 2
        # (the depth canonicalize() passes to them).
        self._parts: dict[str, str] = {
            key: _string_to_json(key) + ":" + _serialize(item, 2) for key, item in members
        }
        self._record_hash: str | Exception | None = None
        #: Length in bytes of ``canonicalize(record)``.
        self.size: int = len(self._join(None, "").encode("utf-8"))

    def _join(self, replaced: str | None, text: str) -> str:
        return (
            "{"
            + ",".join(text if key == replaced else self._parts[key] for key in self._order)
            + "}"
        )

    def replacing(self, key: str, value: Any) -> bytes:
        """Return ``canonicalize(R)`` where ``R`` is the record with the
        existing top-level member *key* set to *value*.

        Raises ``KeyError`` when the record has no member *key*, and what
        ``canonicalize`` raises for *value*.
        """
        if key not in self._parts:
            raise KeyError(key)
        text = _string_to_json(key) + ":" + _serialize(value, 2)
        return self._join(key, text).encode("utf-8")

    def record_hash(self) -> str:
        """Return ``record_hash(record)`` (PEL 3.4), computed once.

        Raises what :func:`record_hash` raises (the same exception on every
        call).
        """
        if self._record_hash is None:
            try:
                integrity = _record_hash_integrity(self._record)
                if integrity is None:
                    data = self._join(None, "").encode("utf-8")
                else:
                    data = self.replacing("integrity", integrity)
                self._record_hash = hash_bytes(data)
            except (TypeError, ValueError) as exc:
                self._record_hash = exc
        if isinstance(self._record_hash, Exception):
            raise self._record_hash
        return self._record_hash


def _prompt_bytes(prompt: bytes | str) -> bytes | bytearray:
    """Return the exact bytes of *prompt* (UTF-8 for ``str``), per PEL 3.2."""
    if isinstance(prompt, str):
        try:
            return prompt.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("prompt contains a lone surrogate; UTF-8 encoding is impossible")
    if isinstance(prompt, (bytes, bytearray)):
        return prompt
    raise TypeError(f"expected bytes or str, got {type(prompt).__name__}")


def prompt_hash(prompt: bytes | str, key: bytes | None = None) -> str:
    """Return the prompt hash (PEL 3.6) of *prompt*.

    Without a key (mode ``sha256``): the same value as
    ``content_hash(prompt)``, i.e. ``H`` over the exact UTF-8 bytes of the
    prompt. With a key (mode ``hmac-sha256``): ``"hmac-sha256:"`` followed
    by the 64 lowercase hex digits of HMAC-SHA256 keyed with *key* over the
    same bytes. *key* must be at least 32 bytes; a shorter key raises
    ``ValueError``.
    """
    data = _prompt_bytes(prompt)
    if key is None:
        return hash_bytes(data)
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError(f"key must be bytes, got {type(key).__name__}")
    if len(key) < _MIN_HMAC_KEY_BYTES:
        raise ValueError(f"HMAC key must be at least {_MIN_HMAC_KEY_BYTES} bytes")
    return "hmac-sha256:" + hmac.new(key, data, hashlib.sha256).hexdigest()


def key_id(public_key: bytes) -> str:
    """Return the key identifier (PEL 4.2) of an Ed25519 public key.

    ``"ed25519:"`` followed by the base64url encoding (without padding) of
    SHA-256(*public_key*), using all 43 characters, so the result has 51
    characters. *public_key* must be exactly 32 bytes: ``ValueError``
    otherwise, ``TypeError`` for non-``bytes`` input.
    """
    if not isinstance(public_key, (bytes, bytearray)):
        raise TypeError(f"expected bytes, got {type(public_key).__name__}")
    if len(public_key) != _ED25519_KEY_BYTES:
        raise ValueError(f"Ed25519 public key must be exactly {_ED25519_KEY_BYTES} bytes")
    digest = hashlib.sha256(bytes(public_key)).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return "ed25519:" + encoded
