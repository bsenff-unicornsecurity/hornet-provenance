"""
CPL v0.2 record validator and the PEL 5.2 verification procedure.

This module validates records against the record model of
:file:`docs/specs/CPL.md` section 6 and runs the full verification procedure
of :file:`docs/specs/PEL.md` section 5.2: trust resolution, strict parsing
(PEL 2.2), record-model findings (CPL 6), the three hash checks (PEL 3.7)
and the signature steps (PEL 5.2, steps 6 to 13, delegated to
:func:`hornet_cpl.signing.verify_signature`).

Every verification entry point (:func:`validate_record`,
:func:`validate_record_bytes`, :meth:`CPLValidator.validate`) returns a
:class:`ValidationReport` and never raises, for any argument values; the
first failing step ends verification (fail closed) and any condition that
does not explicitly pass yields ``valid = False``.

Every hash comes from :mod:`hornet_cpl.pel`; this module hashes nothing
itself. The strict parser is iterative: no input of any size or depth
raises ``RecursionError`` or anything but :class:`hornet_cpl.signing.PELError`.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from . import pel
from .signing import PELError, _verify_signature
from .trust import PinnedKey, TrustStore, load_key_file
from .types import EXT_PATTERN, ExecutionEnvironment, Operation, ProducerType, RefType

__all__ = [
    "CODE_ORDER",
    "PARSE_CODES",
    "REGISTERED_EXTENSIONS",
    "CPLValidator",
    "ValidationReport",
    "check_record_model",
    "check_value",
    "document_order_key",
    "load_trust",
    "parse_strict",
    "pointer",
    "validate_record",
    "validate_record_bytes",
]

# Parse codes in rank order (PEL 2.2 / 2.5): the first applicable code in
# this order is the one reported.
PARSE_CODES: tuple[str, ...] = (
    "invalid_json",
    "limit_exceeded",
    "duplicate_key",
    "number_not_finite",
    "integer_out_of_range",
    "lone_surrogate",
)

# The record-model error codes in precedence order (CPL 6.3 table order).
CODE_ORDER: tuple[str, ...] = (
    "unsupported_version",
    "missing_field",
    "unknown_field",
    "invalid_field",
    "invalid_timestamp",
    "duplicate_input_ref",
)

# The extension names registered in CPL section 3.9.
REGISTERED_EXTENSIONS = frozenset(
    {
        "x-hcpl-retroactive",
        "x-hcpl-transition",
        "x-hcpl-relations",
        "x-hcpl-iteration",
        "x-hcpl-profile",
        "x-hcpl-release-source",
    }
)

# Largest integer literal accepted by the strict parser (PEL 2.2, rule 4).
_MAX_SAFE_INT: int = 2**53 - 1

# RFC 8259 digits; str.isdigit() would also accept non-ASCII digits such as "\uff11".
_ASCII_DIGITS: frozenset[str] = frozenset("0123456789")

# PEL 2.2 rule 1: the only characters allowed around a JSON text.
_JSON_WHITESPACE: str = " \t\n\r"

# A JSON integer literal with more than this many digits is always outside
# +/- (2**53 - 1), which has 16 digits.
_LONG_INTEGER_DIGITS: int = 16

# Value-level codes checked by :func:`check_value`, in check order.
_VALUE_CODES: tuple[str, ...] = (
    "invalid_json",
    "limit_exceeded",
    "number_not_finite",
    "integer_out_of_range",
    "lone_surrogate",
)

# Patterns of CPL sections 3.1, 3.3, 3.4, 3.6 and 3.9.
_RECORD_ID_RE = re.compile(
    r"^cpl:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_HMAC_HASH_RE = re.compile(r"^hmac-sha256:[0-9a-f]{64}$")
_HASH_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_TIMESTAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$")
_TOKEN_RE = re.compile(r"^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-]{2,3})?$")

# Known vocabulary (CPL 3.2, 3.3, 3.4, 3.5; decision D9).
_PRODUCER_TYPES = frozenset(member.value for member in ProducerType)
_OPERATIONS = frozenset(member.value for member in Operation)
_REF_TYPES = frozenset(member.value for member in RefType)
_EXECUTION_ENVIRONMENTS = frozenset(member.value for member in ExecutionEnvironment)

# Closed objects of the record model (CPL 3): the allowed member names.
_TOP_LEVEL_FIELDS = frozenset(
    {
        "cpl_version",
        "record_id",
        "timestamp_utc",
        "origin",
        "input_refs",
        "transformation",
        "integrity",
        "context",
        "extensions",
    }
)
_ORIGIN_FIELDS = frozenset(
    {"producer_type", "producer_id", "producer_version", "execution_environment"}
)
_INPUT_REF_FIELDS = frozenset({"ref_type", "ref_id", "hash"})
_TRANSFORMATION_FIELDS = frozenset(
    {
        "operation",
        "parameters",
        "parameters_hash",
        "system_prompt_hash",
        "input_hash",
        "hash_alg",
        "hash_key_id",
        "description",
    }
)
_PARAMETERS_FIELDS = frozenset(
    {
        "temperature",
        "top_p",
        "top_k",
        "max_tokens",
        "seed",
        "stop_sequences",
        "provider_specific",
    }
)
_CONTEXT_FIELDS = frozenset(
    {"models_used", "datasets", "planning_docs", "memory_sources", "tools_invoked", "provider_refs"}
)
_PROVIDER_REF_FIELDS = frozenset({"provider", "request_id"})
_INTEGRITY_FIELDS = frozenset({"content_hash", "record_hash", "signature"})
_SIGNATURE_FIELDS = frozenset(
    {"algorithm", "key_id", "signer_id", "signed_at", "value", "timestamp_token"}
)
_RETROACTIVE_FIELDS = frozenset({"source", "recorded_at"})
_TRANSITION_FIELDS = frozenset({"subject_type", "subject_id", "from", "to", "sequence"})
_TRANSITION_REQUIRED = ("subject_type", "subject_id", "from", "to")
_RELATIONS = frozenset({"derived_from", "triggered_by", "supersedes"})
_ITERATION_FIELDS = frozenset({"loop_id", "iteration"})
_PROFILE_FIELDS = frozenset({"signing", "content", "content_reason"})


@dataclass(frozen=True)
class Finding:
    """A record-model finding (CPL 6.2).

    Attributes:
        code: A registered error code, or ``"unknown_extension"``.
        path: An RFC 6901 JSON Pointer into the checked document; ``""`` for
            the whole document, and for a missing member the pointer to where
            it would be.
        severity: ``"error"`` or ``"warning"``.
    """

    code: str
    path: str
    severity: str = "error"


@dataclass(frozen=True)
class ValidationReport:
    """The result of a record verification (PEL 5.3).

    Attributes:
        valid: True only when every step of PEL 5.2 passed.
        error_code: The failing step's code, or ``None`` when valid.
        error_path: The JSON Pointer of the failure, or ``None`` when valid
            or when the code is ``invalid_key_file``.
        record_hash: The recomputed record hash (PEL 3.4) whenever it could
            be computed, else ``None``.
        signed: True only when the signature step 12 passed.
        key_id: ``integrity.signature.key_id`` when it is a string, else
            ``None``.
        warnings: The ``unknown_extension`` warnings of the record-model
            step, as ``{"code", "path"}`` dicts, whenever that step ran.
        findings: All record-model findings, errors first (by precedence,
            then document order) and then warnings in document order.
    """

    valid: bool
    error_code: str | None
    error_path: str | None
    record_hash: str | None
    signed: bool
    key_id: str | None
    warnings: tuple[dict[str, Any], ...] = ()
    findings: tuple[Finding, ...] = field(default=(), compare=False)

    def to_dict(self) -> dict[str, Any]:
        """Return the PEL 5.3 object: exactly the seven members, in order."""
        return {
            "valid": self.valid,
            "error_code": self.error_code,
            "error_path": self.error_path,
            "record_hash": self.record_hash,
            "signed": self.signed,
            "key_id": self.key_id,
            "warnings": [dict(item) for item in self.warnings],
        }


def pointer(tokens: Any) -> str:
    """Return the RFC 6901 JSON Pointer string for the path *tokens*.

    Each token is escaped (``~`` to ``~0``, ``/`` to ``~1``); an empty
    sequence gives the empty pointer of the whole document.
    """
    if not tokens:
        return ""
    parts: list[str] = []
    for token in tokens:
        if not isinstance(token, str):
            token = str(token)
        parts.append(token.replace("~", "~0").replace("/", "~1"))
    return "/" + "/".join(parts)


def _esc(token: str) -> str:
    """Escape one path token per RFC 6901 (``~`` to ``~0``, ``/`` to ``~1``)."""
    return token.replace("~", "~0").replace("/", "~1")


def _utf16_units(text: str) -> tuple[int, ...]:
    """Return the UTF-16 code-unit sequence of *text* (JCS member order)."""
    units: list[int] = []
    for ch in text:
        cp = ord(ch)
        if cp <= 0xFFFF:
            units.append(cp)
        else:
            value = cp - 0x10000
            units.append(0xD800 + (value >> 10))
            units.append(0xDC00 + (value & 0x3FF))
    return tuple(units)


def _token_sort_key(token: str) -> tuple[int, object]:
    """Return the document-order sort key of one path token.

    Object member names compare by their UTF-16 code units (JCS order);
    array indices compare numerically; a member name never collides with an
    index because the two kinds sort in distinct groups.
    """
    digits = ""
    if token and all(char in "0123456789" for char in token):
        digits = token
    if digits:
        return (0, int(digits))
    return (1, _utf16_units(token))


def document_order_key(tokens: Any) -> tuple[tuple[int, object], ...]:
    """Return a sort key implementing the document order of a path.

    Document order (CPL 6.2): depth-first traversal visiting object members
    in JCS member order and array elements by ascending index, with a path
    before every path it prefixes. The key compares token by token: array
    indices numerically, object member names by their UTF-16 code units.
    """
    normalized: list[str] = []
    for token in tokens:
        if not isinstance(token, str):
            token = str(token)
        normalized.append(token)
    return tuple(_token_sort_key(token) for token in normalized)


def _is_valid_timestamp(text: Any) -> bool:
    """Return True when *text* is a valid CPL 3.1 timestamp (pattern and
    real calendar date and time, seconds 00 to 59)."""
    if not isinstance(text, str) or _TIMESTAMP_RE.fullmatch(text) is None:
        return False
    try:
        datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ")  # noqa: DTZ007
    except ValueError:
        return False
    return True


def _is_hash(value: Any) -> bool:
    """Return True when *value* matches the ``sha256:`` hash pattern."""
    return isinstance(value, str) and _HASH_RE.fullmatch(value) is not None


def _is_hash_like(value: Any) -> bool:
    """Return True when *value* is a well-formed ``sha256:`` or
    ``hmac-sha256:`` hash (the mode check decides which one is required)."""
    return isinstance(value, str) and (
        _HASH_RE.fullmatch(value) is not None or _HMAC_HASH_RE.fullmatch(value) is not None
    )


def _is_extension_value(value: Any) -> bool:
    """Return True when *value* is an ``x-<vendor>-<name>`` extension value."""
    return isinstance(value, str) and EXT_PATTERN.fullmatch(value) is not None


def _is_json_number(value: Any) -> bool:
    """Return True for a JSON number (int or float, bool excluded)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_integral(value: Any) -> bool:
    """Return True when *value* is a JSON integer (CPL 3.4 "integer").

    An ``int`` or a ``float`` with an integral value, within
    +/- (2**53 - 1); ``bool`` is never a number.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            return False
        value = int(value)
    return bool(-_MAX_SAFE_INT <= value <= _MAX_SAFE_INT)


def _in_range(value: float, low: float, high: float) -> bool:
    """Return True when the finite number *value* is within [low, high]."""
    return low <= value <= high


def _has_lone_surrogate(text: str) -> bool:
    """Return True when *text* contains a surrogate code point."""
    return _SURROGATE_RE.search(text) is not None


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def _check_value(value: Any, max_depth: int, state: dict[str, bool]) -> None:
    """Iteratively scan *value*, recording the first failing rule in *state*.

    Rules in rank order (PEL 2.5): a non-JSON type or a non-str key
    (``invalid_json``), a nesting depth above *max_depth*
    (``limit_exceeded``), a non-finite float (``number_not_finite``), an int
    outside +/- (2**53 - 1) or a float that canonicalizes to one
    (``integer_out_of_range``), a lone surrogate in
    a string or a key (``lone_surrogate``). The depth of a value is 0 for a
    scalar and 1 plus the largest depth of its elements for an array or
    object (CPL 4.4), so only a dict or list deeper than *max_depth* is
    ``limit_exceeded``; a scalar inside the deepest container adds no
    level. The walk is iterative and stops descending below depth
    ``max_depth + 1``, so a cyclic value terminates.
    """
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            if depth > max_depth:
                state.setdefault("limit_exceeded", True)
            descend = depth < max_depth + 1
            for key, child in item.items():
                if not isinstance(key, str):
                    state.setdefault("invalid_json", True)
                elif _has_lone_surrogate(key):
                    state.setdefault("lone_surrogate", True)
                if descend:
                    stack.append((child, depth + 1))
        elif isinstance(item, list):
            if depth > max_depth:
                state.setdefault("limit_exceeded", True)
            if depth < max_depth + 1:
                for child in item:
                    stack.append((child, depth + 1))
        elif isinstance(item, str):
            if _has_lone_surrogate(item):
                state.setdefault("lone_surrogate", True)
        elif isinstance(item, bool) or item is None:
            pass
        elif isinstance(item, int):
            if not -_MAX_SAFE_INT <= item <= _MAX_SAFE_INT:
                state.setdefault("integer_out_of_range", True)
        elif isinstance(item, float):
            if not math.isfinite(item):
                state.setdefault("number_not_finite", True)
            elif pel.is_unsafe_integral_float(item):
                state.setdefault("integer_out_of_range", True)
        else:
            state.setdefault("invalid_json", True)


def _require_depth_limit(max_depth: Any) -> int:
    """Validate the configurable ``max_depth`` (CPL 4.4) and return it.

    It must be an ``int`` (``bool`` excluded) in 1 to
    ``pel.MAX_NESTING_DEPTH``; the limit may be lowered, never raised above
    256. Anything else is a caller error and raises a plain ``ValueError``
    (not a ``PELError``), before the value or the text is examined.
    """
    if isinstance(max_depth, bool) or not isinstance(max_depth, int):
        # CPL 4.4 pins the caller error to a plain ValueError.
        raise ValueError("max_depth must be an int")  # noqa: TRY004
    if not 1 <= max_depth <= pel.MAX_NESTING_DEPTH:
        raise ValueError(f"max_depth must be 1 to {pel.MAX_NESTING_DEPTH}, not {max_depth}")
    return max_depth


def check_value(value: Any, max_depth: int = pel.MAX_NESTING_DEPTH) -> str | None:
    """Apply the value-level step-1 rules to *value* and return the first
    failing code, or ``None`` when *value* passes (PEL 2.2 / 2.5).

    The rules are, in rank order: a non-JSON type anywhere (tuple, set,
    bytes, other objects) or a non-str key (``invalid_json``); a nesting
    depth above *max_depth* (``limit_exceeded``), where the depth is 0 for a
    scalar and only arrays and objects count (CPL 4.4); a ``nan``/``inf``
    float (``number_not_finite``); an int outside +/- (2**53 - 1), ``bool``
    excluded, or a float that canonicalizes to such an integer
    (``integer_out_of_range``); a lone surrogate in a string or a
    key (``lone_surrogate``). The check is iterative and never raises for
    any *value*. A *max_depth* outside 1 to ``pel.MAX_NESTING_DEPTH`` is a
    caller error: a plain ``ValueError`` (not a ``PELError``) is raised
    before *value* is examined (CPL 4.4).
    """
    _require_depth_limit(max_depth)
    state: dict[str, bool] = {}
    _check_value(value, max_depth, state)
    for code in _VALUE_CODES:
        if state.get(code):
            return code
    return None


def _strict_load(text: str, max_depth: int) -> Any:
    """Parse *text* per PEL 2.2, raising ``PELError`` with ``path = ""``.

    The checks run in rank order: ``invalid_json`` (not exactly one JSON
    text); ``limit_exceeded`` (nesting depth above *max_depth*);
    ``duplicate_key``; ``number_not_finite``; ``integer_out_of_range``;
    ``lone_surrogate``. The decoder hooks record flags instead of raising,
    so the highest-ranked failing rule is reported regardless of the text
    position of the offending token (PEL 2.5).
    """
    state: dict[str, bool] = {}

    def pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        seen: set[str] = set()
        for name, _ in pairs:
            if name in seen:
                state["duplicate_key"] = True
            seen.add(name)
        return dict(pairs)

    def constant_hook(token: str) -> Any:
        state["number_not_finite"] = True
        return float("nan") if token == "NaN" else float("inf")

    def float_hook(text: str) -> float:
        value = float(text)
        if not math.isfinite(value):
            state["number_not_finite"] = True
        elif pel.is_unsafe_integral_float(value):
            state["integer_out_of_range"] = True
        return value

    def int_hook(text: str) -> int:
        digits = text[1:] if text[:1] == "-" else text
        # Longer than 16 digits the literal is out of range and int() must
        # not be called (Python 3.11+ refuses 4300+ digit strings).
        if len(digits) > _LONG_INTEGER_DIGITS:
            state["integer_out_of_range"] = True
            return 0
        value = int(text)
        if not -_MAX_SAFE_INT <= value <= _MAX_SAFE_INT:
            state["integer_out_of_range"] = True
        return value

    # PEL 2.2 rule 1: only JSON whitespace (space, tab, LF, CR) may surround
    # the document; str.strip() would also accept Unicode whitespace.
    stripped = text.lstrip(_JSON_WHITESPACE)
    try:
        data, end = json.JSONDecoder(
            object_pairs_hook=pairs_hook,
            parse_constant=constant_hook,
            parse_float=float_hook,
            parse_int=int_hook,
        ).raw_decode(stripped)
    except (json.JSONDecodeError, ValueError) as exc:
        raise PELError("invalid_json", str(exc), path="") from exc
    if stripped[end:].strip(_JSON_WHITESPACE):
        raise PELError("invalid_json", "document is not exactly one JSON text", path="")
    _check_value(data, max_depth, state)
    for code in PARSE_CODES:
        if state.get(code):
            raise PELError(code, path="")
    return data


def _iterative_syntax_check(text: str) -> bool:
    """Return True when *text* is exactly one JSON text per RFC 8259, with
    the extra tokens ``NaN``, ``Infinity`` and ``-Infinity`` accepted in
    number position (PEL 2.2: a text that fails rule 1 only because of the
    tokens of rule 3 counts as passing rule 1 here).

    The scan is a fully iterative state machine (an explicit stack of open
    containers and a state for the next expected token); string literals
    are skipped, so no depth of input can raise ``RecursionError``.
    """
    length = len(text)
    whitespace = " \t\n\r"

    def skip_ws(position: int) -> int:
        while position < length and text[position] in whitespace:
            position += 1
        return position

    def skip_string(start: int) -> int | None:
        """Return the index just past the string opened at *start*, or
        ``None`` when the text does not hold a complete string there."""
        position = start + 1
        while position < length:
            ch = text[position]
            if ch == "\\":
                if position + 1 >= length:
                    return None
                nxt = text[position + 1]
                if nxt == "u":
                    if position + 5 >= length:
                        return None
                    for offset in range(2, 6):
                        if text[position + offset] not in "0123456789abcdefABCDEF":
                            return None
                    position += 6
                elif nxt in '"/\\bfnrt':
                    position += 2
                else:
                    return None
            elif ch == '"':
                return position + 1
            elif ch < " ":
                # RFC 8259: U+0000-U+001F must be escaped inside a string.
                return None
            else:
                position += 1
        return None

    def read_number(position: int) -> int | None:
        """Return the index just past the JSON number at *position*, or
        ``None`` when the text does not hold a well-formed number there.

        The integer part follows RFC 8259: ``0`` alone, or a non-zero
        digit followed by digits (no leading zeros).
        """
        if text[position] == "-":
            position += 1
        if position >= length or text[position] not in _ASCII_DIGITS:
            return None
        if text[position] == "0" and position + 1 < length and text[position + 1] in _ASCII_DIGITS:
            return None
        while position < length and text[position] in _ASCII_DIGITS:
            position += 1
        if position < length and text[position] == ".":
            position += 1
            if position >= length or text[position] not in _ASCII_DIGITS:
                return None
            while position < length and text[position] in _ASCII_DIGITS:
                position += 1
        if position < length and text[position] in "eE":
            position += 1
            if position < length and text[position] in "+-":
                position += 1
            if position >= length or text[position] not in _ASCII_DIGITS:
                return None
            while position < length and text[position] in _ASCII_DIGITS:
                position += 1
        return position

    # States for the next expected token.
    STATE_VALUE = "value"  # a value or ']' (just after '[')
    STATE_VALUE_STRICT = "value_strict"  # a value, required (after ',' in an array)
    STATE_KEY = "key"  # a member name or '}' (just after '{')
    STATE_KEY_STRICT = "key_strict"  # a member name, required (after ',')
    STATE_COLON = "colon"  # ':' (just after a member name)
    STATE_OBJ_AFTER = "obj_after"  # ',' or '}' (a value in an object)
    STATE_ARR_AFTER = "arr_after"  # ',' or ']' (a value in an array)
    STATE_END = "end"  # only whitespace may remain

    def read_scalar(position: int) -> int | None:
        """Return the index just past the scalar at *position*, or
        ``None`` when the text does not hold a complete scalar there."""
        ch = text[position]
        if ch == '"':
            return skip_string(position)
        for literal, consumed in (
            ("true", 4),
            ("false", 5),
            ("null", 4),
            ("-Infinity", 9),
            ("Infinity", 8),
            ("NaN", 3),
        ):
            if text.startswith(literal, position):
                return position + consumed
        if ch == "-" or ch in _ASCII_DIGITS:
            return read_number(position)
        return None

    position = skip_ws(0)
    if position >= length:
        return False
    stack: list[str] = []
    if text[position] == "{":
        stack.append("o")
        state = STATE_KEY
        position += 1
    elif text[position] == "[":
        stack.append("a")
        state = STATE_VALUE
        position += 1
    else:
        scalar_end = read_scalar(position)
        if scalar_end is None:
            return False
        position = scalar_end
        state = STATE_END

    while True:
        if state == STATE_END:
            return skip_ws(position) == length
        position = skip_ws(position)
        if position >= length:
            return False
        ch = text[position]
        if state == STATE_VALUE_STRICT:
            if ch == "{":
                stack.append("o")
                state = STATE_KEY
                position += 1
            elif ch == "[":
                stack.append("a")
                state = STATE_VALUE
                position += 1
            else:
                scalar_end = read_scalar(position)
                if scalar_end is None:
                    return False
                position = scalar_end
                state = STATE_OBJ_AFTER if stack and stack[-1] == "o" else STATE_ARR_AFTER
            continue
        if state == STATE_VALUE:
            if ch == "{":
                stack.append("o")
                state = STATE_KEY
                position += 1
            elif ch == "[":
                stack.append("a")
                state = STATE_VALUE
                position += 1
            elif ch == "]" and stack and stack[-1] == "a":
                stack.pop()
                if not stack:
                    state = STATE_END
                else:
                    state = STATE_OBJ_AFTER if stack[-1] == "o" else STATE_ARR_AFTER
                position += 1
            else:
                scalar_end = read_scalar(position)
                if scalar_end is None:
                    return False
                position = scalar_end
                state = STATE_OBJ_AFTER if stack and stack[-1] == "o" else STATE_ARR_AFTER
        elif state == STATE_KEY:
            if ch == "}":
                stack.pop()
                if not stack:
                    state = STATE_END
                else:
                    state = STATE_OBJ_AFTER if stack[-1] == "o" else STATE_ARR_AFTER
                position += 1
            elif ch == '"':
                key_end = skip_string(position)
                if key_end is None:
                    return False
                position = key_end
                state = STATE_COLON
            else:
                return False
        elif state == STATE_COLON:
            if ch != ":":
                return False
            position += 1
            state = STATE_VALUE
        elif state == STATE_OBJ_AFTER:
            if ch == ",":
                position += 1
                state = STATE_KEY_STRICT
            elif ch == "}":
                stack.pop()
                if not stack:
                    state = STATE_END
                else:
                    state = STATE_OBJ_AFTER if stack[-1] == "o" else STATE_ARR_AFTER
                position += 1
            else:
                return False
        elif state == STATE_KEY_STRICT:
            if ch != '"':
                return False
            key_end = skip_string(position)
            if key_end is None:
                return False
            position = key_end
            state = STATE_COLON
        else:  # STATE_ARR_AFTER
            if ch == ",":
                position += 1
                state = STATE_VALUE_STRICT
            elif ch == "]":
                stack.pop()
                if not stack:
                    state = STATE_END
                else:
                    state = STATE_OBJ_AFTER if stack[-1] == "o" else STATE_ARR_AFTER
                position += 1
            else:
                return False


def parse_strict(data: bytes | bytearray | str, max_depth: int = pel.MAX_NESTING_DEPTH) -> Any:
    """Parse *data* as a document per PEL 2.2 and return its JSON value.

    *data* is ``bytes``, ``bytearray`` or ``str``. The first applicable code
    in :data:`PARSE_CODES` rank order is raised as
    ``PELError(code, path="")`` and nothing else, for any *data*:

    - ``invalid_json``: bytes that are not valid UTF-8, a ``str`` that
      cannot be UTF-8 encoded, a leading byte order mark (U+FEFF), or a
      text that is not exactly one JSON text per RFC 8259;
    - ``limit_exceeded``: a nesting depth (CPL 4.4) above *max_depth*;
    - ``duplicate_key``: an object with two equal member names after
      unescaping;
    - ``number_not_finite``: ``NaN``, ``Infinity``, ``-Infinity``, or a
      number whose magnitude overflows a double to infinity;
    - ``integer_out_of_range``: an integer literal outside
      +/- (2**53 - 1), or any other number whose value canonicalizes to one
      (an integral double of magnitude above 2**53 - 1 and below 1e21);
    - ``lone_surrogate``: a ``\\uD800``-``\\uDFFF`` escape that is not part
      of a valid surrogate pair, in a string or a member name.

    A *max_depth* outside 1 to ``pel.MAX_NESTING_DEPTH`` is a caller error
    (CPL 4.4): a plain ``ValueError`` (not a ``PELError``) is raised before
    *data* is examined.
    """
    _require_depth_limit(max_depth)
    if isinstance(data, (bytes, bytearray)):
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PELError("invalid_json", f"not valid UTF-8: {exc}", path="") from exc
    elif isinstance(data, str):
        try:
            data.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise PELError("invalid_json", f"cannot be UTF-8 encoded: {exc}", path="") from exc
        text = data
    else:
        raise PELError("invalid_json", f"expected bytes or str, got {type(data).__name__}", path="")
    if text.startswith("\ufeff"):
        raise PELError("invalid_json", "document begins with a byte order mark", path="")

    depth = 0
    max_found = 0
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
            max_found = max(max_found, depth)
            if depth > max_depth:
                # Rank rule: decide rule 1 (iteratively, accepting the
                # non-finite tokens of rule 3) before reporting the limit.
                if _iterative_syntax_check(text):
                    raise PELError(
                        "limit_exceeded",
                        f"nesting depth exceeds {max_depth}",
                        path="",
                    )
                raise PELError("invalid_json", "not exactly one JSON text", path="")
        elif ch in "]}":
            depth -= 1
    return _strict_load(text, max_depth)


@dataclass(frozen=True)
class _ModelContext:
    """Findings accumulator for one record-model check (CPL 6)."""

    findings: list[Finding] = field(default_factory=list)

    def error(self, code: str, path: str) -> None:
        """Record an error finding at *path*."""
        self.findings.append(Finding(code, path))

    def warning(self, code: str, path: str) -> None:
        """Record a warning finding at *path*."""
        self.findings.append(Finding(code, path, "warning"))


def _check_origin(ctx: _ModelContext, origin: Any) -> None:
    """Check the ``origin`` block (CPL 3.2); it is closed and fully required."""
    if not isinstance(origin, dict):
        ctx.error("invalid_field", "/origin")
        return
    for member in _ORIGIN_FIELDS:
        if member not in origin:
            ctx.error("missing_field", f"/origin/{member}")
    for member in origin:
        if member not in _ORIGIN_FIELDS:
            ctx.error("unknown_field", f"/origin/{_esc(member)}")
    if "producer_type" in origin:
        value = origin["producer_type"]
        if not (
            isinstance(value, str) and (value in _PRODUCER_TYPES or _is_extension_value(value))
        ):
            ctx.error("invalid_field", "/origin/producer_type")
    for member in ("producer_id", "producer_version"):
        if member in origin:
            value = origin[member]
            if not isinstance(value, str) or not value:
                ctx.error("invalid_field", f"/origin/{_esc(member)}")
    if "execution_environment" in origin:
        value = origin["execution_environment"]
        if not isinstance(value, str) or value not in _EXECUTION_ENVIRONMENTS:
            ctx.error("invalid_field", "/origin/execution_environment")


def _check_input_refs(ctx: _ModelContext, refs: Any) -> None:
    """Check ``input_refs`` (CPL 3.3): entries are closed, members required."""
    if not isinstance(refs, list):
        ctx.error("invalid_field", "/input_refs")
        return
    seen: set[tuple[str, str]] = set()
    for index, entry in enumerate(refs):
        path = f"/input_refs/{index}"
        if not isinstance(entry, dict):
            ctx.error("invalid_field", path)
            continue
        for member in _INPUT_REF_FIELDS:
            if member not in entry:
                ctx.error("missing_field", f"{path}/{member}")
        for member in entry:
            if member not in _INPUT_REF_FIELDS:
                ctx.error("unknown_field", f"{path}/{_esc(member)}")
        if "ref_type" in entry:
            value = entry["ref_type"]
            if not (isinstance(value, str) and (value in _REF_TYPES or _is_extension_value(value))):
                ctx.error("invalid_field", f"{path}/ref_type")
        if "ref_id" in entry:
            value = entry["ref_id"]
            if not isinstance(value, str) or not value:
                ctx.error("invalid_field", f"{path}/ref_id")
        if "hash" in entry and not _is_hash(entry["hash"]):
            ctx.error("invalid_field", f"{path}/hash")
        ref_type = entry.get("ref_type")
        ref_id = entry.get("ref_id")
        if isinstance(ref_type, str) and isinstance(ref_id, str):
            pair = (ref_type, ref_id)
            if pair in seen:
                ctx.error("duplicate_input_ref", path)
            else:
                seen.add(pair)


def _check_parameters(ctx: _ModelContext, params: Any) -> None:
    """Check ``transformation.parameters`` (CPL 3.4), a closed object."""
    if not isinstance(params, dict):
        ctx.error("invalid_field", "/transformation/parameters")
        return
    for member in params:
        if member not in _PARAMETERS_FIELDS:
            ctx.error("unknown_field", f"/transformation/parameters/{_esc(member)}")
    if "temperature" in params:
        value = params["temperature"]
        if not _is_json_number(value) or not _in_range(value, 0.0, 2.0):
            ctx.error("invalid_field", "/transformation/parameters/temperature")
    if "top_p" in params:
        value = params["top_p"]
        if not _is_json_number(value) or not _in_range(value, 0.0, 1.0):
            ctx.error("invalid_field", "/transformation/parameters/top_p")
    if "top_k" in params:
        value = params["top_k"]
        if not _is_integral(value) or value < 0:
            ctx.error("invalid_field", "/transformation/parameters/top_k")
    if "max_tokens" in params:
        value = params["max_tokens"]
        if not _is_integral(value) or value < 1:
            ctx.error("invalid_field", "/transformation/parameters/max_tokens")
    if "seed" in params and not _is_integral(params["seed"]):
        ctx.error("invalid_field", "/transformation/parameters/seed")
    if "stop_sequences" in params:
        value = params["stop_sequences"]
        if not isinstance(value, list):
            ctx.error("invalid_field", "/transformation/parameters/stop_sequences")
        else:
            for index, item in enumerate(value):
                if not isinstance(item, str):
                    ctx.error(
                        "invalid_field",
                        f"/transformation/parameters/stop_sequences/{index}",
                    )
    if "provider_specific" in params and not isinstance(params["provider_specific"], dict):
        ctx.error("invalid_field", "/transformation/parameters/provider_specific")


def _check_transformation(ctx: _ModelContext, transformation: Any) -> None:
    """Check the ``transformation`` block (CPL 3.4), a closed object."""
    if not isinstance(transformation, dict):
        ctx.error("invalid_field", "/transformation")
        return
    if "operation" not in transformation:
        ctx.error("missing_field", "/transformation/operation")
    if "parameters_hash" not in transformation:
        ctx.error("missing_field", "/transformation/parameters_hash")
    for member in transformation:
        if member not in _TRANSFORMATION_FIELDS:
            ctx.error("unknown_field", f"/transformation/{_esc(member)}")
    if "operation" in transformation:
        value = transformation["operation"]
        if not (isinstance(value, str) and (value in _OPERATIONS or _is_extension_value(value))):
            ctx.error("invalid_field", "/transformation/operation")
    if "parameters" in transformation:
        _check_parameters(ctx, transformation["parameters"])
    if "parameters_hash" in transformation and not _is_hash(transformation["parameters_hash"]):
        ctx.error("invalid_field", "/transformation/parameters_hash")
    for member in ("system_prompt_hash", "input_hash"):
        if member in transformation and not _is_hash_like(transformation[member]):
            ctx.error("invalid_field", f"/transformation/{member}")
    if "description" in transformation and not isinstance(transformation["description"], str):
        ctx.error("invalid_field", "/transformation/description")

    # hash_alg / hash_key_id mode checks (CPL 3.4); the mode is the declared
    # value when it is a known algorithm, sha256 otherwise.
    hash_alg = transformation.get("hash_alg")
    hash_alg_present = "hash_alg" in transformation
    if hash_alg_present and hash_alg not in ("sha256", "hmac-sha256"):
        ctx.error("invalid_field", "/transformation/hash_alg")
    key_id_present = "hash_key_id" in transformation
    key_id_bad = key_id_present and not (
        isinstance(transformation["hash_key_id"], str)
        and _HASH_KEY_ID_RE.fullmatch(transformation["hash_key_id"]) is not None
    )
    mode_hmac = hash_alg == "hmac-sha256"
    if mode_hmac and not key_id_present:
        key_id_bad = True
    if not mode_hmac and key_id_present:
        key_id_bad = True
    if key_id_bad:
        ctx.error("invalid_field", "/transformation/hash_key_id")
    pattern = _HMAC_HASH_RE if mode_hmac else _HASH_RE
    for member in ("system_prompt_hash", "input_hash"):
        if (
            member in transformation
            and isinstance(transformation[member], str)
            and pattern.fullmatch(transformation[member]) is None
        ):
            ctx.error("invalid_field", f"/transformation/{member}")


def _check_context(ctx: _ModelContext, context: Any) -> None:
    """Check the ``context`` block (CPL 3.5), a closed object of optionals."""
    if not isinstance(context, dict):
        ctx.error("invalid_field", "/context")
        return
    for member in context:
        if member not in _CONTEXT_FIELDS:
            ctx.error("unknown_field", f"/context/{_esc(member)}")
    for member in ("models_used", "datasets", "planning_docs", "memory_sources", "tools_invoked"):
        if member in context:
            value = context[member]
            if not isinstance(value, list):
                ctx.error("invalid_field", f"/context/{member}")
            else:
                for index, item in enumerate(value):
                    if not isinstance(item, str):
                        ctx.error("invalid_field", f"/context/{member}/{index}")
    if "provider_refs" in context:
        value = context["provider_refs"]
        if not isinstance(value, list):
            ctx.error("invalid_field", "/context/provider_refs")
            return
        for index, entry in enumerate(value):
            path = f"/context/provider_refs/{index}"
            if not isinstance(entry, dict):
                ctx.error("invalid_field", path)
                continue
            for member in _PROVIDER_REF_FIELDS:
                if member not in entry:
                    ctx.error("missing_field", f"{path}/{member}")
            for member in entry:
                if member not in _PROVIDER_REF_FIELDS:
                    ctx.error("unknown_field", f"{path}/{_esc(member)}")
            for member in _PROVIDER_REF_FIELDS:
                if member in entry:
                    item = entry[member]
                    if not isinstance(item, str) or not item:
                        ctx.error("invalid_field", f"{path}/{member}")


def _check_signature(ctx: _ModelContext, signature: Any) -> None:
    """Check the signature object (CPL 3.6), closed and fully required."""
    if not isinstance(signature, dict):
        ctx.error("invalid_field", "/integrity/signature")
        return
    for member in _SIGNATURE_FIELDS:
        if member == "timestamp_token":
            continue
        if member not in signature:
            ctx.error("missing_field", f"/integrity/signature/{member}")
    for member in signature:
        if member not in _SIGNATURE_FIELDS:
            ctx.error("unknown_field", f"/integrity/signature/{_esc(member)}")
    for member in ("algorithm", "key_id", "signer_id"):
        if member in signature:
            value = signature[member]
            if not isinstance(value, str) or not value:
                ctx.error("invalid_field", f"/integrity/signature/{member}")
    if "signed_at" in signature and not _is_valid_timestamp(signature["signed_at"]):
        if isinstance(signature["signed_at"], str):
            ctx.error("invalid_timestamp", "/integrity/signature/signed_at")
        else:
            ctx.error("invalid_field", "/integrity/signature/signed_at")
    if "value" in signature and not isinstance(signature["value"], str):
        ctx.error("invalid_field", "/integrity/signature/value")
    if "timestamp_token" in signature:
        value = signature["timestamp_token"]
        if not isinstance(value, str) or (len(value) < 64 or _TOKEN_RE.fullmatch(value) is None):
            ctx.error("invalid_field", "/integrity/signature/timestamp_token")


def _check_integrity(ctx: _ModelContext, integrity: Any) -> None:
    """Check the ``integrity`` block (CPL 3.6), a closed object."""
    if not isinstance(integrity, dict):
        ctx.error("invalid_field", "/integrity")
        return
    for member in ("content_hash", "record_hash"):
        if member not in integrity:
            ctx.error("missing_field", f"/integrity/{member}")
    for member in integrity:
        if member not in _INTEGRITY_FIELDS:
            ctx.error("unknown_field", f"/integrity/{_esc(member)}")
    for member in ("content_hash", "record_hash"):
        if member in integrity and not _is_hash(integrity[member]):
            ctx.error("invalid_field", f"/integrity/{member}")
    if "signature" in integrity:
        _check_signature(ctx, integrity["signature"])


def _check_retroactive(ctx: _ModelContext, retroactive: Any) -> None:
    """Check an ``x-hcpl-retroactive`` value (CPL 3.9)."""
    if not isinstance(retroactive, dict):
        ctx.error("invalid_field", "/extensions/x-hcpl-retroactive")
        return
    for member in _RETROACTIVE_FIELDS:
        if member not in retroactive:
            ctx.error("missing_field", f"/extensions/x-hcpl-retroactive/{member}")
    for member in retroactive:
        if member not in _RETROACTIVE_FIELDS:
            ctx.error("unknown_field", f"/extensions/x-hcpl-retroactive/{_esc(member)}")
    if "source" in retroactive:
        value = retroactive["source"]
        if not isinstance(value, str) or not value:
            ctx.error("invalid_field", "/extensions/x-hcpl-retroactive/source")
    if "recorded_at" in retroactive and not _is_valid_timestamp(retroactive["recorded_at"]):
        if isinstance(retroactive["recorded_at"], str):
            ctx.error("invalid_timestamp", "/extensions/x-hcpl-retroactive/recorded_at")
        else:
            ctx.error("invalid_field", "/extensions/x-hcpl-retroactive/recorded_at")


def _check_transition(ctx: _ModelContext, value: Any, refs: Any) -> None:
    """Check an ``x-hcpl-transition`` value (CPL 3.12) against *refs*, the
    record's ``input_refs`` (``None`` when absent)."""
    path = "/extensions/x-hcpl-transition"
    if not isinstance(value, dict):
        ctx.error("invalid_field", path)
        return
    for member in _TRANSITION_REQUIRED:
        if member not in value:
            ctx.error("missing_field", f"{path}/{member}")
    for member in value:
        if member not in _TRANSITION_FIELDS:
            ctx.error("unknown_field", f"{path}/{_esc(member)}")
    subject_type = value.get("subject_type")
    type_ok = isinstance(subject_type, str) and (
        subject_type in _REF_TYPES or _is_extension_value(subject_type)
    )
    if "subject_type" in value and not type_ok:
        ctx.error("invalid_field", f"{path}/subject_type")
    subject_id = value.get("subject_id")
    id_ok = isinstance(subject_id, str) and bool(subject_id)
    if "subject_id" in value and not id_ok:
        ctx.error("invalid_field", f"{path}/subject_id")
    for member in ("from", "to"):
        if member in value:
            state = value[member]
            if state is not None and (not isinstance(state, str) or not state):
                ctx.error("invalid_field", f"{path}/{member}")
    if "sequence" in value:
        sequence = value["sequence"]
        if not _is_integral(sequence) or sequence < 1:
            ctx.error("invalid_field", f"{path}/sequence")
    # The subject reference rule, only when the subject and refs are valid.
    if type_ok and id_ok and isinstance(refs, list):
        if not any(
            isinstance(entry, dict)
            and entry.get("ref_type") == subject_type
            and entry.get("ref_id") == subject_id
            for entry in refs
        ):
            ctx.error("invalid_field", f"{path}/subject_id")


def _check_relations(ctx: _ModelContext, value: Any, refs: Any) -> None:
    """Check an ``x-hcpl-relations`` value (CPL 3.13) against *refs*, the
    record's ``input_refs``: one finding per offending member."""
    path = "/extensions/x-hcpl-relations"
    if not isinstance(value, dict) or not value:
        ctx.error("invalid_field", path)
        return
    parent_ids: set[str] | None = None
    if isinstance(refs, list):
        parent_ids = {
            entry["ref_id"]
            for entry in refs
            if isinstance(entry, dict)
            and entry.get("ref_type") == "cpl_record"
            and isinstance(entry.get("ref_id"), str)
        }
    for name, relation in value.items():
        name_bad = parent_ids is not None and name not in parent_ids
        relation_ok = isinstance(relation, str) and (
            relation in _RELATIONS or _is_extension_value(relation)
        )
        if name_bad or not relation_ok:
            ctx.error("invalid_field", f"{path}/{_esc(name)}")


def _check_iteration(ctx: _ModelContext, value: Any) -> None:
    """Check an ``x-hcpl-iteration`` value (CPL 3.13)."""
    path = "/extensions/x-hcpl-iteration"
    if not isinstance(value, dict):
        ctx.error("invalid_field", path)
        return
    for member in ("loop_id", "iteration"):
        if member not in value:
            ctx.error("missing_field", f"{path}/{member}")
    for member in value:
        if member not in _ITERATION_FIELDS:
            ctx.error("unknown_field", f"{path}/{_esc(member)}")
    if "loop_id" in value and (not isinstance(value["loop_id"], str) or not value["loop_id"]):
        ctx.error("invalid_field", f"{path}/loop_id")
    if "iteration" in value:
        number = value["iteration"]
        if not _is_integral(number) or number < 1:
            ctx.error("invalid_field", f"{path}/iteration")


def _check_profile(ctx: _ModelContext, value: Any, integrity: Any) -> None:
    """Check an ``x-hcpl-profile`` value (CPL 3.14); *integrity* is the
    record's ``integrity`` (a chained-only record carries no signature)."""
    path = "/extensions/x-hcpl-profile"
    if not isinstance(value, dict) or not value:
        ctx.error("invalid_field", path)
        return
    for member in value:
        if member not in _PROFILE_FIELDS:
            ctx.error("unknown_field", f"{path}/{_esc(member)}")
    signing = value.get("signing")
    if "signing" in value:
        if signing not in ("signed", "chained-only"):
            ctx.error("invalid_field", f"{path}/signing")
        elif signing == "chained-only" and isinstance(integrity, dict) and "signature" in integrity:
            ctx.error("invalid_field", f"{path}/signing")
    if "content" in value and value["content"] not in ("full", "digest-only"):
        ctx.error("invalid_field", f"{path}/content")
    if "content_reason" in value:
        reason = value["content_reason"]
        if not isinstance(reason, str) or not reason or value.get("content") != "digest-only":
            ctx.error("invalid_field", f"{path}/content_reason")


def _check_release_source(ctx: _ModelContext, value: Any) -> None:
    path = "/extensions/x-hcpl-release-source"
    if not isinstance(value, dict):
        ctx.error("invalid_field", path)
        return
    for name in value.keys() - {"commit", "tree", "manifest_sha256"}:
        ctx.error("unknown_field", f"{path}/{_esc(name)}")
    for name in ("commit", "tree", "manifest_sha256"):
        member = value.get(name)
        if name not in value:
            ctx.error("missing_field", f"{path}/{name}")
        elif not isinstance(member, str) or not (
            _is_hash(member) if name == "manifest_sha256" else re.fullmatch("[0-9a-f]{40}", member)
        ):
            ctx.error("invalid_field", f"{path}/{name}")


def _check_extensions(ctx: _ModelContext, extensions: Any, record: dict[str, Any]) -> None:
    """Check the ``extensions`` object (CPL 3.9); open except for names and
    the registered extensions, some of which are checked against other
    members of *record*."""
    if not isinstance(extensions, dict):
        ctx.error("invalid_field", "/extensions")
        return
    if not extensions:
        ctx.error("invalid_field", "/extensions")
    for name in extensions:
        if EXT_PATTERN.fullmatch(name) is None:
            ctx.error("invalid_field", f"/extensions/{_esc(name)}")
            continue
        if name not in REGISTERED_EXTENSIONS:
            ctx.warning("unknown_extension", f"/extensions/{_esc(name)}")
            continue
        refs = record.get("input_refs")
        if name == "x-hcpl-retroactive":
            _check_retroactive(ctx, extensions[name])
        elif name == "x-hcpl-transition":
            _check_transition(ctx, extensions[name], refs)
        elif name == "x-hcpl-relations":
            _check_relations(ctx, extensions[name], refs)
        elif name == "x-hcpl-iteration":
            _check_iteration(ctx, extensions[name])
        elif name == "x-hcpl-profile":
            _check_profile(ctx, extensions[name], record.get("integrity"))
        else:
            _check_release_source(ctx, extensions[name])


def check_record_model(value: Any) -> list[Finding]:
    """Return the CPL 6 findings of the parsed value *value*.

    A non-object value is a single ``invalid_field`` finding at ``""`` and
    nothing else is checked. Otherwise every rule of the record model (CPL
    sections 3.1 to 3.9) is applied and all findings are collected; errors
    are ordered by code precedence (the order of :data:`CODE_ORDER`) and
    then document order, and the ``unknown_extension`` warnings follow in
    document order.
    """
    ctx = _ModelContext()
    if not isinstance(value, dict):
        ctx.error("invalid_field", "")
        return ctx.findings

    cpl_version = value.get("cpl_version")
    if not isinstance(cpl_version, str) or cpl_version != "0.2":
        ctx.error("unsupported_version", "/cpl_version")

    for member in _TOP_LEVEL_FIELDS:
        if member in ("context", "extensions"):
            continue
        if member not in value:
            ctx.error("missing_field", f"/{member}")
    for member in value:
        if member not in _TOP_LEVEL_FIELDS:
            ctx.error("unknown_field", f"/{_esc(member)}")

    if "record_id" in value and not (
        isinstance(value["record_id"], str)
        and _RECORD_ID_RE.fullmatch(value["record_id"]) is not None
    ):
        ctx.error("invalid_field", "/record_id")
    if "timestamp_utc" in value:
        if not isinstance(value["timestamp_utc"], str):
            ctx.error("invalid_field", "/timestamp_utc")
        elif not _is_valid_timestamp(value["timestamp_utc"]):
            ctx.error("invalid_timestamp", "/timestamp_utc")

    if "origin" in value:
        _check_origin(ctx, value["origin"])
    if "input_refs" in value:
        _check_input_refs(ctx, value["input_refs"])
    if "transformation" in value:
        _check_transformation(ctx, value["transformation"])
    if "context" in value:
        _check_context(ctx, value["context"])
    if "integrity" in value:
        _check_integrity(ctx, value["integrity"])
    if "extensions" in value:
        _check_extensions(ctx, value["extensions"], value)

    errors = [item for item in ctx.findings if item.severity == "error"]
    warnings = [item for item in ctx.findings if item.severity == "warning"]

    def _tokens(item: Finding) -> list[str]:
        # Split the escaped pointer back into tokens for the order key.
        return [
            token.replace("~1", "/").replace("~0", "~")
            for token in (item.path[1:].split("/") if item.path else [])
        ]

    errors.sort(key=lambda item: (_error_rank(item.code), document_order_key(_tokens(item))))
    warnings.sort(key=lambda item: document_order_key(_tokens(item)))
    return errors + warnings


def _error_rank(code: str) -> int:
    """Return the rank of a record-model code (CPL 6.3 table order)."""
    if code in CODE_ORDER:
        return CODE_ORDER.index(code)
    return len(CODE_ORDER)


def load_trust(trust: Any) -> Any:
    """Resolve the trust argument of step 0 (PEL 5.2) into a usable store.

    Accepted forms: ``None`` (no trust); a :class:`TrustStore` (used as
    is); any object with a ``get(key_id)`` method returning a
    :class:`PinnedKey` (used as is); a key-resolver object with only
    ``resolve(key_id, at=None)`` (adapted: a resolved public key becomes
    ``PinnedKey(key_id, public_key)``); and ``bytes``/``str`` key-file text
    (loaded with :func:`hornet_cpl.trust.load_key_file`). Any failure
    raises ``PELError("invalid_key_file")`` and nothing else.
    """
    if trust is None:
        return TrustStore()
    if isinstance(trust, TrustStore):
        return trust
    if isinstance(trust, (bytes, bytearray, str)):
        try:
            return load_key_file(bytes(trust) if isinstance(trust, (bytes, bytearray)) else trust)
        except Exception as exc:
            raise PELError("invalid_key_file", str(exc), path=None) from exc
    if hasattr(trust, "get"):
        return trust
    if hasattr(trust, "resolve"):

        class _AdaptedResolver:
            """Adapt a key resolver (``resolve`` only) to a ``get`` store."""

            def __init__(self, resolver: Any) -> None:
                self._resolver = resolver

            def get(self, key_id: str) -> PinnedKey | None:
                public_key = self._resolver.resolve(key_id)
                if public_key is None or not isinstance(public_key, str):
                    return None
                return PinnedKey(key_id=key_id, public_key=public_key)

        try:
            return _AdaptedResolver(trust)
        except Exception as exc:
            raise PELError("invalid_key_file", str(exc), path=None) from exc
    raise PELError(
        "invalid_key_file",
        f"unsupported trust argument of type {type(trust).__name__}",
        path=None,
    )


def _parse_record_bytes(data: Any, max_depth: int) -> Any:
    """Parse *data* per step 1, returning the value (raises ``PELError``).

    ``bytes`` and ``bytearray`` are strict-parsed as a JSON text document;
    every other argument (including ``str``) is treated as an already
    parsed value and only the value-level rules apply.
    """
    if isinstance(data, (bytes, bytearray)):
        return parse_strict(data, max_depth)
    state: dict[str, bool] = {}
    _check_value(data, max_depth, state)
    for code in _VALUE_CODES:
        if state.get(code):
            raise PELError(code, path="")
    return data


def _report_hash(value: Any, canonical: pel.CanonicalRecord | None = None) -> str | None:
    """Return the recomputed record hash of *value* when it can be computed."""
    try:
        if canonical is not None:
            return canonical.record_hash()
        return pel.record_hash(value)
    except Exception:  # noqa: BLE001 - fail closed, hash is best-effort
        return None


def _report_key_id(value: Any) -> str | None:
    """Return ``integrity.signature.key_id`` of *value* when it is a string."""
    if not isinstance(value, dict):
        return None
    integrity = value.get("integrity")
    if not isinstance(integrity, dict):
        return None
    signature = integrity.get("signature")
    if not isinstance(signature, dict):
        return None
    key_id = signature.get("key_id")
    return key_id if isinstance(key_id, str) else None


def _findings_dict(findings: tuple[Finding, ...]) -> tuple[dict[str, Any], ...]:
    """Return the ``unknown_extension`` warnings of *findings* as dicts."""
    return tuple(
        {"code": item.code, "path": item.path} for item in findings if item.severity == "warning"
    )


def _verify(
    value: Any,
    store: Any,
    content: Any,
    require_signature: bool,
    canonical: pel.CanonicalRecord | None = None,
) -> ValidationReport:
    """Run the PEL 5.2 procedure on the parsed value *value* with the
    already-resolved trust *store* (step 0 done by the caller); never
    raises. *canonical*, when given, is ``pel.CanonicalRecord(value)`` and
    is reused for the record hash and the signing input (same result).
    """
    try:
        findings = check_record_model(value)
    except Exception:  # noqa: BLE001 - fail closed: an error is an invalid field
        findings = [Finding("invalid_field", "")]
    warnings = _findings_dict(tuple(findings))
    error_findings = [item for item in findings if item.severity == "error"]
    result_hash = _report_hash(value, canonical)
    key_id = _report_key_id(value)

    if error_findings:
        primary = error_findings[0]
        return ValidationReport(
            valid=False,
            error_code=primary.code,
            error_path=primary.path,
            record_hash=result_hash,
            signed=False,
            key_id=key_id,
            warnings=warnings,
            findings=tuple(findings),
        )

    # Step 3: parameters_hash (PEL 3.3).
    if isinstance(value, dict):
        transformation = value.get("transformation")
        if isinstance(transformation, dict):
            parameters = transformation.get("parameters")
            try:
                expected = (
                    pel.parameters_hash(parameters) if parameters is not None else pel.EMPTY_HASH
                )
            except Exception:  # noqa: BLE001 - fail closed on hash error
                expected = None
            claimed = transformation.get("parameters_hash")
            if expected is None or claimed != expected:
                return ValidationReport(
                    valid=False,
                    error_code="parameters_hash_mismatch",
                    error_path="/transformation/parameters_hash",
                    record_hash=result_hash,
                    signed=False,
                    key_id=key_id,
                    warnings=warnings,
                    findings=tuple(findings),
                )
    # Step 4: record_hash (PEL 3.4).
    if isinstance(value, dict):
        integrity = value.get("integrity")
        if isinstance(integrity, dict):
            claimed = integrity.get("record_hash")
            if result_hash is None or claimed != result_hash:
                return ValidationReport(
                    valid=False,
                    error_code="record_hash_mismatch",
                    error_path="/integrity/record_hash",
                    record_hash=result_hash,
                    signed=False,
                    key_id=key_id,
                    warnings=warnings,
                    findings=tuple(findings),
                )
        # Step 5: content_hash (PEL 3.2), only when content was supplied.
        if content is not None and isinstance(integrity, dict):
            try:
                actual = pel.content_hash(content)
            except Exception:  # noqa: BLE001 - fail closed on any hash error
                actual = None
            claimed = integrity.get("content_hash")
            if actual is None or claimed != actual:
                return ValidationReport(
                    valid=False,
                    error_code="content_hash_mismatch",
                    error_path="/integrity/content_hash",
                    record_hash=result_hash,
                    signed=False,
                    key_id=key_id,
                    warnings=warnings,
                    findings=tuple(findings),
                )

    # Steps 6 to 13: the signature procedure (PEL 5.2).
    try:
        result = _verify_signature(value, store, require_signature, canonical)
    except Exception:  # noqa: BLE001 - fail closed on any verification error
        return ValidationReport(
            valid=False,
            error_code="signature_invalid",
            error_path="/integrity/signature/value",
            record_hash=result_hash,
            signed=False,
            key_id=key_id,
            warnings=warnings,
            findings=tuple(findings),
        )
    return ValidationReport(
        valid=result.valid,
        error_code=result.error_code,
        error_path=result.error_path,
        record_hash=result_hash,
        signed=result.signed,
        key_id=key_id,
        warnings=warnings,
        findings=tuple(findings),
    )


def validate_record(
    value: Any,
    trust: Any = None,
    content: Any = None,
    require_signature: bool = False,
) -> ValidationReport:
    """Validate the parsed record *value* per PEL 5.2 and return a report.

    Step 1 applies the value-level rules of PEL 2.2 to *value* (an
    iterative walk: a non-JSON type or non-str key is ``invalid_json``, a
    depth above ``pel.MAX_NESTING_DEPTH`` is ``limit_exceeded``, then
    ``number_not_finite``, ``integer_out_of_range`` and ``lone_surrogate``
    in rank order); *value* may be any object, including a ``str`` (which
    is treated as an already-parsed JSON value, not as a document text).
    For every JSON-compatible value this entry point and
    :func:`validate_record_bytes` return equal ``to_dict()`` results.
    Step 0 (trust) runs before step 1. Never raises, for any argument
    values.
    """
    return _validate_record(value, trust, content, require_signature, None)


def _validate_record(
    value: Any,
    trust: Any,
    content: Any,
    require_signature: bool,
    canonical: pel.CanonicalRecord | None,
) -> ValidationReport:
    """:func:`validate_record`, reusing *canonical* (``pel.CanonicalRecord``
    of *value*, or ``None``) for the record hash and the signing input.
    """
    try:
        try:
            store = load_trust(trust)
        except PELError:
            return ValidationReport(
                valid=False,
                error_code="invalid_key_file",
                error_path=None,
                record_hash=None,
                signed=False,
                key_id=None,
            )
        try:
            parsed = _parse_record_bytes(value, pel.MAX_NESTING_DEPTH)
        except PELError as exc:
            return ValidationReport(
                valid=False,
                error_code=exc.code,
                error_path="",
                record_hash=None,
                signed=False,
                key_id=None,
            )
        return _verify(parsed, store, content, require_signature, canonical)
    except Exception:  # noqa: BLE001 - validate_* must never raise (PEL 5.3)
        return ValidationReport(
            valid=False,
            error_code="invalid_field",
            error_path="",
            record_hash=None,
            signed=False,
            key_id=None,
        )


def validate_record_bytes(
    data: Any,
    trust: Any = None,
    content: Any = None,
    require_signature: bool = False,
) -> ValidationReport:
    """Validate the record document *data* (bytes, bytearray or str) per
    PEL 5.2 and return a report.

    Step 1 is the strict parse of :func:`parse_strict`; the later steps are
    the same as in :func:`validate_record`. Step 0 (trust) runs before
    step 1. Never raises, for any argument values.
    """
    try:
        try:
            store = load_trust(trust)
        except PELError:
            return ValidationReport(
                valid=False,
                error_code="invalid_key_file",
                error_path=None,
                record_hash=None,
                signed=False,
                key_id=None,
            )
        try:
            parsed = _parse_record_bytes(data, pel.MAX_NESTING_DEPTH)
        except PELError as exc:
            return ValidationReport(
                valid=False,
                error_code=exc.code,
                error_path="",
                record_hash=None,
                signed=False,
                key_id=None,
            )
        return _verify(parsed, store, content, require_signature)
    except Exception:  # noqa: BLE001 - validate_* must never raise (PEL 5.3)
        return ValidationReport(
            valid=False,
            error_code="invalid_field",
            error_path="",
            record_hash=None,
            signed=False,
            key_id=None,
        )


class CPLValidator:
    """A CPL v0.2 record validator with a fixed trust store (PEL 5.2).

    The constructor takes the trust argument of step 0 (see
    :func:`load_trust`) and the ``require_signature`` flag. :meth:`validate`
    dispatches on the type of its argument: ``bytes``/``bytearray``/``str``
    go through :func:`validate_record_bytes`, anything else through
    :func:`validate_record`.
    """

    def __init__(self, trust: Any = None, require_signature: bool = False) -> None:
        """Create a validator.

        Args:
            trust: The trust argument of step 0 (PEL 5.2); resolved per
                :func:`load_trust` on every validation.
            require_signature: When True, a record without a signature fails
                with ``signature_missing`` instead of stopping as
                valid and unsigned.
        """
        self._trust = trust
        self._require_signature = require_signature

    @property
    def trust(self) -> Any:
        """The trust argument passed to the constructor."""
        return self._trust

    @property
    def require_signature(self) -> bool:
        """The ``require_signature`` flag passed to the constructor."""
        return self._require_signature

    def validate(self, data: Any, content: Any = None) -> ValidationReport:
        """Validate *data* and return the :class:`ValidationReport`.

        Args:
            data: The record document (``bytes``, ``bytearray`` or ``str``)
                or an already-parsed record value.
            content: The exact output content bytes (PEL 3.2), checked only
                when given.
        """
        if isinstance(data, (bytes, bytearray, str)):
            return validate_record_bytes(
                data,
                trust=self._trust,
                content=content,
                require_signature=self._require_signature,
            )
        return validate_record(
            data,
            trust=self._trust,
            content=content,
            require_signature=self._require_signature,
        )
