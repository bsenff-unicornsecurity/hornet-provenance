"""
CPL v0.2 record implementation (docs/specs/CPL.md section 3; PEL sections 2-3).

A :class:`CPLRecord` is a frozen dataclass view of one JSON record.
``from_dict`` performs the structural parse of CPL 6.1 (raising
:class:`~hornet_cpl.types.CPLRecordError` with the CPL 6.3 codes); it keeps
members the model does not know in ``unknown_fields`` at every level so a
round-tripped record has identical canonical bytes (PEL 2.3). ``to_dict``
writes them back unchanged and builds fresh containers on every call.
``from_json`` parses strictly with
:func:`hornet_cpl.validator.parse_strict` (PEL 2.2) and reports its PEL 2.5
codes. Every hash comes from :mod:`hornet_cpl.pel`.
"""

from __future__ import annotations

import copy
import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from . import pel
from .signing import PELError
from .types import (
    EXT_PATTERN,
    Context,
    CPLRecordError,
    ExecutionEnvironment,
    InputRef,
    Integrity,
    Operation,
    Origin,
    ProducerType,
    ProviderRef,
    RefType,
    Signature,
    Transformation,
    coerce_enum,
)
from .validator import check_record_model, parse_strict

__all__ = ["CPL_VERSION", "CPLRecord"]

#: Wire-format version of the record model (CPL 3.1, 3.10).
CPL_VERSION: str = "0.2"

_RECORD_ID_PATTERN = re.compile(
    r"^cpl:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_TIMESTAMP_PATTERN = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$"
)
_HASH_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")
_HASH_ALGORITHMS = ("sha256", "hmac-sha256")
_KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_TOKEN_PATTERN = re.compile(r"^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-]{2,3})?$")


def _invalid_field(path: str, message: str) -> CPLRecordError:
    return CPLRecordError("invalid_field", path, message)


def _missing_field(path: str) -> CPLRecordError:
    return CPLRecordError("missing_field", path)


def _invalid_timestamp(path: str) -> CPLRecordError:
    return CPLRecordError("invalid_timestamp", path)


def _is_dict(value: Any) -> bool:
    return isinstance(value, dict)


def _is_string_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _valid_timestamp(value: Any) -> bool:
    """True when *value* is a string matching the TS pattern (CPL 3.1) and a
    real calendar date-time (seconds 00 to 59, no leap second)."""
    if not isinstance(value, str) or _TIMESTAMP_PATTERN.fullmatch(value) is None:
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    return value[17:19] != "60"


def _required_str(data: dict[str, Any], key: str, path: str) -> str:
    if key not in data:
        raise _missing_field(path)
    value = data[key]
    if not isinstance(value, str) or value == "":
        raise _invalid_field(path, "expected a non-empty string")
    return value


def _required_hash(data: dict[str, Any], key: str, path: str) -> str:
    if key not in data:
        raise _missing_field(path)
    value = data[key]
    if not isinstance(value, str) or _HASH_PATTERN.fullmatch(value) is None:
        raise _invalid_field(path, "expected a sha256: hash value")
    return value


def _unknown(data: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    return {key: copy.deepcopy(value) for key, value in data.items() if key not in keys}


def _parse_input_ref(entry: Any, path: str) -> InputRef:
    if not _is_dict(entry):
        raise _invalid_field(path, "expected an object")
    if "ref_type" not in entry:
        raise _missing_field(f"{path}/ref_type")
    ref_type = coerce_enum(entry["ref_type"], RefType, True, f"{path}/ref_type")
    ref_id = _required_str(entry, "ref_id", f"{path}/ref_id")
    hash_value = _required_hash(entry, "hash", f"{path}/hash")
    return InputRef(
        ref_type=ref_type,
        ref_id=ref_id,
        hash=hash_value,
        unknown_fields=_unknown(entry, ("ref_type", "ref_id", "hash")),
    )


def _parse_origin(data: Any) -> Origin:
    path = "/origin"
    if not _is_dict(data):
        raise _invalid_field(path, "expected an object")
    if "producer_type" not in data:
        raise _missing_field(f"{path}/producer_type")
    producer_type = coerce_enum(data["producer_type"], ProducerType, True, f"{path}/producer_type")
    producer_id = _required_str(data, "producer_id", f"{path}/producer_id")
    producer_version = _required_str(data, "producer_version", f"{path}/producer_version")
    if "execution_environment" not in data:
        raise _missing_field(f"{path}/execution_environment")
    execution_environment = coerce_enum(
        data["execution_environment"],
        ExecutionEnvironment,
        False,
        f"{path}/execution_environment",
    )
    return Origin(
        producer_type=producer_type,
        producer_id=producer_id,
        producer_version=producer_version,
        execution_environment=execution_environment,
        unknown_fields=_unknown(
            data,
            ("producer_type", "producer_id", "producer_version", "execution_environment"),
        ),
    )


def _parse_transformation(data: Any) -> Transformation:
    path = "/transformation"
    if not _is_dict(data):
        raise _invalid_field(path, "expected an object")
    if "operation" not in data:
        raise _missing_field(f"{path}/operation")
    operation = coerce_enum(data["operation"], Operation, True, f"{path}/operation")
    parameters_hash = _required_hash(data, "parameters_hash", f"{path}/parameters_hash")
    parameters: dict[str, Any] | None = None
    if "parameters" in data:
        if not _is_dict(data["parameters"]):
            raise _invalid_field(f"{path}/parameters", "expected an object")
        parameters = copy.deepcopy(data["parameters"])
    system_prompt_hash: str | None = None
    if "system_prompt_hash" in data:
        value = data["system_prompt_hash"]
        if not isinstance(value, str) or value == "":
            raise _invalid_field(f"{path}/system_prompt_hash", "expected a non-empty string")
        system_prompt_hash = value
    input_hash: str | None = None
    if "input_hash" in data:
        value = data["input_hash"]
        if not isinstance(value, str) or value == "":
            raise _invalid_field(f"{path}/input_hash", "expected a non-empty string")
        input_hash = value
    hash_alg: str | None = None
    if "hash_alg" in data:
        if data["hash_alg"] not in _HASH_ALGORITHMS:
            raise _invalid_field(f"{path}/hash_alg", "expected sha256 or hmac-sha256")
        hash_alg = data["hash_alg"]
    hash_key_id: str | None = None
    if "hash_key_id" in data:
        if (
            not isinstance(data["hash_key_id"], str)
            or _KEY_ID_PATTERN.fullmatch(data["hash_key_id"]) is None
        ):
            raise _invalid_field(f"{path}/hash_key_id", "expected a key identifier string")
        hash_key_id = data["hash_key_id"]
    description: str | None = None
    if "description" in data:
        if not isinstance(data["description"], str):
            raise _invalid_field(f"{path}/description", "expected a string")
        description = data["description"]
    return Transformation(
        operation=operation,
        parameters_hash=parameters_hash,
        parameters=parameters,
        system_prompt_hash=system_prompt_hash,
        input_hash=input_hash,
        hash_alg=hash_alg,
        hash_key_id=hash_key_id,
        description=description,
        unknown_fields=_unknown(
            data,
            (
                "operation",
                "parameters_hash",
                "parameters",
                "system_prompt_hash",
                "input_hash",
                "hash_alg",
                "hash_key_id",
                "description",
            ),
        ),
    )


def _parse_context(data: Any) -> Context:
    path = "/context"
    if not _is_dict(data):
        raise _invalid_field(path, "expected an object")
    list_members = (
        "models_used",
        "datasets",
        "planning_docs",
        "memory_sources",
        "tools_invoked",
    )
    parsed: dict[str, tuple[str, ...] | None] = {}
    for key in list_members:
        if key in data:
            value = data[key]
            if not _is_string_list(value):
                raise _invalid_field(f"{path}/{key}", "expected an array of strings")
            parsed[key] = tuple(value)
        else:
            parsed[key] = None
    provider_refs: tuple[ProviderRef, ...] | None = None
    if "provider_refs" in data:
        entries = data["provider_refs"]
        if not isinstance(entries, list):
            raise _invalid_field(f"{path}/provider_refs", "expected an array")
        refs = []
        for index, entry in enumerate(entries):
            if not _is_dict(entry):
                raise _invalid_field(f"{path}/provider_refs/{index}", "expected an object")
            provider = _required_str(entry, "provider", f"{path}/provider_refs/{index}/provider")
            request_id = _required_str(
                entry, "request_id", f"{path}/provider_refs/{index}/request_id"
            )
            refs.append(
                ProviderRef(
                    provider=provider,
                    request_id=request_id,
                    unknown_fields=_unknown(entry, ("provider", "request_id")),
                )
            )
        provider_refs = tuple(refs)
    return Context(
        models_used=parsed["models_used"],
        datasets=parsed["datasets"],
        planning_docs=parsed["planning_docs"],
        memory_sources=parsed["memory_sources"],
        tools_invoked=parsed["tools_invoked"],
        provider_refs=provider_refs,
        unknown_fields=_unknown(data, (*list_members, "provider_refs")),
    )


def _parse_signature(data: Any) -> Signature:
    path = "/integrity/signature"
    if not _is_dict(data):
        raise _invalid_field(path, "expected an object")
    algorithm = _required_str(data, "algorithm", f"{path}/algorithm")
    key_id = _required_str(data, "key_id", f"{path}/key_id")
    signer_id = _required_str(data, "signer_id", f"{path}/signer_id")
    signed_at = _required_str(data, "signed_at", f"{path}/signed_at")
    if not _valid_timestamp(signed_at):
        raise _invalid_timestamp(f"{path}/signed_at")
    value = _required_str(data, "value", f"{path}/value")
    timestamp_token: Any = _SIGNATURE_MISSING
    if "timestamp_token" in data:
        token = data["timestamp_token"]
        if not isinstance(token, str) or len(token) < 64 or _TOKEN_PATTERN.fullmatch(token) is None:
            raise _invalid_field(
                f"{path}/timestamp_token",
                "expected a base64url time-stamp token of at least 64 characters",
            )
        timestamp_token = token
    return Signature(
        algorithm=algorithm,
        key_id=key_id,
        signer_id=signer_id,
        signed_at=signed_at,
        value=value,
        timestamp_token=timestamp_token,
        unknown_fields=_unknown(
            data, ("algorithm", "key_id", "signer_id", "signed_at", "value", "timestamp_token")
        ),
    )


def _parse_integrity(data: Any) -> Integrity:
    path = "/integrity"
    if not _is_dict(data):
        raise _invalid_field(path, "expected an object")
    content_hash = _required_hash(data, "content_hash", f"{path}/content_hash")
    record_hash = _required_hash(data, "record_hash", f"{path}/record_hash")
    signature: Signature | None = None
    if "signature" in data:
        signature = _parse_signature(data["signature"])
    return Integrity(
        content_hash=content_hash,
        record_hash=record_hash,
        signature=signature,
        unknown_fields=_unknown(data, ("content_hash", "record_hash", "signature")),
    )


def _enum_value(value: Any) -> str:
    """The JSON form of an enum member or an extension string."""
    if isinstance(value, Enum):
        return str(value.value)
    return str(value)


#: Member names of the signature object (CPL 3.6), in wire order.
_SIGNATURE_FIELDS = (
    "algorithm",
    "key_id",
    "signer_id",
    "signed_at",
    "value",
    "timestamp_token",
)

_SIGNATURE_MISSING: Any = object()
"""Sentinel stored in a signature field that is absent from an attached dict.

``with_signature`` keeps a given signature dict exactly (PEL 2.3): a member
absent from the dict stays absent from ``to_dict()``, and a member given as
``null`` stays ``null``. The sentinel never reaches the wire.
"""


def _signature_value(data: dict[str, Any], key: str) -> Any:
    """The value of *key* in a signature dict, or the missing sentinel."""
    return data.get(key, _SIGNATURE_MISSING)


def _input_ref_to_dict(ref: InputRef) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ref_type": _enum_value(ref.ref_type),
        "ref_id": ref.ref_id,
        "hash": ref.hash,
    }
    out.update(copy.deepcopy(ref.unknown_fields))
    return out


def _transformation_to_dict(transformation: Transformation) -> dict[str, Any]:
    out: dict[str, Any] = {
        "operation": _enum_value(transformation.operation),
        "parameters_hash": transformation.parameters_hash,
    }
    if transformation.parameters is not None:
        out["parameters"] = copy.deepcopy(transformation.parameters)
    if transformation.system_prompt_hash is not None:
        out["system_prompt_hash"] = transformation.system_prompt_hash
    if transformation.input_hash is not None:
        out["input_hash"] = transformation.input_hash
    if transformation.hash_alg is not None:
        out["hash_alg"] = transformation.hash_alg
    if transformation.hash_key_id is not None:
        out["hash_key_id"] = transformation.hash_key_id
    if transformation.description is not None:
        out["description"] = transformation.description
    out.update(copy.deepcopy(transformation.unknown_fields))
    return out


def _context_to_dict(context: Context) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name in (
        "models_used",
        "datasets",
        "planning_docs",
        "memory_sources",
        "tools_invoked",
    ):
        value = getattr(context, name)
        if value is not None:
            out[name] = list(value)
    if context.provider_refs is not None:
        refs = []
        for ref in context.provider_refs:
            entry: dict[str, Any] = {
                "provider": ref.provider,
                "request_id": ref.request_id,
            }
            entry.update(copy.deepcopy(ref.unknown_fields))
            refs.append(entry)
        out["provider_refs"] = refs
    out.update(copy.deepcopy(context.unknown_fields))
    return out


def _signature_to_dict(signature: Signature) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name in _SIGNATURE_FIELDS:
        value = getattr(signature, name)
        if value is not _SIGNATURE_MISSING:
            out[name] = value
    out.update(copy.deepcopy(signature.unknown_fields))
    return out


def _utc_now_millis() -> str:
    """The current UTC time in the TS format (CPL 3.1), millisecond precision."""
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


@dataclass(frozen=True)
class CPLRecord:
    """An immutable CPL v0.2 provenance record (CPL 3).

    A record is one JSON object with the required members ``cpl_version``,
    ``record_id``, ``timestamp_utc``, ``origin``, ``input_refs``,
    ``transformation`` and ``integrity`` and the optional members ``context``
    and ``extensions``. ``input_refs`` is the single source of truth for
    linkage (CPL 3.3); ``unknown_fields`` preserves members the model does
    not know (PEL 2.3).
    """

    cpl_version: str
    record_id: str
    timestamp_utc: str
    origin: Origin
    transformation: Transformation
    integrity: Integrity
    input_refs: tuple[InputRef, ...] = ()
    context: Context | None = None
    extensions: dict[str, Any] | None = None
    unknown_fields: dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------------
    # Parsing
    # ------------------------------------------------------------------

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CPLRecord:
        """Parse and structurally validate a record dict (CPL 6.1).

        Args:
            data: The parsed record value.

        Returns:
            A new :class:`CPLRecord`.

        Raises:
            CPLRecordError: with a CPL 6.3 code and an RFC 6901 JSON pointer
                when the document is not a valid v0.2 record. Unknown members
                are not errors here; they are kept in ``unknown_fields``.
        """
        if not _is_dict(data):
            raise _invalid_field("", "expected an object")
        if data.get("cpl_version") != CPL_VERSION:
            raise CPLRecordError("unsupported_version", "/cpl_version")
        record_id = _required_str(data, "record_id", "/record_id")
        if _RECORD_ID_PATTERN.fullmatch(record_id) is None:
            raise _invalid_field("/record_id", "expected cpl:<version-4 uuid>")
        timestamp_utc = _required_str(data, "timestamp_utc", "/timestamp_utc")
        if not _valid_timestamp(timestamp_utc):
            raise _invalid_timestamp("/timestamp_utc")
        if "origin" not in data:
            raise _missing_field("/origin")
        origin = _parse_origin(data["origin"])
        if "input_refs" not in data:
            raise _missing_field("/input_refs")
        entries = data["input_refs"]
        if not isinstance(entries, list):
            raise _invalid_field("/input_refs", "expected an array")
        input_refs: tuple[InputRef, ...] = tuple(
            _parse_input_ref(entry, f"/input_refs/{index}") for index, entry in enumerate(entries)
        )
        seen: set[tuple[RefType | str, str]] = set()
        for index, ref in enumerate(input_refs):
            key = (ref.ref_type, ref.ref_id)
            if key in seen:
                raise CPLRecordError(
                    "duplicate_input_ref",
                    f"/input_refs/{index}",
                    "duplicate (ref_type, ref_id) pair",
                )
            seen.add(key)
        if "transformation" not in data:
            raise _missing_field("/transformation")
        transformation = _parse_transformation(data["transformation"])
        if "integrity" not in data:
            raise _missing_field("/integrity")
        integrity = _parse_integrity(data["integrity"])
        context: Context | None = None
        if "context" in data:
            context = _parse_context(data["context"])
        extensions: dict[str, Any] | None = None
        if "extensions" in data:
            extensions = _parse_extensions(data["extensions"])
        return cls(
            cpl_version=CPL_VERSION,
            record_id=record_id,
            timestamp_utc=timestamp_utc,
            origin=origin,
            transformation=transformation,
            integrity=integrity,
            input_refs=input_refs,
            context=context,
            extensions=extensions,
            unknown_fields=_unknown(
                data,
                (
                    "cpl_version",
                    "record_id",
                    "timestamp_utc",
                    "origin",
                    "input_refs",
                    "transformation",
                    "integrity",
                    "context",
                    "extensions",
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Serialization
    # ------------------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Return a fresh dict with exactly the present members (CPL 3).

        Unknown members are written back unchanged (PEL 2.3); optional
        members appear exactly when present, and a present empty list or
        object stays. Every container is fresh, so mutating the result never
        affects the record.
        """
        origin: dict[str, Any] = {
            "producer_type": _enum_value(self.origin.producer_type),
            "producer_id": self.origin.producer_id,
            "producer_version": self.origin.producer_version,
            "execution_environment": _enum_value(self.origin.execution_environment),
        }
        origin.update(copy.deepcopy(self.origin.unknown_fields))
        integrity: dict[str, Any] = {
            "content_hash": self.integrity.content_hash,
            "record_hash": self.integrity.record_hash,
        }
        if self.integrity.signature is not None:
            integrity["signature"] = _signature_to_dict(self.integrity.signature)
        integrity.update(copy.deepcopy(self.integrity.unknown_fields))
        out: dict[str, Any] = {
            "cpl_version": self.cpl_version,
            "record_id": self.record_id,
            "timestamp_utc": self.timestamp_utc,
            "origin": origin,
            "input_refs": [_input_ref_to_dict(ref) for ref in self.input_refs],
            "transformation": _transformation_to_dict(self.transformation),
            "integrity": integrity,
        }
        if self.context is not None:
            out["context"] = _context_to_dict(self.context)
        if self.extensions is not None:
            out["extensions"] = copy.deepcopy(self.extensions)
        out.update(copy.deepcopy(self.unknown_fields))
        return out

    # ------------------------------------------------------------------
    # JSON
    # ------------------------------------------------------------------

    def to_json(self, indent: int | None = None) -> str:
        """Return the record as JSON text.

        Args:
            indent: ``None`` for the RFC 8785 canonical serialization (PEL
                2.1); an int for pretty-printed JSON.
        """
        if indent is None:
            return pel.canonicalize(self.to_dict()).decode("utf-8")
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    @classmethod
    def from_json(cls, text: str | bytes) -> CPLRecord:
        """Parse JSON text strictly (PEL 2.2) and build a record.

        The text is parsed with :func:`hornet_cpl.validator.parse_strict`, so
        the first applicable PEL 2.5 code in rank order is reported with path
        ``""``: ``invalid_json``, ``limit_exceeded``, ``duplicate_key``,
        ``number_not_finite``, ``integer_out_of_range`` or ``lone_surrogate``.

        Args:
            text: The record text as ``str`` or UTF-8 ``bytes``.

        Raises:
            CPLRecordError: a parse error (path ``""``) as above, then the
                :meth:`from_dict` errors for the parsed value.
        """
        try:
            data = parse_strict(text)
        except PELError as exc:
            raise CPLRecordError(exc.code, "", str(exc)) from None
        return cls.from_dict(data)

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    @classmethod
    def create(
        cls,
        origin: Origin,
        transformation: Transformation,
        content: str | bytes,
        input_refs: tuple[InputRef, ...] | None = None,
        context: Context | None = None,
        parent_records: tuple[CPLRecord, ...] | None = None,
        extensions: dict[str, Any] | None = None,
        record_id: str | None = None,
        timestamp_utc: str | None = None,
        validate: bool = False,
    ) -> CPLRecord:
        """Create a record with computed integrity (CPL 3).

        Args:
            origin: The producer block.
            transformation: The transformation block.
            content: The output content (hashed, not stored).
            input_refs: References to inputs, following the parent references.
            context: Optional context block.
            parent_records: Parent records, each referenced as ``cpl_record``.
            extensions: Optional extensions object (non-empty, EXT names).
            record_id: Fixed record id (defaults to a fresh v4 UUID).
            timestamp_utc: Fixed creation time (defaults to now, UTC,
                millisecond precision, per D6).
            validate: When True, the record built is checked against the
                closed record model (the rules of
                :func:`hornet_cpl.validator.check_record_model`) before it
                is hashed; :class:`~hornet_cpl.emitter.CPLEmitter` always
                sets it. When False (the default) unknown members, which
                the model rejects, are kept and hashed.

        Returns:
            A new :class:`CPLRecord` whose ``record_hash`` covers the record
            without it (PEL 3.4).

        Raises:
            CPLRecordError: for an invalid ``record_id``, ``timestamp_utc``
                or ``extensions``, for duplicate ``(ref_type, ref_id)``
                pairs; with *validate*, also with the code and path of the
                first error of :func:`hornet_cpl.validator.check_record_model`
                on the record built (for example ``unknown_field`` at
                ``/transformation/parameters/k``).
        """
        if record_id is None:
            record_id = f"cpl:{uuid.uuid4()}"
        if _RECORD_ID_PATTERN.fullmatch(record_id) is None:
            raise _invalid_field("/record_id", "expected cpl:<version-4 uuid>")
        if timestamp_utc is None:
            timestamp_utc = _utc_now_millis()
        if not _valid_timestamp(timestamp_utc):
            raise _invalid_timestamp("/timestamp_utc")
        if extensions is not None:
            extensions = _parse_extensions(extensions)
        refs: tuple[InputRef, ...] = tuple(
            InputRef.for_record(record) for record in (parent_records or ())
        )
        refs = refs + tuple(input_refs or ())
        seen: set[tuple[RefType | str, str]] = set()
        for index, ref in enumerate(refs):
            key = (ref.ref_type, ref.ref_id)
            if key in seen:
                raise CPLRecordError(
                    "duplicate_input_ref",
                    f"/input_refs/{index}",
                    "duplicate (ref_type, ref_id) pair",
                )
            seen.add(key)
        content_hash = pel.content_hash(content)
        # PEL 3.4: the record hash covers exactly what to_dict() writes
        # (unknown members included). The provisional record carries a
        # placeholder record_hash; pel.record_hash strips it (and any
        # signature, of which there is none here) before hashing.
        provisional = cls(
            cpl_version=CPL_VERSION,
            record_id=record_id,
            timestamp_utc=timestamp_utc,
            origin=origin,
            transformation=transformation,
            integrity=Integrity(content_hash=content_hash, record_hash=pel.EMPTY_HASH),
            input_refs=refs,
            context=context,
            extensions=copy.deepcopy(extensions) if extensions is not None else None,
        )
        provisional_dict = provisional.to_dict()
        if validate:
            # The closed record model (CPL 3) before anything is hashed;
            # the placeholder record_hash is well formed, and hashes are not
            # compared here. Warnings (unknown_extension) do not fail.
            for finding in check_record_model(provisional_dict):
                if finding.severity == "error":
                    raise CPLRecordError(finding.code, finding.path)
        record_hash = pel.record_hash(provisional_dict)
        return cls(
            cpl_version=CPL_VERSION,
            record_id=record_id,
            timestamp_utc=timestamp_utc,
            origin=origin,
            transformation=transformation,
            integrity=Integrity(
                content_hash=content_hash,
                record_hash=record_hash,
            ),
            input_refs=refs,
            context=context,
            extensions=provisional.extensions,
        )

    # ------------------------------------------------------------------
    # Signing and verification
    # ------------------------------------------------------------------

    def with_signature(self, sig: Signature | dict[str, Any]) -> CPLRecord:
        """Return a new record with the signature attached.

        A :class:`~hornet_cpl.types.Signature` is attached as is. A dict is
        attached without validating its values and is kept exactly (PEL 2.3):
        ``to_dict()`` writes it back member for member — a member absent from
        the dict stays absent, a member given as ``null`` stays ``null``, and
        members other than the six of CPL 3.6 are kept in ``unknown_fields``
        (so a signer block with extra members attaches unchanged). The ``record_hash``
        does not change.

        Args:
            sig: A :class:`~hornet_cpl.types.Signature` or the signature
                object as a dict.
        """
        if isinstance(sig, dict):
            data: dict[str, Any] = sig
            signature = Signature(
                algorithm=_signature_value(data, "algorithm"),
                key_id=_signature_value(data, "key_id"),
                signer_id=_signature_value(data, "signer_id"),
                signed_at=_signature_value(data, "signed_at"),
                value=_signature_value(data, "value"),
                timestamp_token=_signature_value(data, "timestamp_token"),
                unknown_fields=_unknown(
                    data,
                    (
                        "algorithm",
                        "key_id",
                        "signer_id",
                        "signed_at",
                        "value",
                        "timestamp_token",
                    ),
                ),
            )
        else:
            signature = sig
        integrity = Integrity(
            content_hash=self.integrity.content_hash,
            record_hash=self.integrity.record_hash,
            signature=signature,
            unknown_fields=dict(self.integrity.unknown_fields),
        )
        return CPLRecord(
            cpl_version=self.cpl_version,
            record_id=self.record_id,
            timestamp_utc=self.timestamp_utc,
            origin=self.origin,
            transformation=self.transformation,
            integrity=integrity,
            input_refs=self.input_refs,
            context=self.context,
            extensions=self.extensions,
            unknown_fields=dict(self.unknown_fields),
        )

    def compute_record_hash(self) -> str:
        """Return the record hash of this record (PEL 3.4)."""
        return pel.record_hash(self.to_dict())

    def verify_record_hash(self) -> bool:
        """True when ``integrity.record_hash`` equals the recomputed hash."""
        return self.integrity.record_hash == self.compute_record_hash()

    def verify_integrity(self, content: str | bytes) -> bool:
        """True when ``integrity.content_hash`` covers *content* (PEL 3.2)."""
        return self.integrity.content_hash == pel.content_hash(content)

    def get_coordinate(self) -> tuple[str, str, str]:
        """Return the CPL coordinate ``(cpl_version, record_id, record_hash)``."""
        return (self.cpl_version, self.record_id, self.integrity.record_hash)


def _parse_extensions(data: Any) -> dict[str, Any]:
    if not _is_dict(data) or not data:
        raise _invalid_field("/extensions", "expected a non-empty object")
    _check_extensions(data)
    return copy.deepcopy(data)


def _check_extensions(extensions: dict[str, Any]) -> None:
    """Raise ``invalid_field`` at ``/extensions/<key>`` for a malformed member name.

    The path is the member's own RFC 6901 pointer, as
    :func:`hornet_cpl.validator.validate_record` reports it (CPL 6.2); with
    several malformed names, the first in document order (UTF-16 code units,
    the JCS member order) is reported.
    """
    bad = [
        str(key)
        for key in extensions
        if not isinstance(key, str) or EXT_PATTERN.fullmatch(key) is None
    ]
    if bad:
        first = min(bad, key=lambda name: name.encode("utf-16-be", "surrogatepass"))
        escaped = first.replace("~", "~0").replace("/", "~1")
        raise _invalid_field(f"/extensions/{escaped}", "member names must match x-<vendor>-<name>")
