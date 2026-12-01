"""
CPL v0.2 record model types (docs/specs/CPL.md section 3).

Frozen dataclasses for the five record blocks (``origin``, ``input_refs``,
``transformation``, ``context``, ``integrity``) and for the signature object.
Every hash value comes from :mod:`hornet_cpl.pel` (PEL section 3).

All container fields are stored as tuples; every block dataclass ends with an
``unknown_fields`` dict holding members the model does not know, so a
round-tripped record preserves them (PEL section 2.3: canonicalize what was
received). ``Parameters`` is a frozen helper whose ``to_dict()`` omits its
``None`` members; a ``Transformation`` stores its parameters as a plain dict
exactly as hashed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Literal, Optional, Tuple, Type, TypeVar, Union, overload

from . import pel

__all__ = [
    "CPL_VERSION",
    "CPLRecordError",
    "Context",
    "EXT_PATTERN",
    "ExecutionEnvironment",
    "InputRef",
    "Integrity",
    "Operation",
    "Origin",
    "Parameters",
    "ProducerType",
    "ProviderRef",
    "RefType",
    "Signature",
    "Transformation",
    "coerce_enum",
]

#: Wire-format version of the record model (CPL 3.1, 3.10).
CPL_VERSION: str = "0.2"

#: Extension value / name pattern, CPL 3.9: ``x-<vendor>-<name>``.
EXT_PATTERN = re.compile(r"x-[a-z0-9]+(-[a-z0-9]+)+")


class CPLRecordError(ValueError):
    """A structural error in a CPL record document (CPL 6.2).

    Attributes:
        code: The CPL/PEL error code, for example ``"invalid_field"`` or
            ``"missing_field"``.
        path: RFC 6901 JSON pointer into the checked document; ``""`` for the
            whole document, and for a missing member the pointer to where it
            would be.
    """

    def __init__(self, code: str, path: str, message: str = "") -> None:
        self.code: str = code
        self.path: str = path
        self.message: str = message
        detail = f" ({message})" if message else ""
        super().__init__(f"{code} at {path or '/'}{detail}")


class ProducerType(str, Enum):
    """Type of entity that produced the output (CPL 3.2)."""

    LOCAL_LLM = "local_llm"
    EXTERNAL_LLM = "external_llm"
    TOOL = "tool"
    ORCHESTRATOR = "orchestrator"
    AGENT = "agent"
    HUMAN = "human"


class ExecutionEnvironment(str, Enum):
    """Where the execution occurred (CPL 3.2); no extension values."""

    LOCAL = "local"
    REMOTE = "remote"
    HYBRID = "hybrid"


class Operation(str, Enum):
    """Type of transformation performed (CPL 3.4)."""

    GENERATE = "generate"
    SUMMARIZE = "summarize"
    TRANSLATE = "translate"
    PLAN = "plan"
    ROUTE = "route"
    COMPOSE = "compose"
    RETRIEVE = "retrieve"
    EDIT = "edit"
    REVIEW = "review"
    VERIFY = "verify"
    BUILD = "build"
    PUBLISH = "publish"
    DECIDE = "decide"


class RefType(str, Enum):
    """Type of input reference (CPL 3.3)."""

    CPL_RECORD = "cpl_record"
    USER_INPUT = "user_input"
    MEMORY = "memory"
    DOCUMENT = "document"
    TOOL_RESULT = "tool_result"
    ARTIFACT = "artifact"
    ATTESTATION = "attestation"


_E = TypeVar("_E", bound=Enum)


@overload
def coerce_enum(
    value: Any, enum_cls: Type[_E], allow_extensions: Literal[True], path: str
) -> Union[_E, str]: ...


@overload
def coerce_enum(
    value: Any, enum_cls: Type[_E], allow_extensions: Literal[False], path: str
) -> _E: ...


def coerce_enum(
    value: Any,
    enum_cls: Type[_E],
    allow_extensions: bool,
    path: str,
) -> Union[_E, str]:
    """Return the enum member for *value*, or the plain extension string.

    Known values are stored as the enum member; extension values (strings
    matching :data:`EXT_PATTERN`) are accepted only when *allow_extensions*
    is true and are stored as the plain string. Anything else raises
    :class:`CPLRecordError` with code ``invalid_field`` at *path*.
    """
    if isinstance(value, enum_cls):
        return value
    if isinstance(value, str):
        for member in enum_cls:
            if member.value == value:
                return member
        if allow_extensions and EXT_PATTERN.fullmatch(value) is not None:
            return value
    raise CPLRecordError(
        "invalid_field",
        path,
        f"expected a value of {enum_cls.__name__}"
        + (", or an extension value matching x-<vendor>-<name>" if allow_extensions else ""),
    )


@dataclass(frozen=True)
class InputRef:
    """A reference to an input that contributed to the output (CPL 3.3).

    ``hash`` binds the input: the referenced record's ``record_hash`` for
    ``cpl_record``, the content hash of the exact input bytes otherwise.
    """

    ref_type: Union[RefType, str]
    ref_id: str
    hash: str
    unknown_fields: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def for_content(
        cls,
        ref_type: Union[RefType, str],
        ref_id: str,
        data: Union[bytes, str],
    ) -> "InputRef":
        """Build a reference to *data* with ``hash = pel.content_hash(data)``."""
        return cls(ref_type=ref_type, ref_id=ref_id, hash=pel.content_hash(data))

    @classmethod
    def for_record(cls, record: Any) -> "InputRef":
        """Build a ``cpl_record`` reference to *record*.

        ``ref_id`` is the record's ``record_id`` and ``hash`` its
        ``integrity.record_hash`` (CPL 3.7).
        """
        return cls(
            ref_type=RefType.CPL_RECORD,
            ref_id=record.record_id,
            hash=record.integrity.record_hash,
        )


@dataclass(frozen=True)
class ProviderRef:
    """A provider-log correlation reference (CPL 3.5)."""

    provider: str
    request_id: str
    unknown_fields: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Origin:
    """Who or what produced the output (CPL 3.2); every member is required."""

    producer_type: Union[ProducerType, str]
    producer_id: str
    producer_version: str
    execution_environment: ExecutionEnvironment
    unknown_fields: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Transformation:
    """The operation performed (CPL 3.4).

    ``parameters`` is stored exactly as hashed (PEL 3.3): a plain JSON object
    with all members, nothing added or removed. ``system_prompt_hash`` and
    ``input_hash`` are present only when the respective prompt existed.
    """

    operation: Union[Operation, str]
    parameters_hash: str
    parameters: Optional[Dict[str, Any]] = None
    system_prompt_hash: Optional[str] = None
    input_hash: Optional[str] = None
    hash_alg: Optional[str] = None
    hash_key_id: Optional[str] = None
    description: Optional[str] = None
    unknown_fields: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Context:
    """Optional additional metadata (CPL 3.5).

    Each member is a tuple of entries, or ``None`` when absent from the
    record. ``provider_refs`` entries are :class:`ProviderRef`.
    """

    models_used: Optional[Tuple[str, ...]] = None
    datasets: Optional[Tuple[str, ...]] = None
    planning_docs: Optional[Tuple[str, ...]] = None
    memory_sources: Optional[Tuple[str, ...]] = None
    tools_invoked: Optional[Tuple[str, ...]] = None
    provider_refs: Optional[Tuple[ProviderRef, ...]] = None
    unknown_fields: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Signature:
    """The signature object (CPL 3.6, PEL 4)."""

    algorithm: str
    key_id: str
    signer_id: str
    signed_at: str
    value: str
    timestamp_token: Optional[str] = None
    unknown_fields: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Integrity:
    """Cryptographic integrity data (CPL 3.6)."""

    content_hash: str
    record_hash: str
    signature: Optional[Signature] = None
    unknown_fields: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Parameters:
    """Explicit model parameters (CPL 3.4); a helper, not a record member.

    ``to_dict()`` omits the ``None`` members; a present but empty
    ``stop_sequences`` or ``provider_specific`` is kept.
    """

    temperature: Optional[float] = None
    top_p: Optional[float] = None
    top_k: Optional[int] = None
    max_tokens: Optional[int] = None
    seed: Optional[int] = None
    stop_sequences: Tuple[str, ...] = ()
    provider_specific: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Return the parameter object, omitting the ``None`` members."""
        out: Dict[str, Any] = {}
        if self.temperature is not None:
            out["temperature"] = self.temperature
        if self.top_p is not None:
            out["top_p"] = self.top_p
        if self.top_k is not None:
            out["top_k"] = self.top_k
        if self.max_tokens is not None:
            out["max_tokens"] = self.max_tokens
        if self.seed is not None:
            out["seed"] = self.seed
        if self.stop_sequences:
            out["stop_sequences"] = list(self.stop_sequences)
        if self.provider_specific:
            out["provider_specific"] = dict(self.provider_specific)
        return out
