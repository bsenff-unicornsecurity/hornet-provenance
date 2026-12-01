"""
Registered extensions and extension values of CPL v0.2 (docs/specs/CPL.md
sections 3.9 and 3.11 to 3.14).

The record model is closed except for ``extensions``, so v0.2 states what it
has no member for through names and values with the reserved vendor segment
``hcpl``. Registering them is not a wire change (CPL 3.10): every v0.2
validator accepts the values, and one that predates a registered name reports
only the warning ``unknown_extension``.

This module holds the registered vocabulary and small builders and accessors
for it. The rules a validator applies to registered names are in
:mod:`hornet_cpl.validator`; this module validates nothing a record would not
be checked for anyway when it is emitted.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

from . import pel
from .types import InputRef, RefType

__all__ = [
    "ITERATION",
    "PROFILE",
    "RELATIONS",
    "RETROACTIVE",
    "TRANSITION",
    "ContentProfile",
    "LifecycleOperation",
    "Relation",
    "ResourceRefType",
    "SigningProfile",
    "content_withheld",
    "iteration",
    "iteration_of",
    "parents",
    "profile",
    "profile_of",
    "relations",
    "subject_ref",
    "transition",
    "transition_content",
    "transition_document",
    "transition_of",
    "unresolved_record_ref",
]

#: The retroactive marker (CPL 3.9, 4.3).
RETROACTIVE: str = "x-hcpl-retroactive"

#: The state-transition extension (CPL 3.12).
TRANSITION: str = "x-hcpl-transition"

#: The input-relations extension (CPL 3.13).
RELATIONS: str = "x-hcpl-relations"

#: The loop-iteration extension (CPL 3.13).
ITERATION: str = "x-hcpl-iteration"

#: The profile declaration (CPL 3.14).
PROFILE: str = "x-hcpl-profile"


class LifecycleOperation(str, Enum):
    """Registered lifecycle values of ``transformation.operation`` (CPL 3.11)."""

    CREATE = "x-hcpl-create"
    PROVISION = "x-hcpl-provision"
    ADVERTISE = "x-hcpl-advertise"
    GRANT = "x-hcpl-grant"
    DENY = "x-hcpl-deny"
    RENEW = "x-hcpl-renew"
    ATTACH = "x-hcpl-attach"
    UPDATE = "x-hcpl-update"
    RETAIN = "x-hcpl-retain"
    RELEASE = "x-hcpl-release"
    EXPIRE = "x-hcpl-expire"
    REVOKE = "x-hcpl-revoke"
    EVICT = "x-hcpl-evict"
    DELETE = "x-hcpl-delete"
    TRANSITION = "x-hcpl-transition"


class ResourceRefType(str, Enum):
    """Registered resource values of ``input_refs[].ref_type`` (CPL 3.11)."""

    LEASE = "x-hcpl-lease"
    CAPABILITY = "x-hcpl-capability"
    LANE = "x-hcpl-lane"
    STORAGE_OBJECT = "x-hcpl-storage-object"
    UNRESOLVED_RECORD = "x-hcpl-unresolved-record"


class Relation(str, Enum):
    """Registered relations of a ``cpl_record`` input (CPL 3.13)."""

    DERIVED_FROM = "derived_from"
    TRIGGERED_BY = "triggered_by"
    SUPERSEDES = "supersedes"


class SigningProfile(str, Enum):
    """Signing profiles (CPL 3.14)."""

    SIGNED = "signed"
    CHAINED_ONLY = "chained-only"


class ContentProfile(str, Enum):
    """Content profiles (CPL 3.14)."""

    FULL = "full"
    DIGEST_ONLY = "digest-only"


def _text(value: Union[Enum, str]) -> str:
    """Return the string value of an enum member or a string."""
    return str(value.value) if isinstance(value, Enum) else value


def subject_ref(subject_type: Union[ResourceRefType, RefType, str], subject_id: str) -> InputRef:
    """Return an identity-binding reference to a subject (CPL 3.11).

    ``hash`` is the content hash of the UTF-8 bytes of *subject_id*: it binds
    the subject's name and nothing about its state.
    """
    return InputRef.for_content(_text(subject_type), subject_id, subject_id.encode("utf-8"))


def unresolved_record_ref(record_id: str) -> InputRef:
    """Return an ``x-hcpl-unresolved-record`` reference to *record_id* (CPL 3.11).

    Use it only when the record's ``record_hash`` is not available; it is
    not an edge, so chain verification ignores it.
    """
    return subject_ref(ResourceRefType.UNRESOLVED_RECORD, record_id)


def transition(
    subject_type: Union[ResourceRefType, RefType, str],
    subject_id: str,
    from_state: Optional[str],
    to_state: Optional[str],
    sequence: Optional[int] = None,
) -> Dict[str, Any]:
    """Return an ``x-hcpl-transition`` value (CPL 3.12).

    Args:
        subject_type: The ``ref_type`` of the subject reference.
        subject_id: The ``ref_id`` of the subject reference.
        from_state: The state before the transition, or ``None`` when the
            subject did not exist.
        to_state: The state after the transition, or ``None`` when the
            subject no longer exists.
        sequence: The position in the subject's history (at least 1), or
            ``None`` to omit it.

    The record must also list the subject reference in its ``input_refs``
    (for example :func:`subject_ref`); emitting validates that.
    """
    value: Dict[str, Any] = {
        "subject_type": _text(subject_type),
        "subject_id": subject_id,
        "from": from_state,
        "to": to_state,
    }
    if sequence is not None:
        value["sequence"] = sequence
    return value


def transition_document(
    operation: Union[LifecycleOperation, str], value: Dict[str, Any], **members: Any
) -> Dict[str, Any]:
    """Return the transition document of CPL 3.12.

    The document holds ``operation`` and the ``subject_type``,
    ``subject_id``, ``from`` and ``to`` members of the transition *value*,
    plus any further *members* (which must not carry personal data or
    secrets).

    Raises:
        ValueError: if a further member would replace one of the five.
    """
    document: Dict[str, Any] = {
        "operation": _text(operation),
        "subject_type": value["subject_type"],
        "subject_id": value["subject_id"],
        "from": value["from"],
        "to": value["to"],
    }
    for name, member in members.items():
        if name in document:
            raise ValueError(f"member {name!r} is set by the transition")
        document[name] = member
    return document


def transition_content(
    operation: Union[LifecycleOperation, str], value: Dict[str, Any], **members: Any
) -> bytes:
    """Return the JCS bytes of :func:`transition_document` (the record content)."""
    return pel.canonicalize(transition_document(operation, value, **members))


def _data(record: Any) -> Optional[Dict[str, Any]]:
    """Return *record* as a ``dict`` (calling ``to_dict()`` when it has one),
    or ``None`` when it is not an object."""
    data = record.to_dict() if hasattr(record, "to_dict") else record
    return data if isinstance(data, dict) else None


def _extension(data: Dict[str, Any], name: str) -> Optional[Dict[str, Any]]:
    """Return ``extensions[name]`` of the record *data* when it is an object."""
    extensions = data.get("extensions")
    if not isinstance(extensions, dict):
        return None
    value = extensions.get(name)
    return value if isinstance(value, dict) else None


def transition_of(record: Any) -> Optional[Dict[str, Any]]:
    """Return the ``x-hcpl-transition`` value of *record*, or ``None``.

    *record* is a record ``dict`` or an object with ``to_dict()``. The value
    is returned as stored; validate the record to know it is well-formed.
    """
    data = _data(record)
    return _extension(data, TRANSITION) if data is not None else None


def relations(mapping: Mapping[str, Union[Relation, str]]) -> Dict[str, str]:
    """Return an ``x-hcpl-relations`` value (CPL 3.13).

    Args:
        mapping: A parent's ``record_id`` to its relation, a
            :class:`Relation` or an extension value.

    The record must reference every parent as a ``cpl_record`` input (for
    example through ``parent_records``); emitting validates that.

    Raises:
        ValueError: if *mapping* is empty or a key is not a string.
    """
    value: Dict[str, str] = {}
    for record_id, relation in mapping.items():
        if not isinstance(record_id, str):
            raise ValueError("a relation key must be a record_id string")
        value[record_id] = _text(relation)
    if not value:
        raise ValueError("x-hcpl-relations needs at least one member")
    return value


def iteration(loop_id: str, number: int) -> Dict[str, Any]:
    """Return an ``x-hcpl-iteration`` value (CPL 3.13): pass *number*
    (1 for the first) of the loop *loop_id*."""
    return {"loop_id": loop_id, "iteration": number}


def parents(record: Any) -> List[Tuple[str, str]]:
    """Return ``(ref_id, relation)`` for every ``cpl_record`` input of
    *record*, in ``input_refs`` order (CPL 3.13).

    A parent without a member in ``x-hcpl-relations`` is ``derived_from``.
    This tells a parent whose output was consumed from one that triggered
    the record or that the record supersedes; for chain verification every
    one of them is an edge.
    """
    data = _data(record)
    refs = data.get("input_refs") if data is not None else None
    if data is None or not isinstance(refs, list):
        return []
    explicit = _extension(data, RELATIONS) or {}
    out: List[Tuple[str, str]] = []
    for entry in refs:
        if not isinstance(entry, dict) or entry.get("ref_type") != "cpl_record":
            continue
        ref_id = entry.get("ref_id")
        if isinstance(ref_id, str):
            relation = explicit.get(ref_id, Relation.DERIVED_FROM.value)
            out.append((ref_id, relation if isinstance(relation, str) else ""))
    return out


def iteration_of(record: Any) -> Optional[Dict[str, Any]]:
    """Return the ``x-hcpl-iteration`` value of *record*, or ``None``."""
    data = _data(record)
    return _extension(data, ITERATION) if data is not None else None


def profile(
    signing: Optional[Union[SigningProfile, str]] = None,
    content: Optional[Union[ContentProfile, str]] = None,
    content_reason: Optional[str] = None,
) -> Dict[str, str]:
    """Return an ``x-hcpl-profile`` value (CPL 3.14) with the given members.

    A ``chained-only`` record must be emitted without a signer, and
    *content_reason* goes only with ``digest-only`` content; emitting
    validates both.

    Raises:
        ValueError: if no member is given.
    """
    value: Dict[str, str] = {}
    if signing is not None:
        value["signing"] = _text(signing)
    if content is not None:
        value["content"] = _text(content)
    if content_reason is not None:
        value["content_reason"] = content_reason
    if not value:
        raise ValueError("x-hcpl-profile needs at least one member")
    return value


def profile_of(record: Any) -> Optional[Dict[str, Any]]:
    """Return the ``x-hcpl-profile`` value of *record*, or ``None`` when it
    declares no profile (the default signed profile with full content)."""
    data = _data(record)
    return _extension(data, PROFILE) if data is not None else None


def content_withheld(record: Any) -> bool:
    """Return True when *record* declares ``digest-only`` content (CPL 3.14).

    Withheld content will not be supplied to a verifier, by design; a
    record without the declaration whose content is not supplied is merely
    absent from that verification.
    """
    value = profile_of(record)
    return value is not None and value.get("content") == ContentProfile.DIGEST_ONLY.value
