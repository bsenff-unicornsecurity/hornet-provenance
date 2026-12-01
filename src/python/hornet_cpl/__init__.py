"""
HORNET CPL Framework - Python SDK

Coordinate Provenance Layer for model-agnostic, verifiable output attribution.

The top-level package re-exports the adopter-facing API, the same set as the
TypeScript SDK's ``index.ts`` (names in snake_case). The submodules ``chain``,
``extensions``, ``pel``, ``signing``, ``trust`` and ``validator`` are importable
from here too.
"""

from typing import Any

__version__ = "1.0.0"

from . import chain, extensions, pel, signing, trust, validator
from .build import build_info
from .chain import (
    BUNDLE_VERSION,
    DEFAULT_LIMITS,
    DEFAULT_PAGE_SIZE,
    ChainReport,
    CollectError,
    DirectoryRecordStore,
    MemoryRecordStore,
    RecordStore,
    collect,
    collect_to,
    verify_bundle,
)
from .emitter import EMPTY_HASH, CPLEmitter
from .export_inventory import (
    EXPORT_INVENTORY,
    ExportInventoryReport,
    InventoryEntry,
    InventoryResult,
    build_export_inventory,
    verify_export_inventory,
)
from .record import CPL_VERSION, CPLRecord
from .signing import (
    ED25519_L,
    SMALL_ORDER_ENCODINGS,
    InvalidKeyFileError,
    PELError,
    Signer,
    VerificationResult,
    b64url_decode,
    b64url_encode,
    derive_public_key,
    generate_keypair,
    is_canonical_point,
    is_small_order,
    key_id_for,
    legacy_key_id,
    load_private_key,
    sign_ed25519,
    sign_record,
    signing_input,
    verify_ed25519,
    verify_signature,
)
from .trust import KeyResolver, PinnedKey, TrustStore, load_key_file
from .types import (
    Context,
    CPLRecordError,
    ExecutionEnvironment,
    InputRef,
    Integrity,
    Operation,
    Origin,
    Parameters,
    ProducerType,
    ProviderRef,
    RefType,
    Signature,
    Transformation,
)
from .validator import (
    CPLValidator,
    Finding,
    ValidationReport,
    check_record_model,
    check_value,
    parse_strict,
    validate_record,
    validate_record_bytes,
)
from .validator import _is_valid_timestamp


def is_valid_timestamp(text: Any) -> bool:
    """Return True when *text* is a valid CPL 3.1 timestamp.

    The form is ``YYYY-MM-DDTHH:MM:SS.sssZ`` (UTC, exactly three fraction
    digits) and the fields must form a real calendar date and time (seconds
    00 to 59). Anything that is not a ``str`` gives False.
    """
    return _is_valid_timestamp(text)


# Signing is an OPTIONAL capability: it needs `cryptography` (the `sign`
# extra) only for key generation, signing and the final library call of
# verification. Provenance-only consumers of this package do not necessarily
# install it, and `hornet_cpl` keeps working without it: importing the
# package, loading key files, base64url handling, point checks, key_id
# derivation and the pre-checks of verify_signature are pure standard
# library. SIGNING_AVAILABLE reports whether the `cryptography` parts are
# usable; the signing functions that need it raise a clear RuntimeError
# when it is missing.
try:
    import cryptography.hazmat.primitives.asymmetric.ed25519  # noqa: F401

    SIGNING_AVAILABLE = True
except ImportError:  # pragma: no cover - env dependent
    SIGNING_AVAILABLE = False

__all__ = [
    "BUNDLE_VERSION",
    "CPL_VERSION",
    "DEFAULT_LIMITS",
    "DEFAULT_PAGE_SIZE",
    "ED25519_L",
    "EMPTY_HASH",
    "EXPORT_INVENTORY",
    "SIGNING_AVAILABLE",
    "SMALL_ORDER_ENCODINGS",
    "CPLEmitter",
    "CPLRecord",
    "CPLRecordError",
    "CPLValidator",
    "ChainReport",
    "CollectError",
    "Context",
    "DirectoryRecordStore",
    "ExecutionEnvironment",
    "ExportInventoryReport",
    "Finding",
    "InputRef",
    "Integrity",
    "InventoryEntry",
    "InventoryResult",
    "InvalidKeyFileError",
    "KeyResolver",
    "MemoryRecordStore",
    "Operation",
    "Origin",
    "PELError",
    "Parameters",
    "PinnedKey",
    "ProducerType",
    "ProviderRef",
    "RecordStore",
    "RefType",
    "Signature",
    "Signer",
    "Transformation",
    "TrustStore",
    "ValidationReport",
    "VerificationResult",
    "b64url_decode",
    "b64url_encode",
    "build_export_inventory",
    "build_info",
    "chain",
    "check_record_model",
    "check_value",
    "collect",
    "collect_to",
    "derive_public_key",
    "extensions",
    "generate_keypair",
    "is_canonical_point",
    "is_small_order",
    "is_valid_timestamp",
    "key_id_for",
    "legacy_key_id",
    "load_key_file",
    "load_private_key",
    "parse_strict",
    "pel",
    "sign_ed25519",
    "sign_record",
    "signing",
    "signing_input",
    "trust",
    "validate_record",
    "validate_record_bytes",
    "validator",
    "verify_bundle",
    "verify_ed25519",
    "verify_export_inventory",
    "verify_signature",
]
