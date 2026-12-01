"""
Ed25519 signing and verification for HORNET CPL records (PEL sections 4-5).

This module is the single source of truth for record signing: it computes the
signing input (PEL 4.3), signs it with pure Ed25519 (RFC 8032 section 5.1.6,
no pre-hashing, no context), and verifies signatures against the pinned keys
of a trust store (PEL 5.1 to 5.4).

All hashing and canonicalization is delegated to :mod:`hornet_cpl.pel` (JCS
bytes per RFC 8785); no JSON re-serialization or hash computed here.

``cryptography`` is an optional dependency (the ``sign`` extra) and is
imported only inside the functions that need it: key generation, signing and
the final library call of :func:`verify_ed25519`. Importing this module, the
point checks, base64url handling, :func:`signing_input`, key_id derivation and
the pre-checks of :func:`verify_ed25519` all work without it; the missing
library raises ``RuntimeError`` whose message contains ``"cryptography"``.

Security note (PEL 4.6): the cofactorless equation ``[S]B = R + [k]A`` is
pinned. OpenSSL's Ed25519 verification accepts small-order forgeries (a
signature whose R is an order-8 point verifies for any message with
``k = SHA-512(R || A || M) mod L`` congruent to 7 mod 8), so the group-order
and small-order checks below run in Python BEFORE the library call.
"""

from __future__ import annotations

import base64
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .pel import CanonicalRecord, canonicalize
from .pel import key_id as _pel_key_id
from .pel import record_hash as _pel_record_hash

__all__ = [
    "ED25519_L",
    "SMALL_ORDER_ENCODINGS",
    "InvalidKeyFileError",
    "PELError",
    "Signer",
    "VerificationResult",
    "b64url_decode",
    "b64url_encode",
    "derive_public_key",
    "generate_keypair",
    "is_canonical_point",
    "is_small_order",
    "key_id_for",
    "legacy_key_id",
    "load_private_key",
    "sign_ed25519",
    "sign_record",
    "signing_input",
    "verify_ed25519",
    "verify_signature",
]

# The order of the Ed25519 prime-order subgroup (PEL 4.6).
ED25519_L: int = 2**252 + 27742317777372353535851937790883648493

# The field prime of the curve (RFC 8032 section 3.1).
_ED25519_P: int = 2**255 - 19

# d of the twisted Edwards curve, -121665/121666 mod p (RFC 8032 section 3.1).
_ED25519_D: int = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P

# A square root of -1 modulo p (2**((p-1)/4), since p == 5 mod 8 and 2 is a
# quadratic non-residue); needed by the RFC 8032 section 5.1.3 decoding when
# x**2 is a quadratic residue for which the (p+3)/8 power is not a root.
_ED25519_SQRT_MINUS_ONE: int = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)

# Length of an Ed25519 seed / public key / signature (RFC 8032).
_ED25519_KEY_BYTES: int = 32
_ED25519_SIG_BYTES: int = 64

# The base64url alphabet (RFC 4648 section 5), strict decoding per PEL 4.4.
_B64URL_ALPHABET: frozenset[str] = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)

# The encodings of the points of small order (order 1, 2, 4 or 8), exactly as
# listed in the table of PEL 4.6 (high bit of the last byte cleared).
SMALL_ORDER_ENCODINGS: tuple[bytes, ...] = (
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    bytes.fromhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
)

# prefix (first 31 bytes) -> last byte (high bit already cleared) of the table
_SMALL_ORDER_PREFIXES: dict[bytes, int] = {entry[:31]: entry[31] for entry in SMALL_ORDER_ENCODINGS}

# CPL 3.1 timestamp rule: RFC 3339 UTC, exactly three fractional digits.
_TIMESTAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$")

# Largest number of public keys whose checks and key handles are cached (the
# same bound as the TypeScript SDK); the whole cache is cleared when full.
_PUBLIC_KEY_CACHE_SIZE: int = 1024


@dataclass
class _PublicKeyEntry:
    """The cached PEL 4.6 result for one public key encoding.

    ``ok`` is True when the encoding is a canonical point that is not
    small-order; ``handle`` is the library key object, created on the first
    signature check that reaches the library call.
    """

    ok: bool
    handle: Any = None


# public key bytes -> its cached entry. Every check is a pure function of the
# 32 bytes, so caching never changes a result; only the point decoding of A
# (and the key object) is shared between signatures. R and S are checked for
# every signature.
_PUBLIC_KEY_CACHE: dict[bytes, _PublicKeyEntry] = {}


class PELError(ValueError):
    """A PEL error carrying its ``code`` (PEL 2.5 / 5.4) and JSON Pointer ``path``.

    Subclasses ``ValueError`` because these are input-validation errors, so
    plain ``except ValueError`` handling applies to them as well.

    Attributes:
        code: The error code, for example ``"invalid_key_file"``.
        path: The RFC 6901 JSON Pointer into the document, or ``None``.
    """

    def __init__(self, code: str, message: str = "", path: str | None = None) -> None:
        super().__init__(message or code)
        self.code: str = code
        self.path: str | None = path


class InvalidKeyFileError(PELError):
    """A key file (PEL 5.1) or private key file failed its checks.

    ``code`` is always ``"invalid_key_file"``.
    """

    def __init__(self, message: str) -> None:
        super().__init__("invalid_key_file", message)


@dataclass(frozen=True)
class VerificationResult:
    """The result of :func:`verify_signature` (PEL 5.3).

    Attributes:
        valid: True only when every step of PEL 5.2 passed.
        error_code: The failing step's code, or ``None`` when valid.
        error_path: The JSON Pointer of the failure, or ``None``.
        record_hash: The recomputed record hash, or ``None`` when it could
            not be computed.
        signed: True only when step 12 passed.
        key_id: ``signature.key_id`` when it is a string, else ``None``.
        warnings: Warnings recorded by the steps before the signature ones.
    """

    valid: bool
    error_code: str | None
    error_path: str | None
    record_hash: str | None
    signed: bool
    key_id: str | None
    warnings: tuple[dict[str, Any], ...] = ()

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


def _require_cryptography() -> None:
    """Raise ``RuntimeError`` mentioning ``cryptography`` if it is missing."""
    try:
        import cryptography  # noqa: F401
    except ImportError as exc:
        raise RuntimeError(
            "hornet_cpl signing requires the 'cryptography' package, which is "
            f"not installed in this environment ({exc}). Install it to enable "
            "key generation and signing; verification of records with "
            "well-formed keys works without it."
        ) from exc


def b64url_encode(data: bytes) -> str:
    """Return the unpadded base64url encoding (RFC 4648 section 5) of *data*.

    Args:
        data: The bytes to encode.

    Returns:
        The encoding without ``=`` padding, over ``A-Z a-z 0-9 - _``.

    Raises:
        TypeError: if *data* is not ``bytes`` or ``bytearray``.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"expected bytes, got {type(data).__name__}")
    return base64.urlsafe_b64encode(bytes(data)).rstrip(b"=").decode("ascii")


def b64url_decode(text: str, length: int | None = None) -> bytes:
    """Strictly decode unpadded base64url (PEL 4.4).

    Args:
        text: The unpadded base64url string.
        length: When given, the decoded byte length that *text* must encode
            (32 for public keys, 64 for signature values).

    Returns:
        The decoded bytes.

    Raises:
        TypeError: if *text* is not a ``str``.
        ValueError: if any character is outside ``A-Z a-z 0-9 - _`` (including
            ``=``, ``+``, ``/``, whitespace and line breaks), if the length is
            ``1 mod 4``, if re-encoding the decoded bytes does not reproduce
            *text* exactly (non-zero trailing bits), or if *length* is given
            and either the text length or the decoded length disagrees with
            it (43 characters for 32 bytes, 86 characters for 64 bytes).
    """
    if not isinstance(text, str):
        raise TypeError(f"expected str, got {type(text).__name__}")
    if any(char not in _B64URL_ALPHABET for char in text):
        raise ValueError("base64url text contains characters outside the alphabet")
    if len(text) % 4 == 1:
        raise ValueError("base64url text length is 1 mod 4")
    raw = base64.urlsafe_b64decode(text.encode("ascii") + b"=" * (-len(text) % 4))
    if b64url_encode(raw) != text:
        raise ValueError("base64url text has non-zero trailing bits")
    if length is not None:
        expected_chars = -(-4 * length // 3)  # ceil(4*length/3), unpadded
        if len(text) != expected_chars or len(raw) != length:
            raise ValueError(
                f"base64url text for {length} bytes must be {expected_chars} characters"
            )
    return raw


def is_canonical_point(encoding: bytes) -> bool:
    """Return True when *encoding* is a canonical Ed25519 point (PEL 4.6).

    A 32-byte string is a canonical point encoding when its y coordinate (the
    string with the high bit of the last byte cleared, read little-endian) is
    less than ``p = 2**255 - 19`` and it decodes to a curve point per
    RFC 8032 section 5.1.3. Decoding fails exactly when ``y >= p``, when
    ``x**2`` is a non-zero quadratic residue of no root, or when ``x**2 == 0``
    with the high bit set (``x == 0`` with the sign bit set). The sign bit
    otherwise only selects which of the two opposite-parity roots the encoding
    stands for, so it never invalidates a point that exists.

    Args:
        encoding: The 32-byte candidate encoding.

    Returns:
        True for a canonical encoding, False otherwise (including any other
        length).

    Raises:
        TypeError: if *encoding* is not ``bytes`` or ``bytearray``.
    """
    if not isinstance(encoding, (bytes, bytearray)):
        raise TypeError(f"expected bytes, got {type(encoding).__name__}")
    if len(encoding) != 32:
        return False
    sign_bit = encoding[31] >> 7
    y = int.from_bytes(encoding[:31] + bytes([encoding[31] & 0x7F]), "little")
    if y >= _ED25519_P:
        return False
    # x**2 = (y**2 - 1) / (d*y**2 + 1)  (mod p). The high bit of the last
    # byte is the sign bit of x; for x**2 != 0 exactly one of the two roots
    # x and -x (opposite parity, as p is odd) carries that sign, so the
    # decoding succeeds iff x**2 is a quadratic residue. For x**2 == 0 the
    # sign bit must be unset (x = 0 with the sign bit set is rejected by the
    # RFC 8032 section 5.1.3 decoding, per PEL 4.6). For p == 5 mod 8 the
    # residue test comes from the (p + 3) / 8 power, whose square is x**2 or
    # -x**2; the latter case multiplies the candidate by a square root of -1.
    y2 = (y * y) % _ED25519_P
    u = (y2 - 1) % _ED25519_P
    v = (_ED25519_D * y2 + 1) % _ED25519_P
    x2 = (u * pow(v, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    if x2 == 0:
        return sign_bit == 0
    # p == 5 mod 8: x = x2^((p + 3) / 8) squares to x2 or -x2; the latter case
    # is fixed by multiplying by a square root of -1. If neither candidate
    # squares to x2 the encoding does not decode to a curve point.
    x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x) % _ED25519_P == x2:
        return True
    x = (x * _ED25519_SQRT_MINUS_ONE) % _ED25519_P
    return (x * x) % _ED25519_P == x2


def is_small_order(encoding: bytes) -> bool:
    """Return True when *encoding* matches the small-order table of PEL 4.6.

    An encoding matches the table when its first 31 bytes equal those of an
    entry and its last byte, with the high bit cleared, equals the last byte
    of that entry; each entry therefore stands for two encodings (with and
    without the sign bit set).

    Args:
        encoding: The 32-byte candidate encoding.

    Returns:
        True when *encoding* decodes (canonically or not) to a point whose
        order divides 8, False otherwise (including any other length).

    Raises:
        TypeError: if *encoding* is not ``bytes`` or ``bytearray``.
    """
    if not isinstance(encoding, (bytes, bytearray)):
        raise TypeError(f"expected bytes, got {type(encoding).__name__}")
    if len(encoding) != 32:
        return False
    return _SMALL_ORDER_PREFIXES.get(bytes(encoding[:31])) == (encoding[31] & 0x7F)


def _is_valid_timestamp(text: Any) -> bool:
    """Return True when *text* is a valid CPL 3.1 timestamp."""
    if not isinstance(text, str) or _TIMESTAMP_RE.fullmatch(text) is None:
        return False
    try:
        # The regex above already fixed the 'Z' suffix; this call only checks
        # that the fields form a real calendar date/time (shape validation).
        datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ")  # noqa: DTZ007
    except ValueError:
        return False
    return True


def signing_input(record: dict[str, Any]) -> bytes:
    """Return the signing input M (PEL 4.3): JCS of the record with exactly
    ``integrity.signature.value`` and, when present,
    ``integrity.signature.timestamp_token`` removed.

    So ``algorithm``, ``key_id``, ``signer_id``, ``signed_at``,
    ``integrity.record_hash``, ``integrity.content_hash``, ``extensions`` and
    every other member are signed. The argument is not mutated.

    Args:
        record: The record (a JSON-compatible ``dict``) to sign.

    Returns:
        The JCS bytes M.

    Raises:
        TypeError: if *record* is not a ``dict``, or if ``integrity`` or
            ``integrity.signature`` is present but not a ``dict``.
        ValueError: if the record has no ``integrity.signature`` (an unsigned
            record has no signing input), or if the record is too deep for
            PEL 2.2.
    """
    integrity = _signing_integrity(record)
    stripped = dict(record)
    stripped["integrity"] = integrity
    return canonicalize(stripped)


def _signing_integrity(record: Any) -> dict[str, Any]:
    """Return the ``integrity`` member of the signing input (PEL 4.3).

    Raises the ``TypeError``/``ValueError`` documented on
    :func:`signing_input`.
    """
    if not isinstance(record, dict):
        raise TypeError(f"expected dict, got {type(record).__name__}")
    if "integrity" not in record:
        raise ValueError("record has no integrity block; nothing to sign")
    integrity = record["integrity"]
    if not isinstance(integrity, dict):
        raise TypeError(f"integrity must be a dict, got {type(integrity).__name__}")
    if "signature" not in integrity:
        raise ValueError("record has no integrity.signature; nothing to sign")
    signature = integrity["signature"]
    if not isinstance(signature, dict):
        raise TypeError(f"integrity.signature must be a dict, got {type(signature).__name__}")
    stripped_signature = {
        key: value for key, value in signature.items() if key not in ("value", "timestamp_token")
    }
    stripped_integrity = dict(integrity)
    stripped_integrity["signature"] = stripped_signature
    return stripped_integrity


def _public_key_entry(public_key: bytes) -> _PublicKeyEntry:
    """Return the cached PEL 4.6 entry of a 32-byte public key encoding.

    On a miss the key is checked (canonical point, not small-order) and the
    entry stored; when the cache already holds ``_PUBLIC_KEY_CACHE_SIZE``
    entries it is cleared first, so it never grows past that bound.
    """
    entry = _PUBLIC_KEY_CACHE.get(public_key)
    if entry is None:
        entry = _PublicKeyEntry(
            ok=is_canonical_point(public_key) and not is_small_order(public_key)
        )
        if len(_PUBLIC_KEY_CACHE) >= _PUBLIC_KEY_CACHE_SIZE:
            _PUBLIC_KEY_CACHE.clear()
        _PUBLIC_KEY_CACHE[public_key] = entry
    return entry


def verify_ed25519(public_key: bytes, signature: bytes, message: bytes) -> bool:
    """Verify a pure Ed25519 signature (PEL 4.6), never raising on bad input.

    The checks run in order in Python first: *public_key* and the R half of
    *signature* must be 32-byte canonical point encodings that are not
    small-order, and S (the last 32 bytes, little-endian) must be less than
    the group order L; only then is the library's cofactorless check
    ``[S]B = R + [k]A`` (RFC 8032 section 5.1.7) run, which is why the
    pre-checks matter: the library accepts small-order forgeries.

    The public key result (and the library key object) is cached per key
    encoding, up to 1,024 keys, as it is a pure function of the 32 bytes; R
    and S are checked for every signature.

    Args:
        public_key: The 32-byte public key encoding.
        signature: The 64-byte signature (R || S).
        message: The message the signature is over.

    Returns:
        True only when every check passes. Never raises on malformed input.

    Raises:
        RuntimeError: if the ``cryptography`` package is not installed and
            the pre-checks all passed.
    """
    if not isinstance(public_key, (bytes, bytearray)):
        return False
    if not isinstance(signature, (bytes, bytearray)):
        return False
    if not isinstance(message, (bytes, bytearray)):
        return False
    if len(public_key) != _ED25519_KEY_BYTES or len(signature) != _ED25519_SIG_BYTES:
        return False
    public_key = bytes(public_key)
    signature = bytes(signature)
    entry = _public_key_entry(public_key)
    if not entry.ok:
        return False
    if int.from_bytes(signature[32:], "little") >= ED25519_L:
        return False
    r_point = signature[:32]
    if not is_canonical_point(r_point) or is_small_order(r_point):
        return False
    _require_cryptography()
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if entry.handle is None:
        entry.handle = Ed25519PublicKey.from_public_bytes(public_key)
    try:
        entry.handle.verify(signature, bytes(message))
    except InvalidSignature:
        return False
    return True


def sign_ed25519(private_key_b64url: str, message: bytes) -> bytes:
    """Sign *message* with a raw 32-byte Ed25519 seed (pure Ed25519).

    Args:
        private_key_b64url: Unpadded base64url of the 32-byte seed.
        message: The message to sign.

    Returns:
        The 64-byte signature (R || S).

    Raises:
        TypeError: if *private_key_b64url* is not a ``str`` or *message* is
            not ``bytes``.
        ValueError: if the seed is not strict base64url of 32 bytes.
        RuntimeError: if the ``cryptography`` package is not installed.
    """
    if not isinstance(private_key_b64url, str):
        raise TypeError(f"expected str, got {type(private_key_b64url).__name__}")
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError(f"expected bytes, got {type(message).__name__}")
    _require_cryptography()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seed = b64url_decode(private_key_b64url, 32)
    return Ed25519PrivateKey.from_private_bytes(seed).sign(bytes(message))


def generate_keypair() -> tuple[str, str]:
    """Generate a new Ed25519 keypair.

    Returns:
        ``(private_key_b64url, public_key_b64url)``: the 32-byte seed and the
        32-byte public key, each unpadded base64url.

    Raises:
        RuntimeError: if the ``cryptography`` package is not installed.
    """
    _require_cryptography()
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    private_raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return b64url_encode(private_raw), b64url_encode(public_raw)


def derive_public_key(private_key_b64url: str) -> str:
    """Derive the base64url public key of a base64url Ed25519 seed.

    Args:
        private_key_b64url: Unpadded base64url of the 32-byte seed.

    Returns:
        Unpadded base64url of the 32-byte public key.

    Raises:
        TypeError: if *private_key_b64url* is not a ``str``.
        ValueError: if the seed is not strict base64url of 32 bytes.
        RuntimeError: if the ``cryptography`` package is not installed.
    """
    if not isinstance(private_key_b64url, str):
        raise TypeError(f"expected str, got {type(private_key_b64url).__name__}")
    _require_cryptography()
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seed = b64url_decode(private_key_b64url, 32)
    public_raw = (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    )
    return b64url_encode(public_raw)


def key_id_for(public_key_b64url: str) -> str:
    """Return the key identifier (PEL 4.2) of a public key.

    ``"ed25519:"`` plus the full 43-character unpadded base64url of
    SHA-256 of the 32-byte public key: a 51-character ``key_id``, no
    truncation.

    Args:
        public_key_b64url: Unpadded base64url of the 32-byte public key.

    Returns:
        The derived ``key_id``.

    Raises:
        TypeError: if *public_key_b64url* is not a ``str``.
        ValueError: if it is not strict base64url of 32 bytes.
    """
    if not isinstance(public_key_b64url, str):
        raise TypeError(f"expected str, got {type(public_key_b64url).__name__}")
    return _pel_key_id(b64url_decode(public_key_b64url, 32))


def legacy_key_id(public_key_b64url: str) -> str:
    """Return the legacy (v0.1) key identifier of a public key (PEL 4.2, note).

    v0.1 SDKs kept only the first 16 characters of the PEL 4.2 encoding:
    ``"ed25519:"`` plus 16 characters, the first 24 characters of
    :func:`key_id_for`. Use it only to match registry rows written by a v0.1
    SDK against public keys; a v0.2 ``key_id`` is always derived from the
    public key, and a v0.2 verifier never matches a legacy identifier.

    Raises:
        TypeError: if *public_key_b64url* is not a ``str``.
        ValueError: if it is not strict base64url of 32 bytes.
    """
    return key_id_for(public_key_b64url)[: len("ed25519:") + 16]


def load_private_key(path: str) -> str:
    """Load a raw base64url Ed25519 seed from a one-line file.

    Enforces file mode 0600 (owner read/write only) unless running on
    Windows (``os.name == "nt"``), where POSIX mode bits are not meaningful
    and the check is skipped. The content is decoded strictly: exactly one
    non-empty line, unpadded base64url, 32 bytes.

    Args:
        path: Filesystem path to the key file.

    Returns:
        The base64url-encoded 32-byte seed.

    Raises:
        InvalidKeyFileError: if the file mode is group/world readable, the
            file is not one non-empty line, or the line is not strict
            base64url of 32 bytes.
        OSError: if the file does not exist or cannot be read.
    """
    if os.name != "nt":
        mode = stat.S_IMODE(os.stat(path).st_mode)
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise InvalidKeyFileError(
                f"private key file {path!r} has insecure permissions {oct(mode)}; "
                "expected 0600 (owner-only)"
            )

    with open(path, "r", encoding="utf-8") as handle:
        content = handle.read()

    lines = content.splitlines()
    if len(lines) != 1 or not lines[0].strip():
        raise InvalidKeyFileError(
            f"private key file {path!r} must contain exactly one non-empty line"
        )

    key_text = lines[0].strip()
    try:
        b64url_decode(key_text, 32)
    except (ValueError, TypeError) as exc:
        raise InvalidKeyFileError(
            f"private key file {path!r} does not contain a valid unpadded base64url "
            f"32-byte seed ({exc})"
        ) from exc
    return key_text


def _utc_now_timestamp() -> str:
    """Return the current UTC time as a CPL 3.1 timestamp (millisecond precision)."""
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def sign_record(
    record: dict[str, Any],
    private_key_b64url: str,
    signer_id: str,
    signed_at: str | None = None,
) -> dict[str, Any]:
    """Sign *record* and return a NEW signed record (the argument is untouched).

    Any existing ``integrity.signature`` is dropped, ``integrity.record_hash``
    is set to the record hash (PEL 3.4) recomputed over the unsigned record,
    and the signature object ``{"algorithm": "ed25519", "key_id", "signer_id",
    "signed_at", "value"}`` is added, where ``value`` is the unpadded
    base64url of the pure Ed25519 signature of :func:`signing_input`.

    Args:
        record: The unsigned record (a JSON-compatible ``dict``).
        private_key_b64url: Unpadded base64url of the 32-byte seed.
        signer_id: The signing party (CPL 3.6): a non-empty string.
        signed_at: The claimed signing time (CPL 3.1 timestamp). Defaults to
            now (UTC, three fractional digits, ``Z``).

    Returns:
        A new ``dict`` equal to *record* with its signature, never the
        argument itself.

    Raises:
        RuntimeError: if the ``cryptography`` package is not installed.
        TypeError: if *record* is not a ``dict``, or if ``integrity`` or
            ``integrity.signature`` is present but not a ``dict``.
        ValueError: if *record* has no ``integrity`` block, if *signer_id* is
            not a non-empty string, if *signed_at* is not a valid CPL 3.1
            timestamp, or if the record is too deep for PEL 2.2.
    """
    _require_cryptography()
    if not isinstance(record, dict):
        raise TypeError(f"expected dict, got {type(record).__name__}")
    if "integrity" not in record:
        raise ValueError("record has no integrity block")
    if not isinstance(signer_id, str) or not signer_id:
        raise ValueError("signer_id must be a non-empty string")
    if signed_at is None:
        signed_at = _utc_now_timestamp()
    if not _is_valid_timestamp(signed_at):
        raise ValueError(f"signed_at is not a valid CPL 3.1 timestamp: {signed_at!r}")

    integrity = record["integrity"]
    if not isinstance(integrity, dict):
        raise TypeError(f"integrity must be a dict, got {type(integrity).__name__}")

    unsigned = dict(record)
    stripped_integrity = {key: value for key, value in integrity.items() if key != "signature"}
    stripped_integrity["record_hash"] = _pel_record_hash(unsigned)
    unsigned["integrity"] = stripped_integrity

    public_key_b64url = derive_public_key(private_key_b64url)
    signature_fields = {
        "algorithm": "ed25519",
        "key_id": key_id_for(public_key_b64url),
        "signer_id": signer_id,
        "signed_at": signed_at,
    }
    # PEL 4.3, steps 4 to 5: the signature object (without its value) is
    # present in the signing input M, so M is JCS of the unsigned record with
    # the record hash and the signature fields filled in.
    signing_record = dict(unsigned)
    signing_record["integrity"] = dict(stripped_integrity)
    signing_record["integrity"]["signature"] = dict(signature_fields)
    signature = dict(signature_fields)
    signature["value"] = b64url_encode(
        sign_ed25519(private_key_b64url, signing_input(signing_record))
    )
    unsigned["integrity"]["signature"] = signature
    return unsigned


def _result(
    *,
    valid: bool,
    error_code: str | None,
    error_path: str | None,
    record_hash: str | None,
    signed: bool,
    key_id: str | None,
) -> VerificationResult:
    """Build a :class:`VerificationResult` with no warnings."""
    return VerificationResult(
        valid=valid,
        error_code=error_code,
        error_path=error_path,
        record_hash=record_hash,
        signed=signed,
        key_id=key_id,
        warnings=(),
    )


def _declared_signing(record: Any) -> str | None:
    """Return the signing profile *record* declares (CPL 3.14), or ``None``.

    The value of ``extensions["x-hcpl-profile"].signing`` when it is a
    string; ``None`` when the record declares no signing profile.
    """
    if not isinstance(record, dict):
        return None
    extensions = record.get("extensions")
    profile = extensions.get("x-hcpl-profile") if isinstance(extensions, dict) else None
    signing = profile.get("signing") if isinstance(profile, dict) else None
    return signing if isinstance(signing, str) else None


def verify_signature(
    record: Any,
    trust_store: Any | None = None,
    require_signature: bool = False,
) -> VerificationResult:
    """Verify the signature of *record* (PEL 5.2, steps 6 to 13).

    Step 0 (loading a key file) is the caller's job via
    :func:`hornet_cpl.trust.load_key_file`; steps 1 to 5 (parsing, record
    model, parameters hash, record hash, content hash) are composed by the
    validator later. This function therefore takes the parsed record (a
    ``dict``) and the already-loaded trust store, runs the first-failing-step
    procedure over the signature steps and never raises on malformed input:
    it always returns a result, and any condition that does not explicitly
    pass yields ``valid = False``.

    Args:
        record: The parsed record (a JSON-compatible ``dict``).
        trust_store: A loaded pinned-key store (PEL 5.1), or ``None``.
        require_signature: When True, a record without a signature fails
            with ``signature_missing`` (``profile_not_accepted`` when it
            declares the ``chained-only`` profile, CPL 3.14) instead of
            stopping as valid/unsigned. A record that declares the
            ``signed`` profile and has no signature fails either way.

    Returns:
        The :class:`VerificationResult` (PEL 5.3). ``timestamp_token`` never
        changes the result (PEL 7.5).

    Raises:
        RuntimeError: if the ``cryptography`` package is not installed and
            the signature pre-checks all passed (step 12).
    """
    return _verify_signature(record, trust_store, require_signature, None)


def _verify_signature(
    record: Any,
    trust_store: Any | None,
    require_signature: bool,
    canonical: CanonicalRecord | None,
) -> VerificationResult:
    """:func:`verify_signature`, optionally reusing the canonical member
    texts of *record* (*canonical*, built from this very record) for the
    record hash and the signing input; the result is identical.
    """
    if not isinstance(record, dict):
        return _result(
            valid=False,
            error_code="invalid_field",
            error_path="",
            record_hash=None,
            signed=False,
            key_id=None,
        )

    # The record hash is reported whenever it can be computed (PEL 5.3),
    # including when a later step fails; it is None when the record cannot be
    # hashed (missing fields the hash needs, depth beyond PEL 2.2, ...).
    try:
        result_hash: str | None = (
            canonical.record_hash() if canonical is not None else _pel_record_hash(record)
        )
    except (TypeError, ValueError):
        result_hash = None

    integrity = record.get("integrity")
    if "integrity" not in record:
        return _result(
            valid=False,
            error_code="missing_field",
            error_path="/integrity",
            record_hash=result_hash,
            signed=False,
            key_id=None,
        )
    if not isinstance(integrity, dict):
        return _result(
            valid=False,
            error_code="invalid_field",
            error_path="/integrity",
            record_hash=result_hash,
            signed=False,
            key_id=None,
        )

    signature = integrity.get("signature")
    if signature is None:
        # Step 6: no signature (absent or null). A declared signing profile
        # (CPL 3.14) decides: "signed" always needs one (a stripped
        # signature is detected), "chained-only" is refused by name when a
        # signature is required.
        declared = _declared_signing(record)
        if declared == "chained-only" and require_signature:
            return _result(
                valid=False,
                error_code="profile_not_accepted",
                error_path="/extensions/x-hcpl-profile/signing",
                record_hash=result_hash,
                signed=False,
                key_id=None,
            )
        if require_signature or declared == "signed":
            return _result(
                valid=False,
                error_code="signature_missing",
                error_path="/integrity/signature",
                record_hash=result_hash,
                signed=False,
                key_id=None,
            )
        return _result(
            valid=True,
            error_code=None,
            error_path=None,
            record_hash=result_hash,
            signed=False,
            key_id=None,
        )

    if not isinstance(signature, dict):
        return _result(
            valid=False,
            error_code="invalid_field",
            error_path="/integrity/signature",
            record_hash=result_hash,
            signed=False,
            key_id=None,
        )

    key_id_value = signature.get("key_id") if isinstance(signature, dict) else None
    key_id_out = key_id_value if isinstance(key_id_value, str) else None

    # Step 7: the algorithm must be exactly "ed25519".
    if signature.get("algorithm") != "ed25519":
        return _result(
            valid=False,
            error_code="unsupported_algorithm",
            error_path="/integrity/signature/algorithm",
            record_hash=result_hash,
            signed=False,
            key_id=key_id_out,
        )

    # Step 8: strict decoding of the signature value.
    value = signature.get("value")
    if not isinstance(value, str):
        return _result(
            valid=False,
            error_code="malformed_signature",
            error_path="/integrity/signature/value",
            record_hash=result_hash,
            signed=False,
            key_id=key_id_out,
        )
    try:
        decoded_value = b64url_decode(value, _ED25519_SIG_BYTES)
    except (TypeError, ValueError):
        return _result(
            valid=False,
            error_code="malformed_signature",
            error_path="/integrity/signature/value",
            record_hash=result_hash,
            signed=False,
            key_id=key_id_out,
        )

    # Step 9: exact key_id lookup in the trust store.
    if (
        not isinstance(key_id_value, str)
        or trust_store is None
        or trust_store.get(key_id_value) is None
    ):
        return _result(
            valid=False,
            error_code="unknown_key",
            error_path="/integrity/signature/key_id",
            record_hash=result_hash,
            signed=False,
            key_id=key_id_out,
        )
    entry = trust_store.get(key_id_value)

    # Step 10: the entry's pinned signer_id, when present, must match.
    if entry.signer_id is not None and entry.signer_id != signature.get("signer_id"):
        return _result(
            valid=False,
            error_code="signer_mismatch",
            error_path="/integrity/signature/signer_id",
            record_hash=result_hash,
            signed=False,
            key_id=key_id_out,
        )

    # Step 11: the validity window bounds signed_at (inclusive).
    if entry.not_before is not None or entry.not_after is not None:
        signed_at = signature.get("signed_at")
        if not _is_valid_timestamp(signed_at):
            return _result(
                valid=False,
                error_code="key_outside_validity",
                error_path="/integrity/signature/signed_at",
                record_hash=result_hash,
                signed=False,
                key_id=key_id_out,
            )
        if entry.not_before is not None:
            not_before = (
                entry.not_before.strftime("%Y-%m-%dT%H:%M:%S.")
                + f"{entry.not_before.microsecond // 1000:03d}Z"
            )
            if signed_at < not_before:
                return _result(
                    valid=False,
                    error_code="key_outside_validity",
                    error_path="/integrity/signature/signed_at",
                    record_hash=result_hash,
                    signed=False,
                    key_id=key_id_out,
                )
        if entry.not_after is not None:
            not_after = (
                entry.not_after.strftime("%Y-%m-%dT%H:%M:%S.")
                + f"{entry.not_after.microsecond // 1000:03d}Z"
            )
            if signed_at > not_after:
                return _result(
                    valid=False,
                    error_code="key_outside_validity",
                    error_path="/integrity/signature/signed_at",
                    record_hash=result_hash,
                    signed=False,
                    key_id=key_id_out,
                )

    # Step 12: the signature itself (PEL 4.6, cofactorless).
    try:
        if canonical is not None:
            message = canonical.replacing("integrity", _signing_integrity(record))
        else:
            message = signing_input(record)
    except (TypeError, ValueError, RecursionError):
        return _result(
            valid=False,
            error_code="signature_invalid",
            error_path="/integrity/signature/value",
            record_hash=result_hash,
            signed=False,
            key_id=key_id_out,
        )
    try:
        entry_key_bytes = b64url_decode(entry.public_key, _ED25519_KEY_BYTES)
    except (TypeError, ValueError):
        return _result(
            valid=False,
            error_code="signature_invalid",
            error_path="/integrity/signature/value",
            record_hash=result_hash,
            signed=False,
            key_id=key_id_out,
        )
    if not verify_ed25519(entry_key_bytes, decoded_value, message):
        return _result(
            valid=False,
            error_code="signature_invalid",
            error_path="/integrity/signature/value",
            record_hash=result_hash,
            signed=False,
            key_id=key_id_out,
        )

    # Step 13: valid and signed.
    return _result(
        valid=True,
        error_code=None,
        error_path=None,
        record_hash=result_hash,
        signed=True,
        key_id=key_id_out,
    )


class Signer:
    """A high-level Ed25519 signer for CPL records (PEL 4).

    Wraps a raw 32-byte seed and a ``signer_id``. The public key and
    ``key_id`` are derived at construction time so repeated signing does not
    re-derive them.

    Usage::

        signer = Signer(private_key_b64url="...", signer_id="example-signer")
        signed = signer.sign_record(unsigned_record, signed_at="2026-01-19T10:30:00.250Z")

    :meth:`signature_for` is the emitter's call boundary: it returns the
    signature object to attach to an unsigned record whose
    ``integrity.record_hash`` already matches the recomputed hash.
    """

    def __init__(self, private_key_b64url: str, signer_id: str) -> None:
        """
        Args:
            private_key_b64url: Unpadded base64url of the 32-byte seed.
            signer_id: The signing party (CPL 3.6).

        Raises:
            TypeError: if *private_key_b64url* is not a ``str``.
            ValueError: if the seed is not strict base64url of 32 bytes.
            RuntimeError: if the ``cryptography`` package is not installed.
        """
        if not isinstance(signer_id, str) or not signer_id:
            raise ValueError("signer_id must be a non-empty string")
        self._private_key_b64url: str
        if not isinstance(private_key_b64url, str):
            raise TypeError(f"expected str, got {type(private_key_b64url).__name__}")
        self._private_key_b64url = private_key_b64url
        self._signer_id = signer_id
        self._public_key_b64url = derive_public_key(private_key_b64url)
        self._key_id = key_id_for(self._public_key_b64url)

    @property
    def key_id(self) -> str:
        """The key identifier (PEL 4.2) of this signer's public key."""
        return self._key_id

    @property
    def public_key_b64url(self) -> str:
        """Unpadded base64url of this signer's 32-byte public key."""
        return self._public_key_b64url

    @property
    def signer_id(self) -> str:
        """The signing party."""
        return self._signer_id

    def sign_record(self, record: dict[str, Any], signed_at: str | None = None) -> dict[str, Any]:
        """Sign *record* and return a NEW signed record.

        See :func:`sign_record`; the signer's key and ``signer_id`` are used.
        """
        return sign_record(record, self._private_key_b64url, self._signer_id, signed_at)

    def signature_for(self, record: dict[str, Any], signed_at: str | None = None) -> dict[str, str]:
        """Return the signature object for *record*, without the record.

        *record* must be an unsigned record (no ``integrity.signature``)
        whose ``integrity.record_hash`` equals the hash recomputed over it
        (PEL 3.4), so the returned object can be attached verbatim.

        Args:
            record: The unsigned record to attach a signature to.
            signed_at: The claimed signing time; defaults to now.

        Returns:
            ``{"algorithm", "key_id", "signer_id", "signed_at", "value"}``.

        Raises:
            ValueError: if the record is not a record dict with an
                ``integrity`` block, if it already carries a signature, if its
                ``integrity.record_hash`` is missing or disagrees with the
                hash recomputed over the record, if *signed_at* is not a valid
                CPL 3.1 timestamp, or if the record is too deep for PEL 2.2.
            RuntimeError: if the ``cryptography`` package is not installed.
        """
        if not isinstance(record, dict) or "integrity" not in record:
            # ValueError is the documented contract for a record of the wrong
            # shape (see the docstring), even where the shape is a type issue.
            raise ValueError("signature_for expects a record dict with an integrity block")
        integrity = record["integrity"]
        if not isinstance(integrity, dict):
            raise ValueError(  # noqa: TRY004 - documented ValueError contract
                "integrity must be a dict"
            )
        if "signature" in integrity:
            raise ValueError("record already has a signature")
        try:
            recomputed = _pel_record_hash(record)
        except (TypeError, ValueError) as exc:
            raise ValueError(str(exc)) from exc
        if integrity.get("record_hash") != recomputed:
            raise ValueError(
                "integrity.record_hash does not equal the hash recomputed over the record"
            )
        if signed_at is None:
            signed_at = _utc_now_timestamp()
        if not _is_valid_timestamp(signed_at):
            raise ValueError(f"signed_at is not a valid CPL 3.1 timestamp: {signed_at!r}")
        fields = {
            "algorithm": "ed25519",
            "key_id": self._key_id,
            "signer_id": self._signer_id,
            "signed_at": signed_at,
        }
        # PEL 4.3: the signing input carries the signature object without its
        # value; with the preconditions above this is exactly the M that
        # sign_record would sign, so the returned value attaches verbatim.
        signing_record = {
            **record,
            "integrity": {**integrity, "signature": dict(fields)},
        }
        return {
            **fields,
            "value": b64url_encode(
                sign_ed25519(self._private_key_b64url, signing_input(signing_record))
            ),
        }
