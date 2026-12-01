//! Ed25519 signing and signature verification of CPL records (PEL 4 and
//! 5.2 steps 6 to 13).
//!
//! Verification is the cofactorless equation of PEL 4.6, evaluated here:
//! the public key and `R` must be canonical point encodings that are not in
//! the small-order table, `S` must be less than `L`, and then `[S]B - [k]A`
//! is computed with `curve25519-dalek` and its encoding compared with `R`.
//! No library verification routine is called, so no library default
//! (cofactored or not, strict or not) can change a result.
//!
//! Signing uses `ed25519-dalek` (RFC 8032 section 5.1.6, deterministic,
//! pure Ed25519: no pre-hashing, no context).

use std::time::{SystemTime, UNIX_EPOCH};

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest, Sha512};

use crate::error::{ErrorCode, PelError};
use crate::pel::{self, canonicalize};
use crate::trust::{KeyLookup, PinnedKey};
use crate::value::{Map, Value};

/// The group order L = 2^252 + 27742317777372353535851937790883648493 as
/// 32 little-endian bytes (PEL 4.6).
pub const ED25519_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// The field prime p = 2^255 - 19 as 32 little-endian bytes.
const ED25519_P: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// The encodings of the points of small order (order 1, 2, 4 or 8), exactly
/// as listed in the table of PEL 4.6 (high bit of the last byte cleared).
pub const SMALL_ORDER_ENCODINGS: [[u8; 32]; 7] = [
    hex32("0000000000000000000000000000000000000000000000000000000000000000"),
    hex32("0100000000000000000000000000000000000000000000000000000000000000"),
    hex32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    hex32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
];

const fn hex32(text: &str) -> [u8; 32] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("not lowercase hex"),
        }
    }
    let b = text.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// Length of an Ed25519 signature.
pub const SIGNATURE_BYTES: usize = 64;
/// Length of an Ed25519 public key or seed.
pub const KEY_BYTES: usize = 32;

// ---------------------------------------------------------------------------
// Strict base64url (PEL 4.4)
// ---------------------------------------------------------------------------

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Why strict base64url decoding failed (PEL 4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum B64Error {
    /// A character outside `A-Z a-z 0-9 - _` (including `=`, `+`, `/`,
    /// whitespace and line breaks).
    Alphabet,
    /// The length is 1 mod 4 (no byte string encodes to it).
    Length,
    /// Non-zero trailing bits: re-encoding does not reproduce the text.
    TrailingBits,
    /// The text is not the fixed length for the expected byte count
    /// (43 characters for 32 bytes, 86 for 64).
    WrongSize,
}

impl std::fmt::Display for B64Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            B64Error::Alphabet => "base64url text contains characters outside the alphabet",
            B64Error::Length => "base64url text length is 1 mod 4",
            B64Error::TrailingBits => "base64url text has non-zero trailing bits",
            B64Error::WrongSize => "base64url text has the wrong length for its byte count",
        })
    }
}

impl std::error::Error for B64Error {}

/// The unpadded base64url encoding (RFC 4648 section 5) of `data`.
pub fn b64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let n = (b0 << 16) | (b1 << 8) | b2;
        let chars = chunk.len() + 1;
        for i in 0..chars {
            let index = (n >> (18 - 6 * i)) & 0x3F;
            out.push(char::from(B64URL[index as usize]));
        }
    }
    out
}

/// Strictly decode unpadded base64url (PEL 4.4).
///
/// Fails when any character is outside `A-Z a-z 0-9 - _`, when the length
/// is 1 mod 4, when re-encoding the bytes does not reproduce `text`
/// exactly (non-zero trailing bits), or, when `length` is given, when the
/// text is not exactly `ceil(4 * length / 3)` characters.
pub fn b64url_decode(text: &str, length: Option<usize>) -> Result<Vec<u8>, B64Error> {
    let mut values = Vec::with_capacity(text.len());
    for &c in text.as_bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(B64Error::Alphabet),
        };
        values.push(u32::from(v));
    }
    if values.len() % 4 == 1 {
        return Err(B64Error::Length);
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        let mut n = 0u32;
        for (i, v) in chunk.iter().enumerate() {
            n |= v << (18 - 6 * i);
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..chunk.len() - 1]);
    }
    if b64url_encode(&out) != text {
        return Err(B64Error::TrailingBits);
    }
    if let Some(length) = length {
        let expected_chars = (4 * length).div_ceil(3);
        if text.len() != expected_chars || out.len() != length {
            return Err(B64Error::WrongSize);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Point checks (PEL 4.6)
// ---------------------------------------------------------------------------

/// True when `encoding` is a canonical Ed25519 point encoding (PEL 4.6):
/// 32 bytes whose y coordinate (high bit of the last byte cleared, read
/// little-endian) is less than p = 2^255 - 19, and which decodes to a curve
/// point per RFC 8032 section 5.1.3 (which also fails when x is 0 and the
/// sign bit is set).
pub fn is_canonical_point(encoding: &[u8]) -> bool {
    let Ok(bytes) = <[u8; 32]>::try_from(encoding) else {
        return false;
    };
    let mut y = bytes;
    y[31] &= 0x7F;
    // y < p, compared as little-endian integers (most significant byte last).
    if !less_than_le(&y, &ED25519_P) {
        return false;
    }
    // Curve membership: x^2 = (y^2 - 1) / (d y^2 + 1) must have a root.
    let Some(point) = CompressedEdwardsY(bytes).decompress() else {
        return false;
    };
    // With y < p, re-encoding the point differs from the input exactly when
    // x = 0 and the sign bit is set (x = -0 has no distinct encoding), which
    // RFC 8032 section 5.1.3 rejects.
    point.compress().to_bytes() == bytes
}

/// True when `encoding` matches the small-order table of PEL 4.6: its first
/// 31 bytes equal those of an entry and its last byte, with the high bit
/// cleared, equals that entry's last byte (so each entry stands for two
/// encodings).
pub fn is_small_order(encoding: &[u8]) -> bool {
    if encoding.len() != 32 {
        return false;
    }
    SMALL_ORDER_ENCODINGS
        .iter()
        .any(|entry| entry[..31] == encoding[..31] && entry[31] == encoding[31] & 0x7F)
}

/// `a < b` for 32-byte little-endian integers.
fn less_than_le(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// True when the 32-byte little-endian `s` is less than the group order L.
pub fn is_canonical_scalar(s: &[u8]) -> bool {
    match <[u8; 32]>::try_from(s) {
        Ok(s) => less_than_le(&s, &ED25519_L),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Verification and signing primitives
// ---------------------------------------------------------------------------

/// Verify a pure Ed25519 signature per PEL 4.6; never panics.
///
/// In order: `public_key` must be 32 bytes, a canonical point encoding and
/// not small-order; `signature` must be 64 bytes with `S` (its last 32
/// bytes, little-endian) less than L; `R` (its first 32 bytes) must be a
/// canonical point encoding and not small-order. Then the cofactorless
/// check: with `k = SHA-512(R || A || M) mod L`, the encoding of
/// `[S]B - [k]A` must equal `R` byte for byte.
pub fn verify_ed25519(public_key: &[u8], signature: &[u8], message: &[u8]) -> bool {
    if public_key.len() != KEY_BYTES || signature.len() != SIGNATURE_BYTES {
        return false;
    }
    if !is_canonical_point(public_key) || is_small_order(public_key) {
        return false;
    }
    let (r_bytes, s_bytes) = signature.split_at(32);
    if !is_canonical_scalar(s_bytes) {
        return false;
    }
    if !is_canonical_point(r_bytes) || is_small_order(r_bytes) {
        return false;
    }
    cofactorless_equation_holds(public_key, signature, message)
}

/// The bare cofactorless equation `encode([S]B - [k]A) == R`, with only the
/// checks needed to evaluate it (lengths, `A` decodes, `S < L`). It skips
/// the canonical-encoding and small-order checks of PEL 4.6 and is public
/// only so tests can show what those checks reject; use [`verify_ed25519`].
pub fn cofactorless_equation_holds(public_key: &[u8], signature: &[u8], message: &[u8]) -> bool {
    let (Ok(a_bytes), Ok(sig)) = (
        <[u8; 32]>::try_from(public_key),
        <[u8; 64]>::try_from(signature),
    ) else {
        return false;
    };
    let Some(a_point) = CompressedEdwardsY(a_bytes).decompress() else {
        return false;
    };
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..]);
    let s: Option<Scalar> = Scalar::from_canonical_bytes(s_bytes).into();
    let Some(s) = s else {
        return false;
    };
    let mut hasher = Sha512::new();
    hasher.update(r_bytes);
    hasher.update(a_bytes);
    hasher.update(message);
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&hasher.finalize());
    let k = Scalar::from_bytes_mod_order_wide(&wide);
    // [k](-A) + [S]B = [S]B - [k]A
    let check = EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &(-a_point), &s);
    check.compress().to_bytes() == r_bytes
}

fn decode_seed(private_key_b64url: &str) -> Result<SigningKey, PelError> {
    let seed = b64url_decode(private_key_b64url, Some(KEY_BYTES)).map_err(|e| {
        PelError::new(
            ErrorCode::InvalidArgument,
            format!("seed is not strict base64url of 32 bytes: {e}"),
        )
    })?;
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&seed);
    Ok(SigningKey::from_bytes(&bytes))
}

/// Sign `message` with a 32-byte seed given as unpadded base64url (pure
/// Ed25519, RFC 8032 section 5.1.6). Fails with `invalid_argument` when the
/// seed is not strict base64url of 32 bytes.
pub fn sign_ed25519(private_key_b64url: &str, message: &[u8]) -> Result<[u8; 64], PelError> {
    Ok(decode_seed(private_key_b64url)?.sign(message).to_bytes())
}

/// The unpadded base64url public key of a base64url seed.
pub fn derive_public_key(private_key_b64url: &str) -> Result<String, PelError> {
    Ok(b64url_encode(
        decode_seed(private_key_b64url)?.verifying_key().as_bytes(),
    ))
}

/// The legacy (v0.1) key identifier of a base64url public key (PEL 4.2,
/// note): `"ed25519:"` plus 16 characters, the first 24 characters of
/// [`key_id_for`]. Use it only to match registry rows written by a v0.1
/// SDK against public keys; a v0.2 verifier never matches a legacy
/// identifier. Fails like [`key_id_for`].
pub fn legacy_key_id(public_key_b64url: &str) -> Result<String, PelError> {
    Ok(key_id_for(public_key_b64url)?.chars().take(24).collect())
}

/// The key identifier (PEL 4.2) of a base64url public key; fails with
/// `invalid_argument` unless it is strict base64url of 32 bytes.
pub fn key_id_for(public_key_b64url: &str) -> Result<String, PelError> {
    let raw = b64url_decode(public_key_b64url, Some(KEY_BYTES)).map_err(|e| {
        PelError::new(
            ErrorCode::InvalidArgument,
            format!("public key is not strict base64url of 32 bytes: {e}"),
        )
    })?;
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&raw);
    Ok(pel::key_id(&bytes))
}

// ---------------------------------------------------------------------------
// Timestamps (CPL 3.1)
// ---------------------------------------------------------------------------

/// True when `text` is a CPL 3.1 timestamp: `YYYY-MM-DDTHH:MM:SS.mmmZ`, a
/// valid calendar date (year 0001 to 9999, leap years per the Gregorian
/// calendar) and time with seconds 00 to 59.
pub fn is_valid_timestamp(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 24 {
        return false;
    }
    let shape = b"dddd-dd-ddTdd:dd:dd.dddZ";
    for (c, s) in b.iter().zip(shape.iter()) {
        let ok = if *s == b'd' {
            c.is_ascii_digit()
        } else {
            c == s
        };
        if !ok {
            return false;
        }
    }
    let num = |from: usize, to: usize| -> u32 {
        b[from..to]
            .iter()
            .fold(0, |acc, d| acc * 10 + u32::from(d - b'0'))
    };
    let (year, month, day) = (num(0, 4), num(5, 7), num(8, 10));
    let (hour, minute, second) = (num(11, 13), num(14, 16), num(17, 19));
    if year < 1 || !(1..=12).contains(&month) {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    (1..=days).contains(&day) && hour <= 23 && minute <= 59 && second <= 59
}

/// The current UTC time as a CPL 3.1 timestamp (millisecond precision).
pub fn utc_now_timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let millis = now.as_millis();
    let secs = (millis / 1000) as i64;
    let ms = (millis % 1000) as u32;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil-from-days (H. Hinnant), valid for the proleptic Gregorian calendar.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        year,
        month,
        day,
        rem / 3600,
        (rem / 60) % 60,
        rem % 60,
        ms
    )
}

// ---------------------------------------------------------------------------
// Signing input, record signing (PEL 4.3)
// ---------------------------------------------------------------------------

fn signing_integrity(record: &Map) -> Result<Map, PelError> {
    let Some(integrity) = record.get("integrity") else {
        return Err(PelError::at(
            ErrorCode::MissingField,
            "/integrity",
            "record has no integrity block; nothing to sign",
        ));
    };
    let Some(integrity) = integrity.as_object() else {
        return Err(PelError::at(
            ErrorCode::InvalidField,
            "/integrity",
            "integrity must be an object",
        ));
    };
    let Some(signature) = integrity.get("signature") else {
        return Err(PelError::at(
            ErrorCode::MissingField,
            "/integrity/signature",
            "record has no integrity.signature; nothing to sign",
        ));
    };
    let Some(signature) = signature.as_object() else {
        return Err(PelError::at(
            ErrorCode::InvalidField,
            "/integrity/signature",
            "integrity.signature must be an object",
        ));
    };
    let mut stripped_signature = signature.clone();
    stripped_signature.remove("value");
    stripped_signature.remove("timestamp_token");
    let mut stripped = integrity.clone();
    stripped.insert("signature", Value::Object(stripped_signature));
    Ok(stripped)
}

/// The signing input M (PEL 4.3): JCS of the record with exactly
/// `integrity.signature.value` and, when present,
/// `integrity.signature.timestamp_token` removed. Every other member
/// (`algorithm`, `key_id`, `signer_id`, `signed_at`, `record_hash`,
/// `content_hash`, `extensions`, unknown members) is signed.
///
/// Fails with `missing_field` / `invalid_field` (paths `/integrity`,
/// `/integrity/signature`) when there is no signature object to sign, or
/// with the code of [`canonicalize`].
pub fn signing_input(record: &Map) -> Result<Vec<u8>, PelError> {
    let integrity = signing_integrity(record)?;
    let mut stripped = record.clone();
    stripped.insert("integrity", Value::Object(integrity));
    canonicalize(&Value::Object(stripped))
}

/// Sign `record` and return a new signed record (the argument is untouched),
/// following PEL 4.3: any existing `integrity.signature` is dropped,
/// `integrity.record_hash` is set to the record hash (PEL 3.4), the
/// signature object `{algorithm: "ed25519", key_id, signer_id, signed_at}`
/// is added, M is computed and signed, and `value` is set.
///
/// `signed_at` defaults to now. Fails with `invalid_argument` when the seed
/// is not strict base64url of 32 bytes, `signer_id` is empty or `signed_at`
/// is not a CPL 3.1 timestamp; with `missing_field` / `invalid_field` at
/// `/integrity` when the record has no `integrity` object; or with the code
/// of [`canonicalize`].
pub fn sign_record(
    record: &Map,
    private_key_b64url: &str,
    signer_id: &str,
    signed_at: Option<&str>,
) -> Result<Map, PelError> {
    let key = decode_seed(private_key_b64url)?;
    if signer_id.is_empty() {
        return Err(PelError::new(
            ErrorCode::InvalidArgument,
            "signer_id must be a non-empty string",
        ));
    }
    let signed_at = match signed_at {
        Some(s) => s.to_owned(),
        None => utc_now_timestamp(),
    };
    if !is_valid_timestamp(&signed_at) {
        return Err(PelError::new(
            ErrorCode::InvalidArgument,
            format!("signed_at is not a valid CPL 3.1 timestamp: {signed_at:?}"),
        ));
    }
    let Some(integrity) = record.get("integrity") else {
        return Err(PelError::at(
            ErrorCode::MissingField,
            "/integrity",
            "record has no integrity block",
        ));
    };
    let Some(integrity) = integrity.as_object() else {
        return Err(PelError::at(
            ErrorCode::InvalidField,
            "/integrity",
            "integrity must be an object",
        ));
    };

    let mut stripped_integrity = integrity.clone();
    stripped_integrity.remove("signature");
    stripped_integrity.insert("record_hash", Value::String(pel::record_hash(record)?));

    let public_key = key.verifying_key().to_bytes();
    let mut signature = Map::new();
    signature.insert("algorithm", Value::from("ed25519"));
    signature.insert("key_id", Value::String(pel::key_id(&public_key)));
    signature.insert("signer_id", Value::from(signer_id));
    signature.insert("signed_at", Value::String(signed_at));

    let mut signed = record.clone();
    let mut integrity_out = stripped_integrity;
    integrity_out.insert("signature", Value::Object(signature.clone()));
    signed.insert("integrity", Value::Object(integrity_out.clone()));
    let message = signing_input(&signed)?;
    let value = b64url_encode(&key.sign(&message).to_bytes());

    signature.insert("value", Value::String(value));
    integrity_out.insert("signature", Value::Object(signature));
    signed.insert("integrity", Value::Object(integrity_out));
    Ok(signed)
}

// ---------------------------------------------------------------------------
// Verification result and procedure (PEL 5.2 steps 6-13, 5.3)
// ---------------------------------------------------------------------------

/// A `{code, path}` warning of the PEL 5.3 result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warning {
    /// The warning code (for example `unknown_extension`).
    pub code: String,
    /// Its JSON Pointer.
    pub path: String,
}

/// The verification result of PEL 5.3: exactly these seven members.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationResult {
    /// True only when every step passed.
    pub valid: bool,
    /// The failing step's code; `None` when valid.
    pub error_code: Option<ErrorCode>,
    /// The JSON Pointer of the failure; `None` when valid or for
    /// `invalid_key_file`.
    pub error_path: Option<String>,
    /// The recomputed record hash (PEL 3.4), when it can be computed.
    pub record_hash: Option<String>,
    /// True only when step 12 passed.
    pub signed: bool,
    /// `integrity.signature.key_id` whenever it is a string.
    pub key_id: Option<String>,
    /// Warnings of the record-model step (empty here: steps 6 to 13 add none).
    pub warnings: Vec<Warning>,
}

impl VerificationResult {
    fn fail(
        code: ErrorCode,
        path: &str,
        record_hash: Option<String>,
        key_id: Option<String>,
    ) -> Self {
        VerificationResult {
            valid: false,
            error_code: Some(code),
            error_path: Some(path.to_owned()),
            record_hash,
            signed: false,
            key_id,
            warnings: Vec::new(),
        }
    }

    /// The PEL 5.3 object: `valid`, `error_code`, `error_path`,
    /// `record_hash`, `signed`, `key_id`, `warnings`, in that order.
    pub fn to_value(&self) -> Value {
        let opt = |s: &Option<String>| s.clone().map_or(Value::Null, Value::String);
        let mut map = Map::new();
        map.insert("valid", Value::Bool(self.valid));
        map.insert(
            "error_code",
            self.error_code
                .map_or(Value::Null, |c| Value::from(c.as_str())),
        );
        map.insert("error_path", opt(&self.error_path));
        map.insert("record_hash", opt(&self.record_hash));
        map.insert("signed", Value::Bool(self.signed));
        map.insert("key_id", opt(&self.key_id));
        map.insert(
            "warnings",
            Value::Array(
                self.warnings
                    .iter()
                    .map(|w| {
                        let mut m = Map::new();
                        m.insert("code", Value::from(w.code.as_str()));
                        m.insert("path", Value::from(w.path.as_str()));
                        Value::Object(m)
                    })
                    .collect(),
            ),
        );
        Value::Object(map)
    }
}

/// The signing profile `record` declares (CPL 3.14): the value of
/// `extensions["x-hcpl-profile"].signing` when it is a string, else `None`.
pub fn declared_signing(record: &Value) -> Option<&str> {
    record
        .get("extensions")?
        .get("x-hcpl-profile")?
        .get("signing")?
        .as_str()
}

/// Verify the signature of a parsed record (PEL 5.2 steps 6 to 13).
///
/// Step 0 (loading a key file) is [`crate::trust::load_key_file`]; steps 1
/// to 5 (parse, record model, parameters/record/content hashes) belong to
/// record validation. This function runs the signature steps in order,
/// stops at the first failing one, never panics, and yields `valid = false`
/// for anything that does not explicitly pass:
///
/// - a record that is not an object: `invalid_field` at `""`; `integrity`
///   missing: `missing_field`, not an object: `invalid_field` (at
///   `/integrity`); a non-object `signature`: `invalid_field` at
///   `/integrity/signature`;
/// - step 6: no signature (absent or `null`): `profile_not_accepted` at
///   `/extensions/x-hcpl-profile/signing` when the record declares the
///   `chained-only` profile (CPL 3.14) and `require_signature`; else
///   `signature_missing` when `require_signature` or the record declares
///   the `signed` profile; else valid and unsigned;
/// - step 7 `unsupported_algorithm`, step 8 `malformed_signature`, step 9
///   `unknown_key`, step 10 `signer_mismatch`, step 11
///   `key_outside_validity` (inclusive window; a `signed_at` that is not a
///   CPL 3.1 timestamp is outside every window), step 12
///   `signature_invalid` (PEL 4.6);
/// - step 13: valid and signed.
///
/// `record_hash` is reported whenever it can be computed; `key_id` whenever
/// `integrity.signature.key_id` is a string (once the signature is an
/// object). A `timestamp_token` never changes the result (PEL 7.5).
pub fn verify_signature(
    record: &Value,
    trust_store: Option<&dyn KeyLookup>,
    require_signature: bool,
) -> VerificationResult {
    use ErrorCode::*;
    let record_value = record;
    let Some(record) = record.as_object() else {
        return VerificationResult::fail(InvalidField, "", None, None);
    };
    let hash = pel::record_hash(record).ok();

    let Some(integrity) = record.get("integrity") else {
        return VerificationResult::fail(MissingField, "/integrity", hash, None);
    };
    let Some(integrity) = integrity.as_object() else {
        return VerificationResult::fail(InvalidField, "/integrity", hash, None);
    };

    // Step 6: no signature (absent or null).
    let signature = match integrity.get("signature") {
        None | Some(Value::Null) => {
            let declared = declared_signing(record_value);
            if declared == Some("chained-only") && require_signature {
                return VerificationResult::fail(
                    ProfileNotAccepted,
                    "/extensions/x-hcpl-profile/signing",
                    hash,
                    None,
                );
            }
            if require_signature || declared == Some("signed") {
                return VerificationResult::fail(
                    SignatureMissing,
                    "/integrity/signature",
                    hash,
                    None,
                );
            }
            return VerificationResult {
                valid: true,
                error_code: None,
                error_path: None,
                record_hash: hash,
                signed: false,
                key_id: None,
                warnings: Vec::new(),
            };
        }
        Some(Value::Object(signature)) => signature,
        Some(_) => {
            return VerificationResult::fail(InvalidField, "/integrity/signature", hash, None);
        }
    };
    let key_id = signature
        .get("key_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let fail = |code: ErrorCode, path: &str| {
        VerificationResult::fail(code, path, hash.clone(), key_id.clone())
    };

    // Step 7: exactly "ed25519".
    if signature.get("algorithm").and_then(Value::as_str) != Some("ed25519") {
        return fail(UnsupportedAlgorithm, "/integrity/signature/algorithm");
    }

    // Step 8: strict decoding of the value.
    let decoded = match signature.get("value").and_then(Value::as_str) {
        Some(text) => match b64url_decode(text, Some(SIGNATURE_BYTES)) {
            Ok(bytes) => bytes,
            Err(_) => return fail(MalformedSignature, "/integrity/signature/value"),
        },
        None => return fail(MalformedSignature, "/integrity/signature/value"),
    };

    // Step 9: exact key_id lookup.
    let entry: Option<PinnedKey> = match (&key_id, trust_store) {
        (Some(id), Some(store)) => store.get(id),
        _ => None,
    };
    let Some(entry) = entry else {
        return fail(UnknownKey, "/integrity/signature/key_id");
    };

    // Step 10: pinned signer_id.
    if let Some(pinned) = &entry.signer_id {
        if signature.get("signer_id").and_then(Value::as_str) != Some(pinned.as_str()) {
            return fail(SignerMismatch, "/integrity/signature/signer_id");
        }
    }

    // Step 11: inclusive validity window over signed_at.
    if entry.not_before.is_some() || entry.not_after.is_some() {
        let signed_at = signature
            .get("signed_at")
            .and_then(Value::as_str)
            .filter(|s| is_valid_timestamp(s));
        let inside = match signed_at {
            None => false,
            Some(at) => {
                entry.not_before.as_deref().map_or(true, |nb| at >= nb)
                    && entry.not_after.as_deref().map_or(true, |na| at <= na)
            }
        };
        if !inside {
            return fail(KeyOutsideValidity, "/integrity/signature/signed_at");
        }
    }

    // Step 12: the signature itself (PEL 4.6, cofactorless).
    let Ok(message) = signing_input(record) else {
        return fail(SignatureInvalid, "/integrity/signature/value");
    };
    let Ok(public_key) = b64url_decode(&entry.public_key, Some(KEY_BYTES)) else {
        return fail(SignatureInvalid, "/integrity/signature/value");
    };
    if !verify_ed25519(&public_key, &decoded, &message) {
        return fail(SignatureInvalid, "/integrity/signature/value");
    }

    // Step 13.
    VerificationResult {
        valid: true,
        error_code: None,
        error_path: None,
        record_hash: hash,
        signed: true,
        key_id,
        warnings: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn little_endian_comparison() {
        let mut one = [0u8; 32];
        one[0] = 1;
        let mut high = [0u8; 32];
        high[31] = 1;
        assert!(less_than_le(&one, &high));
        assert!(!less_than_le(&high, &one));
        assert!(!less_than_le(&one, &one));
        assert!(!is_canonical_scalar(&ED25519_L));
        let mut l_minus_one = ED25519_L;
        l_minus_one[0] -= 1;
        assert!(is_canonical_scalar(&l_minus_one));
        assert!(!is_canonical_scalar(&[0u8; 31]));
    }

    #[test]
    fn b64url_roundtrip_all_lengths() {
        for n in 0..64usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            let text = b64url_encode(&data);
            assert_eq!(text.len(), (4 * n).div_ceil(3));
            assert_eq!(b64url_decode(&text, Some(n)).unwrap(), data);
        }
    }

    #[test]
    fn prime_and_table_constants() {
        assert_eq!(ED25519_P, SMALL_ORDER_ENCODINGS[5]);
        assert_eq!(SMALL_ORDER_ENCODINGS[1][0], 1);
    }

    #[test]
    fn error_codes_have_spec_strings() {
        assert_eq!(
            ErrorCode::PARSE_CODES.map(ErrorCode::as_str),
            [
                "invalid_json",
                "limit_exceeded",
                "duplicate_key",
                "number_not_finite",
                "integer_out_of_range",
                "lone_surrogate",
            ]
        );
        assert_eq!(
            ErrorCode::KeyOutsideValidity.to_string(),
            "key_outside_validity"
        );
        let e = PelError::at(ErrorCode::InvalidJson, "", "x");
        assert_eq!(e.to_string(), "invalid_json at \"\": x");
    }
}
