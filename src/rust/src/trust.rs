//! Pinned-key trust (PEL 5.1, decision D4).
//!
//! Trust comes only from a key file supplied by the verifier: a JSON array
//! of entries, each pinning one Ed25519 public key addressed by its
//! `key_id` and optionally bound to a `signer_id` and an inclusive validity
//! window. Keys carried inside records or bundles never confer trust.

use std::collections::HashMap;
use std::fmt;

use crate::error::{ErrorCode, PelError};
use crate::pel::{self, parse_strict};
use crate::signing::{b64url_decode, is_canonical_point, is_small_order, is_valid_timestamp};
use crate::value::Value;

/// The members a key file entry may carry (PEL 5.1).
const KEY_FILE_FIELDS: [&str; 6] = [
    "key_id",
    "algorithm",
    "public_key",
    "signer_id",
    "not_before",
    "not_after",
];

/// A pinned Ed25519 public key (PEL 5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedKey {
    /// `"ed25519:"` + base64url(SHA-256(public key)), 51 characters (PEL 4.2).
    pub key_id: String,
    /// Unpadded base64url of the raw 32-byte public key.
    pub public_key: String,
    /// The only `signer_id` this key may sign as, when present.
    pub signer_id: Option<String>,
    /// Earliest valid `signed_at` (CPL 3.1 timestamp, inclusive).
    pub not_before: Option<String>,
    /// Latest valid `signed_at` (CPL 3.1 timestamp, inclusive).
    pub not_after: Option<String>,
}

impl PinnedKey {
    /// A pinned key with no signer binding and no validity window.
    pub fn new(key_id: impl Into<String>, public_key: impl Into<String>) -> Self {
        PinnedKey {
            key_id: key_id.into(),
            public_key: public_key.into(),
            signer_id: None,
            not_before: None,
            not_after: None,
        }
    }
}

/// Exact `key_id` lookup of pinned keys (PEL 5.2 step 9), as used by
/// [`crate::signing::verify_signature`]. The entry's `signer_id` and
/// validity window then apply (steps 10 and 11).
pub trait KeyLookup {
    /// The pinned key for `key_id`, or `None`.
    fn get(&self, key_id: &str) -> Option<PinnedKey>;
}

/// A key-id to public-key resolver (the Python SDK's `KeyResolver`).
pub trait KeyResolver {
    /// The base64url public key for `key_id`, or `None` when the key is
    /// unknown or, when `at` (a CPL 3.1 timestamp) is given, outside its
    /// validity window.
    fn resolve(&self, key_id: &str, at: Option<&str>) -> Option<String>;
}

/// Adapts any [`KeyResolver`] to [`KeyLookup`] exactly as the Python and
/// TypeScript SDKs do: `resolve(key_id)` is called without a reference time
/// and a result becomes a pinned key with no `signer_id` and no window (so
/// a resolver enforces its own windows by returning `None`, which verifies
/// as `unknown_key`).
pub struct ResolverLookup<'a, R: KeyResolver + ?Sized>(pub &'a R);

impl<R: KeyResolver + ?Sized> KeyLookup for ResolverLookup<'_, R> {
    fn get(&self, key_id: &str) -> Option<PinnedKey> {
        self.0
            .resolve(key_id, None)
            .map(|public_key| PinnedKey::new(key_id, public_key))
    }
}

/// Why a key file (or a pinned key) was rejected; every cause is the code
/// `invalid_key_file` (PEL 5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFileCause {
    /// The file fails PEL 2.2 (the parse code is carried).
    Parse(ErrorCode),
    /// The document is not an array.
    NotArray,
    /// An entry is not an object.
    EntryNotObject,
    /// An entry has a member other than the six of PEL 5.1.
    UnknownMember,
    /// A required member (`key_id`, `algorithm`, `public_key`) is missing or null.
    MissingMember,
    /// A member has the wrong type or format.
    InvalidMember,
    /// `algorithm` is not `"ed25519"`.
    UnsupportedAlgorithm,
    /// `public_key` fails strict base64url decoding or is not 32 bytes.
    PublicKeyEncoding,
    /// `public_key` is not a canonical point encoding (PEL 4.6).
    PublicKeyNotCanonical,
    /// `public_key` matches the small-order table (PEL 4.6).
    PublicKeySmallOrder,
    /// `key_id` differs from the value derived from `public_key` (PEL 4.2).
    KeyIdMismatch,
    /// Two entries have the same `key_id`.
    DuplicateKeyId,
    /// `not_before` is later than `not_after`.
    InvalidWindow,
}

/// A rejected key file: always `invalid_key_file`, with its cause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyFileError {
    /// Which rule of PEL 5.1 failed.
    pub cause: KeyFileCause,
    /// A human-readable description.
    pub message: String,
}

impl KeyFileError {
    fn new(cause: KeyFileCause, message: impl Into<String>) -> Self {
        KeyFileError {
            cause,
            message: message.into(),
        }
    }

    /// Always [`ErrorCode::InvalidKeyFile`].
    pub fn code(&self) -> ErrorCode {
        ErrorCode::InvalidKeyFile
    }
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid_key_file: {}", self.message)
    }
}

impl std::error::Error for KeyFileError {}

impl From<KeyFileError> for PelError {
    fn from(e: KeyFileError) -> Self {
        PelError::new(ErrorCode::InvalidKeyFile, e.message)
    }
}

/// In-memory store of pinned keys, by `key_id` (insertion order kept).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustStore {
    keys: Vec<PinnedKey>,
    index: HashMap<String, usize>,
}

impl TrustStore {
    /// An empty store (trusts nothing).
    pub fn new() -> Self {
        TrustStore::default()
    }

    /// Number of pinned keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// True when nothing is pinned.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// True when `key_id` is pinned (windows ignored).
    pub fn contains(&self, key_id: &str) -> bool {
        self.index.contains_key(key_id)
    }

    /// The pinned keys in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &PinnedKey> {
        self.keys.iter()
    }

    /// The pinned keys whose legacy (v0.1) key identifier is
    /// `legacy_key_id` (PEL 4.2, note), sorted by `key_id`.
    ///
    /// A legacy identifier keeps 96 bits of the key digest, so more than one
    /// match is possible in principle; callers treat any count other than
    /// one as unresolved. The v0.2 `key_id` of a match is its `key_id`.
    pub fn find_legacy(&self, legacy_key_id: &str) -> Vec<&PinnedKey> {
        // Every pinned key_id is derived from its public key (`add`), so
        // its first 24 characters are the legacy identifier.
        let mut matches: Vec<&PinnedKey> = self
            .keys
            .iter()
            .filter(|key| key.key_id.get(..24) == Some(legacy_key_id))
            .collect();
        matches.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        matches
    }

    /// Pin a key. Fails (cause in the error) when the public key is not
    /// strict base64url of 32 bytes, not a canonical point encoding, or
    /// small-order; when `key_id` differs from the derived one; when a
    /// window bound is not a CPL 3.1 timestamp or `not_before` is later
    /// than `not_after`; when `signer_id` is empty; or when `key_id` is
    /// already pinned.
    pub fn add(&mut self, key: PinnedKey) -> Result<(), KeyFileError> {
        let raw = validate_public_key(&key.public_key)?;
        let derived = pel::key_id(&raw);
        if key.key_id != derived {
            return Err(KeyFileError::new(
                KeyFileCause::KeyIdMismatch,
                format!(
                    "key_id {:?} does not match the derived key_id {:?}",
                    key.key_id, derived
                ),
            ));
        }
        if key.signer_id.as_deref() == Some("") {
            return Err(KeyFileError::new(
                KeyFileCause::InvalidMember,
                "signer_id must be a non-empty string",
            ));
        }
        for bound in [&key.not_before, &key.not_after].into_iter().flatten() {
            if !is_valid_timestamp(bound) {
                return Err(KeyFileError::new(
                    KeyFileCause::InvalidMember,
                    format!("{bound:?} is not a CPL 3.1 timestamp"),
                ));
            }
        }
        if let (Some(nb), Some(na)) = (&key.not_before, &key.not_after) {
            if nb > na {
                return Err(KeyFileError::new(
                    KeyFileCause::InvalidWindow,
                    "not_before is later than not_after",
                ));
            }
        }
        if self.index.contains_key(&key.key_id) {
            return Err(KeyFileError::new(
                KeyFileCause::DuplicateKeyId,
                format!("key_id {:?} is already pinned", key.key_id),
            ));
        }
        self.index.insert(key.key_id.clone(), self.keys.len());
        self.keys.push(key);
        Ok(())
    }

    /// The pinned key for `key_id` by exact match, windows ignored (PEL 5.2
    /// step 9; the window is step 11).
    pub fn get(&self, key_id: &str) -> Option<&PinnedKey> {
        self.index.get(key_id).map(|&i| &self.keys[i])
    }

    /// Unpin `key_id` (revocation in v0.2 is removal); returns the key.
    pub fn remove(&mut self, key_id: &str) -> Option<PinnedKey> {
        let i = self.index.remove(key_id)?;
        let key = self.keys.remove(i);
        for slot in self.index.values_mut() {
            if *slot > i {
                *slot -= 1;
            }
        }
        Some(key)
    }

    /// The base64url public key for `key_id`, or `None`. When `at` is given
    /// the key resolves only while `not_before <= at <= not_after` (missing
    /// bounds are unbounded, both bounds inclusive). Fails with
    /// `invalid_argument` when `at` is not a CPL 3.1 timestamp.
    pub fn resolve(&self, key_id: &str, at: Option<&str>) -> Result<Option<&str>, PelError> {
        if let Some(at) = at {
            if !is_valid_timestamp(at) {
                return Err(PelError::new(
                    ErrorCode::InvalidArgument,
                    format!("at is not a CPL 3.1 timestamp: {at:?}"),
                ));
            }
        }
        let Some(key) = self.get(key_id) else {
            return Ok(None);
        };
        if let Some(at) = at {
            if key.not_before.as_deref().is_some_and(|nb| at < nb)
                || key.not_after.as_deref().is_some_and(|na| at > na)
            {
                return Ok(None);
            }
        }
        Ok(Some(&key.public_key))
    }
}

impl KeyLookup for TrustStore {
    fn get(&self, key_id: &str) -> Option<PinnedKey> {
        TrustStore::get(self, key_id).cloned()
    }
}

impl KeyResolver for TrustStore {
    /// As [`TrustStore::resolve`]; an `at` that is not a CPL 3.1 timestamp
    /// resolves nothing.
    fn resolve(&self, key_id: &str, at: Option<&str>) -> Option<String> {
        TrustStore::resolve(self, key_id, at)
            .ok()
            .flatten()
            .map(str::to_owned)
    }
}

/// Strictly decode a public key (PEL 4.4) and enforce the PEL 4.6 point rules.
fn validate_public_key(public_key: &str) -> Result<[u8; 32], KeyFileError> {
    let raw = b64url_decode(public_key, Some(32)).map_err(|e| {
        KeyFileError::new(
            KeyFileCause::PublicKeyEncoding,
            format!("public_key fails strict decoding: {e}"),
        )
    })?;
    if !is_canonical_point(&raw) {
        return Err(KeyFileError::new(
            KeyFileCause::PublicKeyNotCanonical,
            "public_key is not a canonical Ed25519 point encoding",
        ));
    }
    if is_small_order(&raw) {
        return Err(KeyFileError::new(
            KeyFileCause::PublicKeySmallOrder,
            "public_key matches the small-order table of PEL 4.6",
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn optional_timestamp(
    entry: &crate::value::Map,
    field: &str,
) -> Result<Option<String>, KeyFileError> {
    match entry.get(field) {
        None => Ok(None),
        Some(Value::String(s)) if is_valid_timestamp(s) => Ok(Some(s.clone())),
        Some(_) => Err(KeyFileError::new(
            KeyFileCause::InvalidMember,
            format!("key file member {field:?} must be a CPL 3.1 timestamp"),
        )),
    }
}

/// Validate one key file entry (PEL 5.1), in the order of the reference SDK.
fn entry_to_pinned_key(entry: &Value) -> Result<PinnedKey, KeyFileError> {
    let Some(entry) = entry.as_object() else {
        return Err(KeyFileError::new(
            KeyFileCause::EntryNotObject,
            "key file entry must be an object",
        ));
    };
    let mut unknown: Vec<&String> = entry
        .keys()
        .filter(|k| !KEY_FILE_FIELDS.contains(&k.as_str()))
        .collect();
    if !unknown.is_empty() {
        unknown.sort();
        return Err(KeyFileError::new(
            KeyFileCause::UnknownMember,
            format!("key file entry has unknown members: {unknown:?}"),
        ));
    }
    for field in ["key_id", "algorithm", "public_key"] {
        if entry.get(field).map_or(true, Value::is_null) {
            return Err(KeyFileError::new(
                KeyFileCause::MissingMember,
                format!("key file entry lacks required member {field:?}"),
            ));
        }
    }
    let key_id = match entry.get("key_id") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => {
            return Err(KeyFileError::new(
                KeyFileCause::InvalidMember,
                "key file member \"key_id\" must be a non-empty string",
            ))
        }
    };
    if entry.get("algorithm").and_then(Value::as_str) != Some("ed25519") {
        return Err(KeyFileError::new(
            KeyFileCause::UnsupportedAlgorithm,
            "algorithm must be \"ed25519\"",
        ));
    }
    let public_key = match entry.get("public_key") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => {
            return Err(KeyFileError::new(
                KeyFileCause::InvalidMember,
                "key file member \"public_key\" must be a non-empty string",
            ))
        }
    };
    // A present signer_id must be a non-empty string; null is a wrong type,
    // not an abbreviation for "absent" (PEL 5.1).
    let signer_id = match entry.get("signer_id") {
        None => None,
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(_) => {
            return Err(KeyFileError::new(
                KeyFileCause::InvalidMember,
                "key file member \"signer_id\" must be a non-empty string",
            ))
        }
    };
    let not_before = optional_timestamp(entry, "not_before")?;
    let not_after = optional_timestamp(entry, "not_after")?;
    if let (Some(nb), Some(na)) = (&not_before, &not_after) {
        if nb > na {
            return Err(KeyFileError::new(
                KeyFileCause::InvalidWindow,
                "not_before is later than not_after",
            ));
        }
    }
    let raw = validate_public_key(&public_key)?;
    let derived = pel::key_id(&raw);
    if key_id != derived {
        return Err(KeyFileError::new(
            KeyFileCause::KeyIdMismatch,
            format!("key_id {key_id:?} does not match the derived key_id {derived:?}"),
        ));
    }
    Ok(PinnedKey {
        key_id,
        public_key,
        signer_id,
        not_before,
        not_after,
    })
}

/// Load a verifier-supplied key file (PEL 5.1).
///
/// The document is parsed per PEL 2.2 ([`parse_strict`]) and must be an
/// array of objects with exactly the members `key_id`, `algorithm`,
/// `public_key` and the optional `signer_id`, `not_before`, `not_after`.
/// Any failure is `invalid_key_file` ([`KeyFileError::code`]) with its
/// [`KeyFileCause`]. An empty array is valid and trusts nothing.
pub fn load_key_file(data: impl AsRef<[u8]>) -> Result<TrustStore, KeyFileError> {
    let document = parse_strict(data)
        .map_err(|e| KeyFileError::new(KeyFileCause::Parse(e.code), e.message))?;
    let Some(entries) = document.as_array() else {
        return Err(KeyFileError::new(
            KeyFileCause::NotArray,
            "key file must be a JSON array of entries",
        ));
    };
    let pinned = entries
        .iter()
        .map(entry_to_pinned_key)
        .collect::<Result<Vec<_>, _>>()?;
    let mut store = TrustStore::new();
    for key in pinned {
        if store.contains(&key.key_id) {
            return Err(KeyFileError::new(
                KeyFileCause::DuplicateKeyId,
                format!("key file has duplicate key_id {:?}", key.key_id),
            ));
        }
        store.add(key)?;
    }
    Ok(store)
}
