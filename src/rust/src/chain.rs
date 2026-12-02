//! Chain collection and bundle verification (CPL sections 4 and 5).
//!
//! The producer side of CPL 5.3: [`collect`] follows the `cpl_record`
//! `input_refs` of a terminal record through a [`RecordStore`] (the
//! in-memory [`MemoryRecordStore`] or the one-file-per-record
//! [`DirectoryRecordStore`]) and returns the bundle of CPL 5.1, its records
//! in Kahn order from the roots, ties broken by ascending `record_id`, the
//! given terminal record last. The verifier side of CPL 5.4:
//! [`verify_bundle`] and [`verify_bundle_value`] load the verifier's trust
//! (step 0), apply the bundle size and strict-parse rules (PEL 2.2, 2.5),
//! check the bundle shape of CPL 5.1, and run the chain verification
//! algorithm of CPL 4.5 with the report shape of CPL 4.6 ([`ChainReport`]).
//!
//! All hashing and canonicalization come from [`crate::pel`]; trust loading
//! from [`crate::trust`] (via [`crate::validator::resolve_trust`]); every
//! per-record check from [`crate::validator::verify`]. This module hashes
//! nothing itself. Every walk over records is iterative (explicit stacks
//! and a heap), so a chain of 100000 records neither recurses nor does
//! quadratic work.
//!
//! [`verify_bundle`] and [`verify_bundle_value`] never panic for a bundle,
//! a trust argument, an artifact or a valid limit set: every input yields a
//! [`ChainReport`], a panic (which no input should cause) becoming the
//! fail-closed `invalid_bundle` at `""`. The only caller errors are a
//! malformed [`Limits`] override ([`LimitsError`], a caller error raised
//! before anything else, as CPL 4.4 mandates).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{self, Write};
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;

use crate::error::{ErrorCode, PelError};
use crate::export_inventory::{evaluate_inventory, ExportInventoryReport, InventoryResult};
use crate::pel::{self, MaxDepth};
use crate::signing::declared_signing;
use crate::trust::{load_key_file, KeyLookup};
use crate::types::is_extension_name;
use crate::validator::{
    document_order, is_sha256_hash, pointer, resolve_trust, verify, Trust, ValidationReport,
};
use crate::value::{Map, Value};

/// The bundle format version (CPL 5.1).
pub const BUNDLE_VERSION: &str = "0.2";

/// The five limit names of CPL 4.4, in table order.
pub const LIMIT_NAMES: [&str; 5] = [
    "max_bundle_bytes",
    "max_records",
    "max_record_bytes",
    "max_input_refs",
    "max_nesting_depth",
];

/// The signing profiles of CPL 3.14 a chain verifier can accept (CPL 4.5).
pub const SIGNING_PROFILES: [&str; 2] = ["signed", "chained-only"];

/// An accepted-profiles name that is not in [`SIGNING_PROFILES`] (a caller
/// error, like [`LimitsError`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileError(pub String);

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown signing profile {:?}", self.0)
    }
}

impl std::error::Error for ProfileError {}

/// The signing profiles a chain verifier accepts besides `signed`
/// (CPL 3.14, 4.5). The default accepts `signed` only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcceptedProfiles {
    chained_only: bool,
}

impl AcceptedProfiles {
    /// The profiles named in `names`, each from [`SIGNING_PROFILES`];
    /// `signed` is always accepted. An unknown name is a [`ProfileError`].
    pub fn from_names(names: &[&str]) -> Result<Self, ProfileError> {
        let mut out = AcceptedProfiles::default();
        for name in names {
            match *name {
                "signed" => {}
                "chained-only" => out.chained_only = true,
                other => return Err(ProfileError(other.to_owned())),
            }
        }
        Ok(out)
    }

    /// True when unsigned records that declare `chained-only` are accepted.
    pub fn accepts_chained_only(&self) -> bool {
        self.chained_only
    }
}

/// The bundle members of CPL 5.1.
const BUNDLE_MEMBERS: [&str; 4] = ["bundle_version", "subject", "records", "keys"];
const SUBJECT_MEMBERS: [&str; 2] = ["name", "content_hash"];

/// A [`Limits`] override that is not the five names of CPL 4.4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LimitsError {
    /// The override is not a mapping (`null` is the absence of an override
    /// and yields the defaults; a `Value` outside that and null is not an
    /// override at all).
    NotAnObject,
    /// A member name other than the five of CPL 4.4.
    UnknownLimit(String),
    /// A value that is not a positive int (the override form has no bools
    /// and no floats: a `Value::Int` of at least 1, else this).
    NotPositive(String),
    /// A `max_nesting_depth` above 256 (CPL 4.4): it may be lowered, never
    /// raised.
    DepthAboveMaximum(u64),
}

impl fmt::Display for LimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LimitsError::NotAnObject => {
                f.write_str("limits must be a mapping of limit names to positive ints")
            }
            LimitsError::UnknownLimit(name) => write!(f, "unknown limit {name:?}"),
            LimitsError::NotPositive(name) => {
                write!(f, "limit {name:?} must be a positive int in 1 to 2^53-1")
            }
            LimitsError::DepthAboveMaximum(value) => write!(
                f,
                "max_nesting_depth may not exceed {} (CPL 4.4), got {value}",
                pel::MAX_NESTING_DEPTH
            ),
        }
    }
}

impl std::error::Error for LimitsError {}

/// The limits of CPL 4.4, a value in which invalid limits cannot exist.
///
/// Every value is a positive int in 1 to 2^53-1, `max_nesting_depth` at most
/// 256.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    bundle_bytes: u64,
    records: u64,
    record_bytes: u64,
    input_refs: u64,
    nesting_depth: u64,
}

impl Default for Limits {
    /// The default limits of CPL 4.4.
    fn default() -> Self {
        Limits {
            bundle_bytes: 268_435_456,
            records: 100_000,
            record_bytes: 1_048_576,
            input_refs: 1024,
            nesting_depth: 256,
        }
    }
}

impl Limits {
    const MAX_POSITIVE: u64 = 9_007_199_254_740_991;

    fn depth_check(depth: u64) -> Result<(), LimitsError> {
        if depth > pel::MAX_NESTING_DEPTH as u64 {
            return Err(LimitsError::DepthAboveMaximum(depth));
        }
        Ok(())
    }

    /// `self` with the limit `name` set to `value`; `value` must be in 1 to
    /// 2^53-1 and `max_nesting_depth` at most 256 (CPL 4.4).
    pub fn with(self, name: &str, value: u64) -> Result<Limits, LimitsError> {
        let known = LIMIT_NAMES.contains(&name);
        if !known {
            return Err(LimitsError::UnknownLimit(name.to_owned()));
        }
        if value == 0 || value > Self::MAX_POSITIVE {
            return Err(LimitsError::NotPositive(name.to_owned()));
        }
        if name == "max_nesting_depth" {
            Self::depth_check(value)?;
        }
        let mut out = self;
        match name {
            "max_bundle_bytes" => out.bundle_bytes = value,
            "max_records" => out.records = value,
            "max_record_bytes" => out.record_bytes = value,
            "max_input_refs" => out.input_refs = value,
            _ => out.nesting_depth = value,
        }
        Ok(out)
    }

    /// The limits of a parsed override: `Value::Null` yields the defaults,
    /// a non-object is [`LimitsError::NotAnObject`], and each member must be
    /// one of the five names with a `Value::Int` value of at least 1 (any
    /// other value, including a bool or a float, is
    /// [`LimitsError::NotPositive`]); a `max_nesting_depth` above 256 is
    /// [`LimitsError::DepthAboveMaximum`].
    pub fn from_value(overrides: &Value) -> Result<Limits, LimitsError> {
        match overrides {
            Value::Null => Ok(Limits::default()),
            Value::Object(map) => {
                let mut out = Limits::default();
                for (name, value) in map.iter() {
                    let positive = match value {
                        Value::Int(i) if *i >= 1 => *i as u64,
                        _ => return Err(LimitsError::NotPositive(name.clone())),
                    };
                    out = out.with(name, positive)?;
                }
                Ok(out)
            }
            _ => Err(LimitsError::NotAnObject),
        }
    }

    /// The value of the limit `name`, if it is one of the five.
    pub fn get(&self, name: &str) -> Option<u64> {
        match name {
            "max_bundle_bytes" => Some(self.bundle_bytes),
            "max_records" => Some(self.records),
            "max_record_bytes" => Some(self.record_bytes),
            "max_input_refs" => Some(self.input_refs),
            "max_nesting_depth" => Some(self.nesting_depth),
            _ => None,
        }
    }

    /// `max_bundle_bytes` (CPL 4.4).
    pub fn max_bundle_bytes(&self) -> u64 {
        self.bundle_bytes
    }

    /// `max_records` (CPL 4.4).
    pub fn max_records(&self) -> u64 {
        self.records
    }

    /// `max_record_bytes` (CPL 4.4).
    pub fn max_record_bytes(&self) -> u64 {
        self.record_bytes
    }

    /// `max_input_refs` (CPL 4.4).
    pub fn max_input_refs(&self) -> u64 {
        self.input_refs
    }

    /// `max_nesting_depth` (CPL 4.4, at most 256).
    pub fn max_nesting_depth(&self) -> u64 {
        self.nesting_depth
    }

    /// The five limits as the CPL 4.4 object, in table order.
    pub fn to_value(&self) -> Value {
        let mut map = Map::new();
        map.insert(
            "max_bundle_bytes",
            Value::from(i64::try_from(self.bundle_bytes).unwrap_or(i64::MAX)),
        );
        map.insert(
            "max_records",
            Value::from(i64::try_from(self.records).unwrap_or(i64::MAX)),
        );
        map.insert(
            "max_record_bytes",
            Value::from(i64::try_from(self.record_bytes).unwrap_or(i64::MAX)),
        );
        map.insert(
            "max_input_refs",
            Value::from(i64::try_from(self.input_refs).unwrap_or(i64::MAX)),
        );
        map.insert(
            "max_nesting_depth",
            Value::from(i64::try_from(self.nesting_depth).unwrap_or(i64::MAX)),
        );
        Value::Object(map)
    }
}

/// One bundle record and its PEL 5.3 result, in the order of `records`
/// (CPL 4.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordEntry {
    /// The record's `record_id`, when it is a string.
    pub record_id: Option<String>,
    /// True when the record is a retroactive record (CPL 4.3).
    pub retroactive: bool,
    /// The record's verification (PEL 5.3), with `require_signature` set and
    /// no content.
    pub result: ValidationReport,
}

impl RecordEntry {
    /// The CPL 4.6 entry: `record_id` (null when not a string),
    /// `retroactive`, then the seven PEL 5.3 members of [`Self::result`].
    pub fn to_value(&self) -> Value {
        let mut map = Map::new();
        map.insert(
            "record_id",
            self.record_id.clone().map_or(Value::Null, Value::String),
        );
        map.insert("retroactive", Value::Bool(self.retroactive));
        let report = self.result.to_value();
        if let Value::Object(report) = &report {
            for (key, value) in report.iter() {
                map.insert(key.clone(), value.clone());
            }
        }
        Value::Object(map)
    }
}

/// The verification report (CPL 4.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainReport {
    /// True only when every step of the verification passed.
    pub valid: bool,
    /// The failing step's code, or `None` when valid.
    pub error_code: Option<ErrorCode>,
    /// The RFC 6901 JSON Pointer into the bundle, or `None` when valid or
    /// when the code is `invalid_key_file`.
    pub error_path: Option<String>,
    /// One entry per bundle record in order, when the chain verification
    /// reached its step 2; otherwise empty.
    pub records: Vec<RecordEntry>,
    /// The `record_id`s of the retroactive records in list order, when step 2
    /// was reached; otherwise empty.
    pub retroactive_records: Vec<String>,
    /// True only when artifact bytes were supplied and the artifact step
    /// (4.5 step 10) was reached (also when it fails).
    pub artifact_checked: bool,
    /// The limits actually applied.
    pub limits: Limits,
}

impl ChainReport {
    /// The CPL 4.6 object: exactly the seven members, in order.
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
        map.insert(
            "records",
            Value::Array(self.records.iter().map(RecordEntry::to_value).collect()),
        );
        map.insert(
            "retroactive_records",
            Value::Array(
                self.retroactive_records
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
        map.insert("artifact_checked", Value::Bool(self.artifact_checked));
        map.insert("limits", self.limits.to_value());
        Value::Object(map)
    }

    /// The RFC 8785 canonical JSON of [`Self::to_value`].
    pub fn to_canonical_json(&self) -> String {
        pel::canonicalize(&self.to_value())
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_default()
    }
}

fn report(
    valid: bool,
    error_code: Option<ErrorCode>,
    error_path: Option<String>,
    limits: Limits,
) -> ChainReport {
    ChainReport {
        valid,
        error_code,
        error_path,
        records: Vec::new(),
        retroactive_records: Vec::new(),
        artifact_checked: false,
        limits,
    }
}

/// An external input reference whose referenced bytes were not compared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UncheckedInput {
    /// The record that holds this reference.
    pub record_id: String,
    /// The zero-based index in the record's input_refs array.
    pub input_index: usize,
    /// The input reference type.
    pub ref_type: String,
    /// The input reference identifier.
    pub ref_id: String,
}

/// Optional SDK coverage alongside the normative CPL 4.6 report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleCoverageReport {
    /// The normative verification result.
    pub report: ChainReport,
    /// External inputs in record and input order on success, or None on failure.
    pub unchecked_inputs: Option<Vec<UncheckedInput>>,
}

/// Require a string field in a signed extension of every record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleScopePolicy<'a> {
    scope: Option<(&'a str, &'a str, &'a str)>,
    signer_id: Option<&'a str>,
}

impl<'a> BundleScopePolicy<'a> {
    /// Validate the extension, expected value, field, and optional signer.
    pub fn new(
        extension: &'a str,
        field: &'a str,
        expected_value: &'a str,
        signer_id: Option<&'a str>,
    ) -> Result<Self, &'static str> {
        if !is_extension_name(extension)
            || field.is_empty()
            || expected_value.is_empty()
            || signer_id.is_some_and(str::is_empty)
        {
            return Err("scope policy requires an extension name and non-empty string values");
        }
        Ok(Self {
            scope: Some((extension, field, expected_value)),
            signer_id,
        })
    }

    /// Require every record to be signed by this signer.
    pub fn signer_only(signer_id: &'a str) -> Result<Self, &'static str> {
        if signer_id.is_empty() {
            return Err("scope policy requires a non-empty signer or extension");
        }
        Ok(Self {
            scope: None,
            signer_id: Some(signer_id),
        })
    }
}

/// An application policy result, separate from the CPL 4.6 report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleScopeResult {
    /// Whether every checked record satisfied the policy.
    pub valid: bool,
    /// The first scope error, when applicable.
    pub error_code: Option<&'static str>,
    /// The JSON Pointer of the first scope error.
    pub error_path: Option<String>,
}

impl BundleScopeResult {
    /// Serialize this application policy result.
    pub fn to_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("valid", Value::Bool(self.valid));
        map.insert(
            "errorCode",
            self.error_code
                .map_or(Value::Null, |code| Value::String(code.into())),
        );
        map.insert(
            "errorPath",
            self.error_path.clone().map_or(Value::Null, Value::String),
        );
        Value::Object(map)
    }

    fn failed(error_code: &'static str, path: &[&str]) -> Self {
        Self {
            valid: false,
            error_code: Some(error_code),
            error_path: Some(pointer(path)),
        }
    }
}

/// The combined verdict and its separate chain and scope results.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedBundleReport {
    /// Whether both cryptographic verification and scope policy passed.
    pub valid: bool,
    /// The normative CPL 4.6 result.
    pub chain: ChainReport,
    /// The scope result if cryptographic verification passed.
    pub scope_policy: Option<BundleScopeResult>,
}

/// Optional export checks evaluated on the same verified records.
#[derive(Default)]
pub struct ExportPolicy<'a> {
    /// Require the export's signed inventory.
    pub inventory: bool,
    /// Require the expected terminal record ID and SHA-256 record hash.
    pub terminal: Option<(&'a str, &'a str)>,
    /// Require the signed application scope and/or signer.
    pub scope: Option<&'a BundleScopePolicy<'a>>,
    /// Report external inputs whose bytes were not compared.
    pub coverage: bool,
}

/// Combined export verdict and individual evidence.
pub struct ExportPolicyReport {
    /// Whether all requested checks passed.
    pub valid: bool,
    /// The underlying CPL result.
    pub chain: ChainReport,
    /// The signed-scope result.
    pub scope: Option<BundleScopeResult>,
    /// The inventory or terminal binding result.
    pub inventory: Option<InventoryResult>,
    /// External inputs whose bytes were not compared.
    pub unchecked_inputs: Option<Vec<UncheckedInput>>,
}

#[derive(Default)]
struct ExportChecks {
    scope: Option<BundleScopeResult>,
    inventory: Option<InventoryResult>,
    unchecked_inputs: Option<Vec<UncheckedInput>>,
}

enum BundleCheck<'a> {
    Default,
    Export {
        policy: &'a ExportPolicy<'a>,
        checks: &'a mut ExportChecks,
    },
    Coverage(&'a mut Vec<UncheckedInput>),
    Inventory(&'a mut Option<InventoryResult>),
    Scope {
        policy: &'a BundleScopePolicy<'a>,
        result: &'a mut Option<BundleScopeResult>,
    },
}

fn scope_result(
    records: &[Value],
    entries: &[RecordEntry],
    policy: &BundleScopePolicy<'_>,
) -> BundleScopeResult {
    for (index, (record, entry)) in records.iter().zip(entries).enumerate() {
        let index = index.to_string();
        if !entry.result.signed {
            return BundleScopeResult::failed(
                "unsigned_record",
                &["records", &index, "integrity", "signature"],
            );
        }
        if let Some((extension, field, expected)) = policy.scope {
            let scoped = record
                .get("extensions")
                .and_then(|extensions| extensions.get(extension))
                .and_then(|value| value.get(field))
                .and_then(Value::as_str);
            if scoped != Some(expected) {
                return BundleScopeResult::failed(
                    "extension_mismatch",
                    &["records", &index, "extensions", extension, field],
                );
            }
        }
        let signer = record
            .get("integrity")
            .and_then(|integrity| integrity.get("signature"))
            .and_then(|signature| signature.get("signer_id"))
            .and_then(Value::as_str);
        if policy.signer_id.is_some() && signer != policy.signer_id {
            return BundleScopeResult::failed(
                "signer_mismatch",
                &["records", &index, "integrity", "signature", "signer_id"],
            );
        }
    }
    BundleScopeResult {
        valid: true,
        error_code: None,
        error_path: None,
    }
}

/// A lookup from a `record_id` to the stored record (CPL 5.3).
pub trait RecordStore {
    /// The record with `record_id`, or `None` when absent.
    fn get(&self, record_id: &str) -> Option<Map>;

    /// The records found among `record_ids`, as `(record_id, record)`
    /// pairs (absent ids omitted). [`collect_to`] fetches a page of
    /// records per call through this method; the default calls
    /// [`RecordStore::get`] once per id, a paged store overrides it.
    fn get_many(&self, record_ids: &[String]) -> Vec<(String, Map)> {
        record_ids
            .iter()
            .filter_map(|id| self.get(id).map(|record| (id.clone(), record)))
            .collect()
    }
}

/// A [`MemoryRecordStore`] or [`DirectoryRecordStore`] failure.
pub struct StoreError(pub String);

impl fmt::Debug for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StoreError {}

/// An in-memory [`RecordStore`] keyed by `record_id`.
///
/// Records are stored as clones: a [`RecordStore::get`] returns a fresh
/// clone, so mutating the result never affects the store.
#[derive(Clone, Debug, Default)]
pub struct MemoryRecordStore {
    records: BTreeMap<String, Map>,
}

impl MemoryRecordStore {
    /// An empty store.
    pub fn new() -> Self {
        MemoryRecordStore::default()
    }

    /// Store a clone of `record` under its `record_id` (replacing the
    /// previous record with the same id). For an outbox, implement the
    /// put-if-absent-or-identical rule from the model-turn example in the
    /// backing store so conflict detection and persistence are atomic.
    pub fn put(&mut self, record: &Value) -> Result<(), StoreError> {
        let Some(map) = record.as_object() else {
            return Err(StoreError(
                "a record must be an object with a string record_id".to_owned(),
            ));
        };
        let Some(id) = map.get("record_id").and_then(Value::as_str) else {
            return Err(StoreError(
                "a record must carry a string record_id".to_owned(),
            ));
        };
        self.records.insert(id.to_owned(), map.clone());
        Ok(())
    }
}

impl RecordStore for MemoryRecordStore {
    fn get(&self, record_id: &str) -> Option<Map> {
        self.records.get(record_id).cloned()
    }
}

/// A [`RecordStore`] backed by one `.json` file per record.
///
/// [`DirectoryRecordStore::put`] writes `pel::canonicalize(record)` to
/// `<path>/<record_id with ':' replaced by '_'>.json`; [`RecordStore::get`]
/// first reads the file named after `record_id`, and when it is absent
/// returns the first `*.json` file in the directory (sorted by name) whose
/// value is an object carrying that `record_id`; unreadable or unparsable
/// files are skipped.
#[derive(Clone, Debug)]
pub struct DirectoryRecordStore {
    path: PathBuf,
}

impl DirectoryRecordStore {
    /// The store rooted at directory `path` (created on put).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        DirectoryRecordStore { path: path.into() }
    }

    /// Write a clone of `record` to its file (creating the directory).
    pub fn put(&self, record: &Value) -> Result<(), StoreError> {
        let Some(map) = record.as_object() else {
            return Err(StoreError(
                "a record must be an object with a string record_id".to_owned(),
            ));
        };
        let Some(id) = map.get("record_id").and_then(Value::as_str) else {
            return Err(StoreError(
                "a record must carry a string record_id".to_owned(),
            ));
        };
        let filename = id.replace(':', "_") + ".json";
        let path = self.path.join(filename);
        std::fs::create_dir_all(&self.path)
            .map_err(|e| StoreError(format!("cannot create {}: {e}", self.path.display())))?;
        let bytes =
            pel::canonicalize(record).map_err(|e: PelError| StoreError(e.message.clone()))?;
        std::fs::write(&path, bytes)
            .map_err(|e| StoreError(format!("cannot write {}: {e}", path.display())))?;
        Ok(())
    }

    fn read(&self, name: &str) -> Option<Value> {
        let data = std::fs::read(self.path.join(name)).ok()?;
        pel::parse_strict(&data).ok()
    }

    fn is_record(&self, value: &Value, record_id: &str) -> bool {
        value
            .as_object()
            .is_some_and(|map| map.get("record_id").and_then(Value::as_str) == Some(record_id))
    }

    /// The parsed record for `record_id`, or `None`.
    fn get_record(&self, record_id: &str) -> Option<Map> {
        let candidate = record_id.replace(':', "_") + ".json";
        if let Some(value) = self.read(&candidate) {
            if self.is_record(&value, record_id) {
                if let Some(map) = value.as_object() {
                    return Some(map.clone());
                }
            }
        }
        let names: Vec<String> = std::fs::read_dir(&self.path)
            .ok()?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".json"))
            .collect();
        let mut names = names;
        names.sort();
        for name in names {
            if let Some(value) = self.read(&name) {
                if self.is_record(&value, record_id) {
                    if let Some(map) = value.as_object() {
                        return Some(map.clone());
                    }
                }
            }
        }
        None
    }
}

impl RecordStore for DirectoryRecordStore {
    fn get(&self, record_id: &str) -> Option<Map> {
        self.get_record(record_id)
    }
}

/// A [`collect`] failure (CPL 5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectError {
    /// `missing_ancestor` or `cycle_detected` (or `invalid_argument` for an
    /// empty name).
    pub code: ErrorCode,
    /// The record at fault: the missing ancestor, the smallest stuck record
    /// of a cycle, or `""` for an empty name.
    pub record_id: String,
}

impl fmt::Display for CollectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.record_id)
    }
}

impl std::error::Error for CollectError {}

/// `record_id` of `record`, when it is a string.
fn record_id_of(record: &Value) -> Option<&str> {
    record
        .as_object()
        .and_then(|r| r.get("record_id"))
        .and_then(Value::as_str)
}

/// True when `record` is a retroactive record (CPL 4.3): an object whose
/// `extensions` object contains `x-hcpl-retroactive`.
fn is_retroactive(record: &Value) -> bool {
    record
        .as_object()
        .and_then(|r| r.get("extensions"))
        .and_then(Value::as_object)
        .is_some_and(|e| e.contains_key("x-hcpl-retroactive"))
}

/// `integrity.content_hash` of `record`, when it is a string.
fn record_content_hash(record: &Value) -> Option<&str> {
    record
        .as_object()
        .and_then(|r| r.get("integrity"))
        .and_then(Value::as_object)
        .and_then(|i| i.get("content_hash"))
        .and_then(Value::as_str)
}

/// The distinct `ref_id` strings of the `cpl_record` entries of
/// `record.input_refs`, in entry order (CPL 4.2).
fn cpl_ref_ids(record: &Value) -> Vec<&str> {
    let Some(refs) = record
        .as_object()
        .and_then(|r| r.get("input_refs"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let mut found: Vec<&str> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for entry in refs {
        let Some(entry) = entry.as_object() else {
            continue;
        };
        if entry.get("ref_type").and_then(Value::as_str) != Some("cpl_record") {
            continue;
        }
        let Some(ref_id) = entry.get("ref_id").and_then(Value::as_str) else {
            continue;
        };
        if seen.insert(ref_id) {
            found.push(ref_id);
        }
    }
    found
}

/// The Kahn order from `roots` over `children`, ties broken by ascending
/// `record_id` (str byte order, as Python's string order). Iterative: a
/// min-heap of the ready ids.
fn kahn_order(
    roots: &[&str],
    children: &HashMap<String, Vec<String>>,
    indegree: &HashMap<String, u64>,
) -> Vec<String> {
    let mut remaining: HashMap<String, u64> = indegree.clone();
    let mut ready: BinaryHeap<Reverse<&str>> = roots.iter().map(|&id| Reverse(id)).collect();
    let mut order = Vec::new();
    while let Some(Reverse(record_id)) = ready.pop() {
        order.push(record_id.to_owned());
        if let Some(kids) = children.get(record_id) {
            for child in kids {
                let Some(count) = remaining.get_mut(child) else {
                    continue;
                };
                *count -= 1;
                if *count == 0 {
                    ready.push(Reverse(child.as_str()));
                }
            }
        }
    }
    order
}

/// Gather the terminal record and its complete ancestry (CPL 5.3): the
/// records in Kahn order from the roots, ties broken by ascending
/// `record_id`.
///
/// The terminal record is given, so its `record_id` is treated as already
/// resolved before the walk (CPL 5.3, informative note): a `cpl_record`
/// `ref_id` equal to it is never looked up in `store` and the terminal
/// record as given is used, never a store copy. The Kahn ordering then
/// reports the back-reference as `cycle_detected`, as for any cycle.
fn collect_ancestry(terminal: &Value, store: &dyn RecordStore) -> Result<Vec<Value>, CollectError> {
    let terminal_id = record_id_of(terminal);
    let mut records: HashMap<String, Value> = HashMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut enqueued: HashSet<String> = HashSet::new();
    if let Some(id) = terminal_id {
        enqueued.insert(id.to_owned());
    }
    let mut stack: Vec<Value> = vec![terminal.clone()];
    while let Some(record) = stack.pop() {
        let record_id = record_id_of(&record);
        let Some(record_id) = record_id else {
            continue;
        };
        if !seen.insert(record_id.to_owned()) {
            continue;
        }
        records.insert(record_id.to_owned(), record.clone());
        for ref_id in cpl_ref_ids(&record) {
            if !enqueued.insert(ref_id.to_owned()) {
                continue;
            }
            let Some(parent) = store.get(ref_id) else {
                return Err(CollectError {
                    code: ErrorCode::MissingAncestor,
                    record_id: ref_id.to_owned(),
                });
            };
            let parent = Value::Object(parent);
            records.insert(ref_id.to_owned(), parent.clone());
            stack.push(parent);
        }
    }
    let mut indegree: HashMap<String, u64> = HashMap::new();
    let mut children: HashMap<String, Vec<String>> =
        records.keys().map(|id| (id.clone(), Vec::new())).collect();
    for (id, record) in records.iter() {
        let parents = cpl_ref_ids(record);
        indegree.insert(id.clone(), parents.len() as u64);
        for parent in parents {
            children
                .entry(parent.to_owned())
                .or_default()
                .push(id.clone());
        }
    }
    let roots: Vec<&str> = indegree
        .iter()
        .filter(|&(_, count)| *count == 0)
        .map(|(id, _)| id.as_str())
        .collect();
    let order = kahn_order(&roots, &children, &indegree);
    if order.len() != records.len() {
        let placed: BTreeSet<&str> = order.iter().map(String::as_str).collect();
        let stuck = records
            .keys()
            .filter(|id| !placed.contains(id.as_str()))
            .min()
            .expect("a cycle leaves at least one record unplaced");
        return Err(CollectError {
            code: ErrorCode::CycleDetected,
            record_id: stuck.clone(),
        });
    }
    Ok(order
        .into_iter()
        .map(|id| records.remove(&id).unwrap())
        .collect())
}

/// Collect a complete bundle for the subject chain (CPL 5.3).
///
/// `subject` is the terminal record; `store` is followed through the
/// `cpl_record` `input_refs`; `name` is the bundle's `subject.name` (a
/// non-empty string); `keys`, when `Some`, is stored as the bundle's `keys`
/// member (never conferring trust).
///
/// The records are in Kahn order from the roots, ties broken by ascending
/// `record_id`; the terminal record is last, and the subject's
/// `content_hash` is its `integrity.content_hash`.
///
/// The subject is given, so it is always present (CPL 5.3, informative
/// note): a `cpl_record` reference back to it (from itself or an ancestor)
/// is a cycle ([`ErrorCode::CycleDetected`]), even when `store` does not
/// hold it, and the subject as given is used in the bundle, never a copy
/// looked up in `store`.
///
/// An empty `name` is a caller error: [`CollectError`] with
/// [`ErrorCode::InvalidArgument`] and `record_id` `""`. A missing ancestor
/// or a cycle (the smallest stuck `record_id`) is the matching code.
pub fn collect(
    subject: &Map,
    store: &dyn RecordStore,
    name: &str,
    keys: Option<&Value>,
) -> Result<Value, CollectError> {
    if name.is_empty() {
        return Err(CollectError {
            code: ErrorCode::InvalidArgument,
            record_id: String::new(),
        });
    }
    let terminal = Value::Object(subject.clone());
    let ordered = collect_ancestry(&terminal, store)?;
    let mut bundle = Map::new();
    bundle.insert("bundle_version", Value::from(BUNDLE_VERSION));
    let mut subject_map = Map::new();
    subject_map.insert("name", Value::from(name));
    subject_map.insert(
        "content_hash",
        record_content_hash(&terminal).map_or(Value::Null, Value::from),
    );
    bundle.insert("subject", Value::Object(subject_map));
    bundle.insert("records", Value::Array(ordered));
    if let Some(keys) = keys {
        bundle.insert("keys", keys.clone());
    }
    Ok(Value::Object(bundle))
}

/// [`collect`] with the terminal record looked up in `store` by
/// `record_id`: an absent id is [`ErrorCode::MissingAncestor`] for that id,
/// then the stored record is collected (an empty `name` is
/// [`ErrorCode::InvalidArgument`]).
pub fn collect_by_id(
    record_id: &str,
    store: &dyn RecordStore,
    name: &str,
    keys: Option<&Value>,
) -> Result<Value, CollectError> {
    if name.is_empty() {
        return Err(CollectError {
            code: ErrorCode::InvalidArgument,
            record_id: String::new(),
        });
    }
    let Some(terminal) = store.get(record_id) else {
        return Err(CollectError {
            code: ErrorCode::MissingAncestor,
            record_id: record_id.to_owned(),
        });
    };
    collect(&terminal, store, name, keys)
}

/// Records fetched per store call by [`collect_to`] (CPL 5.3, note).
pub const DEFAULT_PAGE_SIZE: usize = 256;

/// A [`collect_to`] failure.
#[derive(Debug)]
pub enum CollectToError {
    /// `missing_ancestor`, `cycle_detected` or `invalid_argument` (an empty
    /// name or a zero page size), as for [`collect`].
    Collect(CollectError),
    /// A record read in the second pass is absent or differs, by
    /// `record_hash` or parents, from the first pass (`store_changed`).
    /// Nothing consistent can be written then; the output holds a partial
    /// bundle.
    StoreChanged {
        /// The record at fault.
        record_id: String,
    },
    /// A record that cannot be canonicalized.
    Canonicalize(PelError),
    /// Writing to the output failed.
    Io(io::Error),
}

impl fmt::Display for CollectToError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CollectToError::Collect(e) => write!(f, "{e}"),
            CollectToError::StoreChanged { record_id } => {
                write!(f, "store_changed: {record_id}")
            }
            CollectToError::Canonicalize(e) => write!(f, "{e}"),
            CollectToError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CollectToError {}

impl From<CollectError> for CollectToError {
    fn from(e: CollectError) -> Self {
        CollectToError::Collect(e)
    }
}

impl From<io::Error> for CollectToError {
    fn from(e: io::Error) -> Self {
        CollectToError::Io(e)
    }
}

impl From<PelError> for CollectToError {
    fn from(e: PelError) -> Self {
        CollectToError::Canonicalize(e)
    }
}

/// Fetch `ids` from `store` in one [`RecordStore::get_many`] call; absent
/// ids are omitted.
fn fetch_page(store: &dyn RecordStore, ids: &[String]) -> HashMap<String, Map> {
    store
        .get_many(ids)
        .into_iter()
        .filter(|(id, _)| ids.contains(id))
        .collect()
}

/// `integrity.record_hash` of `record`, when present.
fn record_hash_of(record: &Value) -> Option<&Value> {
    record
        .as_object()
        .and_then(|r| r.get("integrity"))
        .and_then(Value::as_object)
        .and_then(|i| i.get("record_hash"))
}

/// Write the bundle [`collect`] would return to `out`, without holding the
/// records in memory (CPL 5.3); returns the number of records written.
///
/// Two passes over `store`. The first walks the ancestry `page_size`
/// records at a time and keeps, per record, only its `cpl_record` parent
/// ids and its `integrity.record_hash`; the Kahn order is computed from
/// those. The second fetches the records again, a page at a time in that
/// order, and writes each one's JCS bytes as it arrives. The bytes written
/// are exactly `pel::canonicalize(&collect(subject, store, name, keys)?)`.
///
/// The failures are those of [`collect`] (`missing_ancestor` names the
/// smallest missing id of the first page that misses one), an empty `name`
/// or a zero `page_size` (`invalid_argument`), and
/// [`CollectToError::StoreChanged`].
pub fn collect_to<W: Write>(
    subject: &Map,
    store: &dyn RecordStore,
    name: &str,
    out: &mut W,
    keys: Option<&Value>,
    page_size: usize,
) -> Result<usize, CollectToError> {
    let invalid = || {
        CollectToError::Collect(CollectError {
            code: ErrorCode::InvalidArgument,
            record_id: String::new(),
        })
    };
    if name.is_empty() || page_size < 1 {
        return Err(invalid());
    }
    let terminal = Value::Object(subject.clone());
    let Some(terminal_id) = record_id_of(&terminal).map(str::to_owned) else {
        return Err(CollectToError::Collect(CollectError {
            code: ErrorCode::MissingAncestor,
            record_id: "None".to_owned(),
        }));
    };

    // Pass 1: parents and record hashes only, a page at a time.
    let mut parents: HashMap<String, Vec<String>> = HashMap::new();
    let mut hashes: HashMap<String, Option<Value>> = HashMap::new();
    let mut enqueued: HashSet<String> = HashSet::new();
    enqueued.insert(terminal_id.clone());
    let mut pending: VecDeque<String> = VecDeque::new();
    let mut ingest = |record_id: &str, record: &Value, pending: &mut VecDeque<String>| {
        let refs: Vec<String> = cpl_ref_ids(record).into_iter().map(str::to_owned).collect();
        for ref_id in &refs {
            if enqueued.insert(ref_id.clone()) {
                pending.push_back(ref_id.clone());
            }
        }
        parents.insert(record_id.to_owned(), refs);
        hashes.insert(record_id.to_owned(), record_hash_of(record).cloned());
    };
    ingest(&terminal_id, &terminal, &mut pending);
    while !pending.is_empty() {
        let take = page_size.min(pending.len());
        let page: Vec<String> = pending.drain(..take).collect();
        let fetched = fetch_page(store, &page);
        if let Some(missing) = page.iter().filter(|id| !fetched.contains_key(*id)).min() {
            return Err(CollectToError::Collect(CollectError {
                code: ErrorCode::MissingAncestor,
                record_id: missing.clone(),
            }));
        }
        for record_id in &page {
            ingest(
                record_id,
                &Value::Object(fetched[record_id].clone()),
                &mut pending,
            );
        }
    }

    let mut children: HashMap<String, Vec<String>> =
        parents.keys().map(|id| (id.clone(), Vec::new())).collect();
    let mut indegree: HashMap<String, u64> = HashMap::new();
    for (record_id, refs) in &parents {
        indegree.insert(record_id.clone(), refs.len() as u64);
        for parent_id in refs {
            children
                .entry(parent_id.clone())
                .or_default()
                .push(record_id.clone());
        }
    }
    let roots: Vec<&str> = indegree
        .iter()
        .filter(|&(_, count)| *count == 0)
        .map(|(id, _)| id.as_str())
        .collect();
    let order = kahn_order(&roots, &children, &indegree);
    if order.len() != parents.len() {
        let placed: BTreeSet<&str> = order.iter().map(String::as_str).collect();
        let stuck = parents
            .keys()
            .filter(|id| !placed.contains(id.as_str()))
            .min()
            .expect("a cycle leaves at least one record unplaced");
        return Err(CollectToError::Collect(CollectError {
            code: ErrorCode::CycleDetected,
            record_id: stuck.clone(),
        }));
    }

    // Pass 2: the JCS bytes of the bundle, members in JCS order
    // (bundle_version, keys, records, subject), records streamed.
    out.write_all(b"{\"bundle_version\":")?;
    out.write_all(&pel::canonicalize(&Value::from(BUNDLE_VERSION))?)?;
    if let Some(keys) = keys {
        out.write_all(b",\"keys\":")?;
        out.write_all(&pel::canonicalize(keys)?)?;
    }
    out.write_all(b",\"records\":[")?;
    for (page_index, page) in order.chunks(page_size).enumerate() {
        let wanted: Vec<String> = page
            .iter()
            .filter(|id| **id != terminal_id)
            .cloned()
            .collect();
        let mut fetched = fetch_page(store, &wanted);
        for (index, record_id) in page.iter().enumerate() {
            let record = if *record_id == terminal_id {
                terminal.clone()
            } else {
                fetched
                    .remove(record_id)
                    .map(Value::Object)
                    .unwrap_or(Value::Null)
            };
            let same = record.as_object().is_some()
                && record_hash_of(&record) == hashes[record_id].as_ref()
                && cpl_ref_ids(&record) == parents[record_id];
            if !same {
                return Err(CollectToError::StoreChanged {
                    record_id: record_id.clone(),
                });
            }
            if page_index * page_size + index > 0 {
                out.write_all(b",")?;
            }
            out.write_all(&pel::canonicalize(&record)?)?;
        }
    }
    let mut subject_member = Map::new();
    subject_member.insert("name", Value::from(name));
    subject_member.insert(
        "content_hash",
        record_content_hash(&terminal).map_or(Value::Null, Value::from),
    );
    out.write_all(b"],\"subject\":")?;
    out.write_all(&pel::canonicalize(&Value::Object(subject_member))?)?;
    out.write_all(b"}")?;
    Ok(order.len())
}

/// [`collect_to`] with the terminal record looked up in `store` by
/// `record_id`: an absent id is `missing_ancestor` for that id.
pub fn collect_to_by_id<W: Write>(
    record_id: &str,
    store: &dyn RecordStore,
    name: &str,
    out: &mut W,
    keys: Option<&Value>,
    page_size: usize,
) -> Result<usize, CollectToError> {
    if name.is_empty() || page_size < 1 {
        return Err(CollectToError::Collect(CollectError {
            code: ErrorCode::InvalidArgument,
            record_id: String::new(),
        }));
    }
    let Some(terminal) = store.get(record_id) else {
        return Err(CollectToError::Collect(CollectError {
            code: ErrorCode::MissingAncestor,
            record_id: record_id.to_owned(),
        }));
    };
    collect_to(&terminal, store, name, out, keys, page_size)
}

/// `key_id` when `entry` is a valid key-file entry (PEL 5.1) (the entry is
/// validated by loading `[entry]` as a file), else `None`.
fn find_key_entry(entry: &Value) -> Option<String> {
    let entry = entry.as_object()?;
    let key_id = entry.get("key_id")?.as_str()?;
    if key_id.is_empty() {
        return None;
    }
    let Ok(bytes) = pel::canonicalize(&Value::Array(vec![Value::Object(entry.clone())])) else {
        return None;
    };
    load_key_file(&bytes).ok()?;
    Some(key_id.to_owned())
}

/// A shape violation of `bundle` (CPL 5.4 step 5), as its JSON Pointer
/// (the first in document order wins).
#[derive(Clone)]
struct Finding(String);

impl Finding {
    fn pointer(pointer: String) -> Self {
        Finding(pointer)
    }
}

/// Every shape violation of `bundle` (CPL 5.4 step 5), as [`Finding`]s;
/// the caller picks the first in document order.
fn shape_findings(bundle: &Map) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    for member in bundle.keys() {
        if !BUNDLE_MEMBERS.contains(&member.as_str()) {
            let p = pointer(std::slice::from_ref(member));
            findings.push(Finding::pointer(p));
        }
    }
    let subject = bundle.get("subject");
    if let Some(Value::Object(subject)) = subject {
        for member in subject.keys() {
            if !SUBJECT_MEMBERS.contains(&member.as_str()) {
                let p = pointer(&["subject", member.as_str()]);
                findings.push(Finding::pointer(p));
            }
        }
        let name_ok = subject
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        if !name_ok {
            let p = pointer(&["subject", "name"]);
            findings.push(Finding::pointer(p));
        }
        let hash_ok = subject
            .get("content_hash")
            .and_then(Value::as_str)
            .is_some_and(is_sha256_hash);
        if !hash_ok {
            let p = pointer(&["subject", "content_hash"]);
            findings.push(Finding::pointer(p));
        }
    } else {
        let p = pointer(&["subject"]);
        findings.push(Finding::pointer(p));
    }
    match bundle.get("records") {
        Some(Value::Array(records)) if !records.is_empty() => {
            for (index, record) in records.iter().enumerate() {
                if record.as_object().is_none() {
                    let p = format!("/records/{index}");
                    findings.push(Finding::pointer(p));
                }
            }
        }
        _ => {
            let p = pointer(&["records"]);
            findings.push(Finding::pointer(p));
        }
    }
    if let Some(keys) = bundle.get("keys") {
        match keys {
            Value::Array(entries) => {
                let mut seen: BTreeSet<String> = BTreeSet::new();
                for (index, entry) in entries.iter().enumerate() {
                    match find_key_entry(entry) {
                        Some(key_id) if seen.insert(key_id.clone()) => {
                            // A valid, unique entry.
                        }
                        _ => {
                            let p = format!("/keys/{index}");
                            findings.push(Finding::pointer(p));
                        }
                    }
                }
            }
            _ => {
                let p = pointer(&["keys"]);
                findings.push(Finding::pointer(p));
            }
        }
    }
    findings
}

/// Run the chain verification algorithm (CPL 4.5) on `records`.
///
/// Returns the failing code and pointer, the record entries, the
/// retroactive `record_id`s and `artifact_checked`; a `None` code means the
/// chain is valid. The steps run in order, the first failure ending the
/// walk; everything is iterative.
fn chain(
    records: &[Value],
    store: Option<&dyn KeyLookup>,
    subject_hash: &str,
    artifact: Option<&[u8]>,
    limits: &Limits,
    accepted: &AcceptedProfiles,
) -> (
    Option<ErrorCode>,
    Option<String>,
    Vec<RecordEntry>,
    Vec<String>,
    bool,
) {
    let size = records.len();

    // Step 1: limits (a miss ends the walk; step 10 is not reached).
    if size as u64 > limits.max_records() {
        return (
            Some(ErrorCode::LimitExceeded),
            Some("/records".to_owned()),
            Vec::new(),
            Vec::new(),
            false,
        );
    }
    for (index, record) in records.iter().enumerate() {
        if let Some(refs) = record
            .as_object()
            .and_then(|r| r.get("input_refs"))
            .and_then(Value::as_array)
        {
            if refs.len() as u64 > limits.max_input_refs() {
                return (
                    Some(ErrorCode::LimitExceeded),
                    Some(format!("/records/{index}/input_refs")),
                    Vec::new(),
                    Vec::new(),
                    false,
                );
            }
        }
        // Uncanonicalizable (or too large) is a limit miss (CPL 4.5 step 1).
        match pel::canonicalize(record) {
            Ok(bytes) => {
                if bytes.len() as u64 > limits.max_record_bytes() {
                    return (
                        Some(ErrorCode::LimitExceeded),
                        Some(format!("/records/{index}")),
                        Vec::new(),
                        Vec::new(),
                        false,
                    );
                }
            }
            Err(_) => {
                return (
                    Some(ErrorCode::LimitExceeded),
                    Some(format!("/records/{index}")),
                    Vec::new(),
                    Vec::new(),
                    false,
                );
            }
        }
    }

    // Step 2: per-record verification (PEL 5.2, steps 2 to 12), all of
    // them, in list order, with require_signature set and no content; not
    // set for a record that declares the chained-only profile when the
    // verifier accepts it (CPL 3.14).
    let mut entries: Vec<RecordEntry> = Vec::new();
    let mut retroactive: Vec<String> = Vec::new();
    let mut lowest_failure: Option<(usize, ErrorCode, Option<String>)> = None;
    for (index, record) in records.iter().enumerate() {
        let require = !(accepted.chained_only && declared_signing(record) == Some("chained-only"));
        let result = verify(record, store, None, require);
        let record_id = record_id_of(record).map(str::to_owned);
        entries.push(RecordEntry {
            record_id: record_id.clone(),
            retroactive: is_retroactive(record),
            result,
        });
        if record_id.is_some() && is_retroactive(record) {
            retroactive.push(record_id.clone().unwrap());
        }
        let entry = entries.last().unwrap();
        if !entry.result.valid && lowest_failure.is_none() {
            let code = entry.result.error_code.unwrap_or(ErrorCode::InvalidField);
            lowest_failure = Some((index, code, entry.result.error_path.clone()));
        }
    }
    if let Some((index, code, path)) = lowest_failure {
        let mut pointer = format!("/records/{index}");
        if let Some(path) = path {
            if !path.is_empty() {
                pointer.push_str(&path);
            }
        }
        return (Some(code), Some(pointer), entries, retroactive, false);
    }

    // Step 3: unique record_id (j is the smallest index whose record_id
    // also occurs at a lower index).
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    for (index, record) in records.iter().enumerate() {
        if let Some(id) = record_id_of(record) {
            if !seen_ids.insert(id.to_owned()) {
                return (
                    Some(ErrorCode::DuplicateRecordId),
                    Some(format!("/records/{index}/record_id")),
                    entries,
                    retroactive,
                    false,
                );
            }
        }
    }

    // Step 4: completeness (every cpl_record ref_id resolves into R).
    let by_id: HashMap<String, &Value> = records
        .iter()
        .filter_map(|record| record_id_of(record).map(|id| (id.to_owned(), record)))
        .collect();
    for (index, record) in records.iter().enumerate() {
        let Some(refs) = record
            .as_object()
            .and_then(|r| r.get("input_refs"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for (offset, entry) in refs.iter().enumerate() {
            let Some(entry) = entry.as_object() else {
                continue;
            };
            if entry.get("ref_type").and_then(Value::as_str) != Some("cpl_record") {
                continue;
            }
            let Some(ref_id) = entry.get("ref_id").and_then(Value::as_str) else {
                return (
                    Some(ErrorCode::MissingAncestor),
                    Some(format!("/records/{index}/input_refs/{offset}/ref_id")),
                    entries,
                    retroactive,
                    false,
                );
            };
            if !by_id.contains_key(ref_id) {
                return (
                    Some(ErrorCode::MissingAncestor),
                    Some(format!("/records/{index}/input_refs/{offset}/ref_id")),
                    entries,
                    retroactive,
                    false,
                );
            }
        }
    }

    // Step 5: acyclicity (Kahn's algorithm over the ref_id edges; a
    // self-reference counts).
    let mut indegree: HashMap<String, u64> = HashMap::new();
    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    for record in records.iter() {
        let Some(record_id) = record_id_of(record) else {
            continue;
        };
        children.entry(record_id.to_owned()).or_default();
    }
    for record in records.iter() {
        let Some(record_id) = record_id_of(record) else {
            continue;
        };
        let parents = cpl_ref_ids(record);
        indegree.insert(record_id.to_owned(), parents.len() as u64);
        for parent in parents {
            children
                .entry(parent.to_owned())
                .or_default()
                .push(record_id.to_owned());
        }
    }
    let roots: Vec<&str> = indegree
        .iter()
        .filter(|&(_, count)| *count == 0)
        .map(|(id, _)| id.as_str())
        .collect();
    let order = kahn_order(&roots, &children, &indegree);
    if order.len() < indegree.len() {
        return (
            Some(ErrorCode::CycleDetected),
            Some("/records".to_owned()),
            entries,
            retroactive,
            false,
        );
    }

    // Step 6: hash linkage (the entry hash equals the parent's
    // integrity.record_hash).
    for (index, record) in records.iter().enumerate() {
        let Some(refs) = record
            .as_object()
            .and_then(|r| r.get("input_refs"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for (offset, entry) in refs.iter().enumerate() {
            let Some(entry) = entry.as_object() else {
                continue;
            };
            if entry.get("ref_type").and_then(Value::as_str) != Some("cpl_record") {
                continue;
            }
            let Some(ref_id) = entry.get("ref_id").and_then(Value::as_str) else {
                continue;
            };
            let parent_integrity = by_id
                .get(ref_id)
                .and_then(|parent| parent.as_object().and_then(|p| p.get("integrity")))
                .and_then(Value::as_object);
            let Some(parent_integrity) = parent_integrity else {
                return (
                    Some(ErrorCode::InputHashMismatch),
                    Some(format!("/records/{index}/input_refs/{offset}/hash")),
                    entries,
                    retroactive,
                    false,
                );
            };
            if entry.get("hash") != parent_integrity.get("record_hash") {
                return (
                    Some(ErrorCode::InputHashMismatch),
                    Some(format!("/records/{index}/input_refs/{offset}/hash")),
                    entries,
                    retroactive,
                    false,
                );
            }
        }
    }

    // Step 7: topological order (every parent at a lower index).
    let mut position: HashMap<String, usize> = HashMap::new();
    for (index, record) in records.iter().enumerate() {
        if let Some(record_id) = record_id_of(record) {
            position.entry(record_id.to_owned()).or_insert(index);
        }
    }
    for (index, record) in records.iter().enumerate() {
        for parent in cpl_ref_ids(record) {
            if position
                .get(parent)
                .is_some_and(|&parent_index| parent_index >= index)
            {
                return (
                    Some(ErrorCode::NotTopological),
                    Some(format!("/records/{index}")),
                    entries,
                    retroactive,
                    false,
                );
            }
        }
    }

    // Step 8: orphans (every other record is an ancestor of the last).
    let last = records
        .last()
        .expect("records is non-empty after step 5 of the shape");
    let mut ancestors: BTreeSet<&str> = BTreeSet::new();
    let mut frontier: Vec<&str> = Vec::new();
    for ref_id in cpl_ref_ids(last) {
        if by_id.contains_key(ref_id) && ancestors.insert(ref_id) {
            frontier.push(ref_id);
        }
    }
    while let Some(ref_id) = frontier.pop() {
        let Some(record) = by_id.get(ref_id) else {
            continue;
        };
        for parent in cpl_ref_ids(record) {
            if by_id.contains_key(parent) && ancestors.insert(parent) {
                frontier.push(parent);
            }
        }
    }
    for (index, record) in records.iter().take(size - 1).enumerate() {
        if let Some(record_id) = record_id_of(record) {
            if !ancestors.contains(record_id) {
                return (
                    Some(ErrorCode::OrphanRecord),
                    Some(format!("/records/{index}")),
                    entries,
                    retroactive,
                    false,
                );
            }
        }
    }

    // Step 9: subject binding (the terminal content_hash equals S).
    if record_content_hash(last) != Some(subject_hash) {
        return (
            Some(ErrorCode::SubjectMismatch),
            Some("/subject/content_hash".to_owned()),
            entries,
            retroactive,
            false,
        );
    }

    // Step 10: artifact binding (H(artifact) equals S), only with bytes.
    if let Some(artifact) = artifact {
        if pel::hash_bytes(artifact) != subject_hash {
            return (
                Some(ErrorCode::ArtifactMismatch),
                Some("/subject/content_hash".to_owned()),
                entries,
                retroactive,
                true,
            );
        }
        return (None, None, entries, retroactive, true);
    }

    // Step 11: valid (retroactive records are listed, never a failure).
    (None, None, entries, retroactive, false)
}

/// [`verify_value`] with the trust store already resolved (the bytes form
/// resolves it before the parse, so a key-file failure is reported before a
/// parse failure).
fn verify_value_store(
    value: &Value,
    store: Option<&dyn KeyLookup>,
    artifact: Option<&[u8]>,
    limits: &Limits,
    accepted: &AcceptedProfiles,
    check: BundleCheck<'_>,
) -> ChainReport {
    // The value-level rules (no size step), with the limits' depth.
    let depth = MaxDepth::new(limits.max_nesting_depth() as usize).unwrap_or(MaxDepth::DEFAULT);
    if let Some(code) = pel::check_value(value, depth) {
        return report(false, Some(code), Some(String::new()), *limits);
    }

    // Step 3 (5.4): the top-level object and the bundle version.
    let Some(bundle) = value.as_object() else {
        return report(
            false,
            Some(ErrorCode::InvalidBundle),
            Some(String::new()),
            *limits,
        );
    };
    let version_ok = bundle.get("bundle_version").and_then(Value::as_str) == Some(BUNDLE_VERSION);
    if !version_ok {
        return report(
            false,
            Some(ErrorCode::UnsupportedBundleVersion),
            Some("/bundle_version".to_owned()),
            *limits,
        );
    }

    // Step 4 (5.4): the shape of CPL 5.1, first violation in document
    // order (reference-token order, as the Python reference).
    let findings = shape_findings(bundle);
    if let Some(first) = findings.iter().min_by(|a, b| document_order(&a.0, &b.0)) {
        return report(
            false,
            Some(ErrorCode::InvalidBundle),
            Some(first.0.clone()),
            *limits,
        );
    }

    // Both shapes were checked above; the fail-closed guard is kept.
    let Some(records) = bundle.get("records").and_then(Value::as_array) else {
        return report(
            false,
            Some(ErrorCode::InvalidBundle),
            Some(String::new()),
            *limits,
        );
    };
    let Some(subject_hash) = bundle
        .get("subject")
        .and_then(Value::as_object)
        .and_then(|s| s.get("content_hash"))
        .and_then(Value::as_str)
    else {
        return report(
            false,
            Some(ErrorCode::InvalidBundle),
            Some(String::new()),
            *limits,
        );
    };

    // Step 5 (5.4): the chain verification algorithm (CPL 4.5).
    let (code, path, entries, retroactive, checked) =
        chain(records, store, subject_hash, artifact, limits, accepted);
    let mut out = report(code.is_none(), code, path, *limits);
    out.records = entries;
    out.retroactive_records = retroactive;
    out.artifact_checked = checked;
    if out.valid {
        match check {
            BundleCheck::Default => {}
            BundleCheck::Export { policy, checks } => {
                checks.scope = policy
                    .scope
                    .map(|scope| scope_result(records, &out.records, scope));
                let terminal = records.last().unwrap();
                let terminal_mismatch = policy.terminal.is_some_and(|(id, hash)| {
                    record_id_of(terminal) != Some(id)
                        || record_hash_of(terminal).and_then(Value::as_str) != Some(hash)
                });
                if terminal_mismatch {
                    checks.inventory = Some(InventoryResult {
                        error_code: Some("terminal_mismatch"),
                        missing: Vec::new(),
                        extra: Vec::new(),
                        hash_mismatch: Vec::new(),
                    });
                } else if policy.inventory {
                    checks.inventory = Some(evaluate_inventory(
                        records,
                        &out.records,
                        limits.max_records() - 1,
                    ));
                }
                if policy.coverage {
                    let mut inputs = Vec::new();
                    append_unchecked_inputs(records, &mut inputs);
                    checks.unchecked_inputs = Some(inputs);
                }
            }
            BundleCheck::Scope { policy, result } => {
                *result = Some(scope_result(records, &out.records, policy))
            }
            BundleCheck::Inventory(result) => {
                *result = Some(evaluate_inventory(
                    records,
                    &out.records,
                    limits.max_records() - 1,
                ));
            }
            BundleCheck::Coverage(unchecked_inputs) => {
                append_unchecked_inputs(records, unchecked_inputs);
            }
        }
    }
    out
}

fn append_unchecked_inputs(records: &[Value], unchecked_inputs: &mut Vec<UncheckedInput>) {
    for record in records {
        let record_id = record.get("record_id").and_then(Value::as_str).unwrap();
        let refs = record.get("input_refs").and_then(Value::as_array).unwrap();
        for (input_index, input) in refs.iter().enumerate() {
            let ref_type = input.get("ref_type").and_then(Value::as_str).unwrap();
            if ref_type != "cpl_record" {
                let ref_id = input.get("ref_id").and_then(Value::as_str).unwrap();
                unchecked_inputs.push(UncheckedInput {
                    record_id: record_id.to_owned(),
                    input_index,
                    ref_type: ref_type.to_owned(),
                    ref_id: ref_id.to_owned(),
                });
            }
        }
    }
}

/// The value form of the verification (the public [`crate::chain::verify_bundle_value`]):
/// step 0 resolves the trust (a key-file failure ends here), then the value
/// steps. Never panics: a panic yields the fail-closed `invalid_bundle` at `""`.
fn verify_value(
    value: &Value,
    trust: Trust<'_>,
    artifact: Option<&[u8]>,
    limits: &Limits,
    accepted: &AcceptedProfiles,
) -> ChainReport {
    // Step 0 (5.4): load the key file.
    let Some(resolved) = resolve_trust(trust) else {
        return report(false, Some(ErrorCode::InvalidKeyFile), None, *limits);
    };
    verify_value_store(
        value,
        resolved.lookup(),
        artifact,
        limits,
        accepted,
        BundleCheck::Default,
    )
}

fn verify_bytes(
    bundle: &[u8],
    trust: Trust<'_>,
    artifact: Option<&[u8]>,
    limits: &Limits,
    accepted: &AcceptedProfiles,
    check: BundleCheck<'_>,
) -> ChainReport {
    // Step 0 (5.4): load the key file, before the size and parse steps.
    let Some(resolved) = resolve_trust(trust) else {
        return report(false, Some(ErrorCode::InvalidKeyFile), None, *limits);
    };
    // Step 1 (5.4): the bundle size.
    if bundle.len() as u64 > limits.max_bundle_bytes() {
        return report(
            false,
            Some(ErrorCode::LimitExceeded),
            Some(String::new()),
            *limits,
        );
    }
    // Step 2 (5.4): the strict parse with the limits' depth.
    let depth = MaxDepth::new(limits.max_nesting_depth() as usize).unwrap_or(MaxDepth::DEFAULT);
    let parsed = pel::parse_strict_with_depth(bundle, depth);
    match parsed {
        Ok(value) => {
            // The store is already resolved; pass the borrowed store through
            // so `verify_value`'s step 0 is a no-op for it.
            verify_value_store(&value, resolved.lookup(), artifact, limits, accepted, check)
        }
        Err(error) => report(false, Some(error.code), Some(String::new()), *limits),
    }
}

/// Verify the bundle document `bundle` per CPL 5.4 and return the report
/// (CPL 4.6).
///
/// The steps, in order; the first failure ends verification (fail closed)
/// and is reported, never raised: step 0 loads the key file
/// (`invalid_key_file`); step 1 the bundle size (`limit_exceeded`); step 2
/// the strict parse with the limits' `max_nesting_depth` (the PEL 2.5
/// codes); step 3 the top-level shape and the bundle version; step 4 the
/// bundle shape of CPL 5.1 (`invalid_bundle` /
/// `unsupported_bundle_version`); step 5 the chain verification algorithm
/// of CPL 4.5 with `R = records`, the loaded key file as the trust store
/// (`bundle.keys` never confers trust), `S = subject.content_hash` and the
/// artifact bytes.
///
/// `trust` is the trust argument of step 0; `artifact`, when `Some`, is
/// compared exactly as given (its hash is `H(artifact)`); `limits` are the
/// limits of CPL 4.4 (invalid limits are a caller error, enforced by
/// [`Limits::with`] and [`Limits::from_value`]). Never panics: a panic
/// (which no input should cause) yields the fail-closed `invalid_bundle`
/// at `""`.
pub fn verify_bundle(
    bundle: &[u8],
    trust: Trust<'_>,
    artifact: Option<&[u8]>,
    limits: &Limits,
) -> ChainReport {
    verify_bundle_with(
        bundle,
        trust,
        artifact,
        limits,
        &AcceptedProfiles::default(),
    )
}

/// [`verify_bundle`] accepting the signing profiles in `accepted` besides
/// `signed` (CPL 3.14, 4.5): with `chained-only` accepted, a record that
/// declares it is verified without a signature (its entry has `signed`
/// false); every other record needs one.
pub fn verify_bundle_with(
    bundle: &[u8],
    trust: Trust<'_>,
    artifact: Option<&[u8]>,
    limits: &Limits,
    accepted: &AcceptedProfiles,
) -> ChainReport {
    panic::catch_unwind(AssertUnwindSafe(|| {
        verify_bytes(
            bundle,
            trust,
            artifact,
            limits,
            accepted,
            BundleCheck::Default,
        )
    }))
    .unwrap_or_else(|_| {
        report(
            false,
            Some(ErrorCode::InvalidBundle),
            Some(String::new()),
            *limits,
        )
    })
}

/// Verify a bundle and, on success, list each external input reference.
///
/// The verifier checks each reference as part of the record, but does not
/// compare referenced bytes, even when the subject artifact check succeeds.
/// The CPL 4.6 report is unchanged and serializes separately.
pub fn verify_bundle_with_coverage(
    bundle: &[u8],
    trust: Trust<'_>,
    artifact: Option<&[u8]>,
    limits: &Limits,
    accepted: &AcceptedProfiles,
) -> BundleCoverageReport {
    let mut unchecked_inputs = Vec::new();
    let report = panic::catch_unwind(AssertUnwindSafe(|| {
        verify_bytes(
            bundle,
            trust,
            artifact,
            limits,
            accepted,
            BundleCheck::Coverage(&mut unchecked_inputs),
        )
    }))
    .unwrap_or_else(|_| {
        report(
            false,
            Some(ErrorCode::InvalidBundle),
            Some(String::new()),
            *limits,
        )
    });
    BundleCoverageReport {
        unchecked_inputs: report.valid.then_some(unchecked_inputs),
        report,
    }
}

/// Verify the chain and all selected export checks in a single pass.
pub fn verify_export_policy(
    bundle: &[u8],
    trust: Trust<'_>,
    artifact: Option<&[u8]>,
    limits: &Limits,
    accepted: &AcceptedProfiles,
    policy: &ExportPolicy<'_>,
) -> ExportPolicyReport {
    let mut checks = ExportChecks::default();
    let verification = panic::catch_unwind(AssertUnwindSafe(|| {
        verify_bytes(
            bundle,
            trust,
            artifact,
            limits,
            accepted,
            BundleCheck::Export {
                policy,
                checks: &mut checks,
            },
        )
    }));
    let chain = verification.unwrap_or_else(|_| {
        checks = ExportChecks::default();
        report(
            false,
            Some(ErrorCode::InvalidBundle),
            Some(String::new()),
            *limits,
        )
    });
    ExportPolicyReport {
        valid: chain.valid
            && !checks.scope.as_ref().is_some_and(|scope| !scope.valid)
            && !checks
                .inventory
                .as_ref()
                .is_some_and(|inventory| inventory.error_code.is_some()),
        chain,
        scope: checks.scope,
        inventory: checks.inventory,
        unchecked_inputs: checks.unchecked_inputs,
    }
}

/// Verify a CPL bundle and require the signed export's declared inventory to match its ancestry.
///
/// Only the default signed profile is accepted. A successful inventory check attests to
/// the export's declaration. The relying party establishes what the exporter should include.
pub fn verify_export_inventory(
    bundle: &[u8],
    trust: Trust<'_>,
    artifact: Option<&[u8]>,
    limits: &Limits,
) -> ExportInventoryReport {
    let mut inventory = None;
    let chain = panic::catch_unwind(AssertUnwindSafe(|| {
        verify_bytes(
            bundle,
            trust,
            artifact,
            limits,
            &AcceptedProfiles::default(),
            BundleCheck::Inventory(&mut inventory),
        )
    }))
    .unwrap_or_else(|_| {
        report(
            false,
            Some(ErrorCode::InvalidBundle),
            Some(String::new()),
            *limits,
        )
    });
    let inventory = if chain.valid { inventory } else { None };
    ExportInventoryReport {
        valid: inventory
            .as_ref()
            .is_some_and(|result| result.error_code.is_none()),
        chain,
        inventory,
    }
}

/// Verify the CPL bundle and require the signed application scope to pass.
pub fn verify_scoped_bundle(
    bundle: &[u8],
    trust: Trust<'_>,
    artifact: Option<&[u8]>,
    limits: &Limits,
    accepted: &AcceptedProfiles,
    policy: &BundleScopePolicy<'_>,
) -> ScopedBundleReport {
    let mut scope_policy = None;
    let chain = panic::catch_unwind(AssertUnwindSafe(|| {
        verify_bytes(
            bundle,
            trust,
            artifact,
            limits,
            accepted,
            BundleCheck::Scope {
                policy,
                result: &mut scope_policy,
            },
        )
    }))
    .unwrap_or_else(|_| {
        report(
            false,
            Some(ErrorCode::InvalidBundle),
            Some(String::new()),
            *limits,
        )
    });
    let scope_policy = if chain.valid { scope_policy } else { None };
    ScopedBundleReport {
        valid: chain.valid && scope_policy.as_ref().is_some_and(|result| result.valid),
        chain,
        scope_policy,
    }
}

/// [`verify_bundle`] for an already parsed `bundle`: the size step is
/// skipped, the value-level check ([`pel::check_value`]) with the limits'
/// `max_nesting_depth` takes its place. Never panics: a panic (which no
/// input should cause) yields the fail-closed `invalid_bundle` at `""`.
pub fn verify_bundle_value(
    bundle: &Value,
    trust: Trust<'_>,
    artifact: Option<&[u8]>,
    limits: &Limits,
) -> ChainReport {
    verify_bundle_value_with(
        bundle,
        trust,
        artifact,
        limits,
        &AcceptedProfiles::default(),
    )
}

/// [`verify_bundle_with`] for an already parsed `bundle` (see
/// [`verify_bundle_value`]).
pub fn verify_bundle_value_with(
    bundle: &Value,
    trust: Trust<'_>,
    artifact: Option<&[u8]>,
    limits: &Limits,
    accepted: &AcceptedProfiles,
) -> ChainReport {
    panic::catch_unwind(AssertUnwindSafe(|| {
        verify_value(bundle, trust, artifact, limits, accepted)
    }))
    .unwrap_or_else(|_| {
        report(
            false,
            Some(ErrorCode::InvalidBundle),
            Some(String::new()),
            *limits,
        )
    })
}
