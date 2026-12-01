//! The CPL v0.2 record model (CPL 3).
//!
//! A [`CPLRecord`] is a typed view of one JSON record. [`CPLRecord::from_value`]
//! performs the structural parse of CPL 6.1 and fails with a
//! [`CPLRecordError`] (a CPL 6.3 code and an RFC 6901 path, the same as the
//! Python SDK's `CPLRecord.from_dict`); members the model does not know are
//! kept in `unknown_fields` at every level, so a round-tripped record has
//! identical canonical bytes (PEL 2.3). [`CPLRecord::from_json`] parses
//! strictly with [`pel::parse_strict`] first (PEL 2.2, its code at `""`).
//! [`CPLRecord::create`] builds a record and computes `content_hash` and
//! `record_hash` (PEL 3.2, 3.4).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{ErrorCode, PelError};
use crate::pel;
use crate::signing::{is_valid_timestamp, utc_now_timestamp};
use crate::types::{
    is_extension_name, CPLRecordError, ExecutionEnvironment, Operation, ProducerType, RefType,
    CPL_VERSION,
};
use crate::validator::{
    check_record_model, escape_token, is_hash_key_id, is_record_id, is_sha256_hash,
    is_timestamp_token, Severity,
};
use crate::value::{Map, Value};

fn invalid_field(path: impl Into<String>, message: &str) -> CPLRecordError {
    CPLRecordError::new(ErrorCode::InvalidField, path, message)
}

fn missing_field(path: impl Into<String>) -> CPLRecordError {
    CPLRecordError::new(ErrorCode::MissingField, path, "")
}

fn invalid_timestamp(path: impl Into<String>) -> CPLRecordError {
    CPLRecordError::new(ErrorCode::InvalidTimestamp, path, "")
}

fn required<'m>(data: &'m Map, key: &str, path: &str) -> Result<&'m Value, CPLRecordError> {
    data.get(key).ok_or_else(|| missing_field(path))
}

fn required_str(data: &Map, key: &str, path: &str) -> Result<String, CPLRecordError> {
    match required(data, key, path)? {
        Value::String(s) if !s.is_empty() => Ok(s.clone()),
        _ => Err(invalid_field(path, "expected a non-empty string")),
    }
}

fn required_hash(data: &Map, key: &str, path: &str) -> Result<String, CPLRecordError> {
    match required(data, key, path)? {
        Value::String(s) if is_sha256_hash(s) => Ok(s.clone()),
        _ => Err(invalid_field(path, "expected a sha256: hash value")),
    }
}

fn object<'v>(value: &'v Value, path: &str) -> Result<&'v Map, CPLRecordError> {
    value
        .as_object()
        .ok_or_else(|| invalid_field(path, "expected an object"))
}

fn unknown(data: &Map, known: &[&str]) -> Map {
    data.iter()
        .filter(|(k, _)| !known.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn extend(out: &mut Map, unknown_fields: &Map) {
    for (k, v) in unknown_fields.iter() {
        out.insert(k.clone(), v.clone());
    }
}

fn string_list(items: &[String]) -> Value {
    Value::Array(items.iter().cloned().map(Value::String).collect())
}

// ---------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------

/// A reference to an input that contributed to the output (CPL 3.3).
///
/// `hash` binds the input: the referenced record's `record_hash` for
/// `cpl_record`, the content hash of the exact input bytes otherwise.
#[derive(Clone, Debug, PartialEq)]
pub struct InputRef {
    /// The kind of input.
    pub ref_type: RefType,
    /// Its identifier.
    pub ref_id: String,
    /// Its hash (`sha256:` + 64 hex digits).
    pub hash: String,
    /// Members the model does not define, kept as received.
    pub unknown_fields: Map,
}

impl InputRef {
    /// A reference with no unknown members.
    pub fn new(ref_type: RefType, ref_id: impl Into<String>, hash: impl Into<String>) -> Self {
        InputRef {
            ref_type,
            ref_id: ref_id.into(),
            hash: hash.into(),
            unknown_fields: Map::new(),
        }
    }

    /// A reference to `data` with `hash = content_hash(data)` (PEL 3.2).
    pub fn for_content(ref_type: RefType, ref_id: impl Into<String>, data: &[u8]) -> Self {
        InputRef::new(ref_type, ref_id, pel::content_hash(data))
    }

    /// A `cpl_record` reference to `record`: its `record_id` and
    /// `integrity.record_hash` (CPL 3.7).
    pub fn for_record(record: &CPLRecord) -> Self {
        InputRef::new(
            RefType::CplRecord,
            record.record_id.clone(),
            record.integrity.record_hash.clone(),
        )
    }

    fn from_value(entry: &Value, path: &str) -> Result<Self, CPLRecordError> {
        let entry = object(entry, path)?;
        let ref_type_path = format!("{path}/ref_type");
        let ref_type = match required(entry, "ref_type", &ref_type_path)? {
            Value::String(s) => RefType::coerce(s, &ref_type_path)?,
            _ => return Err(RefType::coerce("", &ref_type_path).unwrap_err()),
        };
        Ok(InputRef {
            ref_type,
            ref_id: required_str(entry, "ref_id", &format!("{path}/ref_id"))?,
            hash: required_hash(entry, "hash", &format!("{path}/hash"))?,
            unknown_fields: unknown(entry, &["ref_type", "ref_id", "hash"]),
        })
    }

    fn to_value(&self) -> Value {
        let mut out = Map::new();
        out.insert("ref_type", Value::from(self.ref_type.as_str()));
        out.insert("ref_id", Value::from(self.ref_id.as_str()));
        out.insert("hash", Value::from(self.hash.as_str()));
        extend(&mut out, &self.unknown_fields);
        Value::Object(out)
    }
}

/// A provider-log correlation reference (CPL 3.5).
#[derive(Clone, Debug, PartialEq)]
pub struct ProviderRef {
    /// The provider.
    pub provider: String,
    /// The provider's request identifier.
    pub request_id: String,
    /// Members the model does not define, kept as received.
    pub unknown_fields: Map,
}

impl ProviderRef {
    /// A reference with no unknown members.
    pub fn new(provider: impl Into<String>, request_id: impl Into<String>) -> Self {
        ProviderRef {
            provider: provider.into(),
            request_id: request_id.into(),
            unknown_fields: Map::new(),
        }
    }
}

/// Who or what produced the output (CPL 3.2); every member is required.
#[derive(Clone, Debug, PartialEq)]
pub struct Origin {
    /// The producer type.
    pub producer_type: ProducerType,
    /// The producer identifier.
    pub producer_id: String,
    /// The producer version.
    pub producer_version: String,
    /// Where execution occurred.
    pub execution_environment: ExecutionEnvironment,
    /// Members the model does not define, kept as received.
    pub unknown_fields: Map,
}

impl Origin {
    /// An origin block with no unknown members.
    pub fn new(
        producer_type: ProducerType,
        producer_id: impl Into<String>,
        producer_version: impl Into<String>,
        execution_environment: ExecutionEnvironment,
    ) -> Self {
        Origin {
            producer_type,
            producer_id: producer_id.into(),
            producer_version: producer_version.into(),
            execution_environment,
            unknown_fields: Map::new(),
        }
    }

    fn from_value(data: &Value) -> Result<Self, CPLRecordError> {
        const PATH: &str = "/origin";
        let data = object(data, PATH)?;
        let pt_path = "/origin/producer_type";
        let producer_type = match required(data, "producer_type", pt_path)? {
            Value::String(s) => ProducerType::coerce(s, pt_path)?,
            _ => return Err(ProducerType::coerce("", pt_path).unwrap_err()),
        };
        let producer_id = required_str(data, "producer_id", "/origin/producer_id")?;
        let producer_version = required_str(data, "producer_version", "/origin/producer_version")?;
        let env_path = "/origin/execution_environment";
        let execution_environment = match required(data, "execution_environment", env_path)? {
            Value::String(s) => ExecutionEnvironment::coerce(s, env_path)?,
            _ => return Err(ExecutionEnvironment::coerce("", env_path).unwrap_err()),
        };
        Ok(Origin {
            producer_type,
            producer_id,
            producer_version,
            execution_environment,
            unknown_fields: unknown(
                data,
                &[
                    "producer_type",
                    "producer_id",
                    "producer_version",
                    "execution_environment",
                ],
            ),
        })
    }

    fn to_value(&self) -> Value {
        let mut out = Map::new();
        out.insert("producer_type", Value::from(self.producer_type.as_str()));
        out.insert("producer_id", Value::from(self.producer_id.as_str()));
        out.insert(
            "producer_version",
            Value::from(self.producer_version.as_str()),
        );
        out.insert(
            "execution_environment",
            Value::from(self.execution_environment.as_str()),
        );
        extend(&mut out, &self.unknown_fields);
        Value::Object(out)
    }
}

/// The operation performed (CPL 3.4).
///
/// `parameters` is stored exactly as hashed (PEL 3.3); the prompt hashes
/// are present only when the respective prompt existed.
#[derive(Clone, Debug, PartialEq)]
pub struct Transformation {
    /// The operation.
    pub operation: Operation,
    /// H(JCS(parameters)), or the empty hash when `parameters` is absent.
    pub parameters_hash: String,
    /// The parameter object, exactly as hashed.
    pub parameters: Option<Map>,
    /// Hash of the system prompt (PEL 3.6).
    pub system_prompt_hash: Option<String>,
    /// Hash of the input prompt (PEL 3.6).
    pub input_hash: Option<String>,
    /// `sha256` or `hmac-sha256`.
    pub hash_alg: Option<String>,
    /// Identifier of the HMAC key (required in `hmac-sha256` mode).
    pub hash_key_id: Option<String>,
    /// Human-readable description.
    pub description: Option<String>,
    /// Members the model does not define, kept as received.
    pub unknown_fields: Map,
}

impl Transformation {
    /// A transformation with only the required members.
    pub fn new(operation: Operation, parameters_hash: impl Into<String>) -> Self {
        Transformation {
            operation,
            parameters_hash: parameters_hash.into(),
            parameters: None,
            system_prompt_hash: None,
            input_hash: None,
            hash_alg: None,
            hash_key_id: None,
            description: None,
            unknown_fields: Map::new(),
        }
    }

    fn from_value(data: &Value) -> Result<Self, CPLRecordError> {
        const P: &str = "/transformation";
        let data = object(data, P)?;
        let op_path = "/transformation/operation";
        let operation = match required(data, "operation", op_path)? {
            Value::String(s) => Operation::coerce(s, op_path)?,
            _ => return Err(Operation::coerce("", op_path).unwrap_err()),
        };
        let parameters_hash =
            required_hash(data, "parameters_hash", "/transformation/parameters_hash")?;
        let parameters = match data.get("parameters") {
            None => None,
            Some(Value::Object(m)) => Some(m.clone()),
            Some(_) => {
                return Err(invalid_field(
                    format!("{P}/parameters"),
                    "expected an object",
                ))
            }
        };
        let optional_nonempty = |key: &str| -> Result<Option<String>, CPLRecordError> {
            match data.get(key) {
                None => Ok(None),
                Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
                Some(_) => Err(invalid_field(
                    format!("{P}/{key}"),
                    "expected a non-empty string",
                )),
            }
        };
        let system_prompt_hash = optional_nonempty("system_prompt_hash")?;
        let input_hash = optional_nonempty("input_hash")?;
        let hash_alg = match data.get("hash_alg") {
            None => None,
            Some(Value::String(s)) if s == "sha256" || s == "hmac-sha256" => Some(s.clone()),
            Some(_) => {
                return Err(invalid_field(
                    format!("{P}/hash_alg"),
                    "expected sha256 or hmac-sha256",
                ))
            }
        };
        let hash_key_id = match data.get("hash_key_id") {
            None => None,
            Some(Value::String(s)) if is_hash_key_id(s) => Some(s.clone()),
            Some(_) => {
                return Err(invalid_field(
                    format!("{P}/hash_key_id"),
                    "expected a key identifier string",
                ))
            }
        };
        let description = match data.get("description") {
            None => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(invalid_field(
                    format!("{P}/description"),
                    "expected a string",
                ))
            }
        };
        Ok(Transformation {
            operation,
            parameters_hash,
            parameters,
            system_prompt_hash,
            input_hash,
            hash_alg,
            hash_key_id,
            description,
            unknown_fields: unknown(
                data,
                &[
                    "operation",
                    "parameters_hash",
                    "parameters",
                    "system_prompt_hash",
                    "input_hash",
                    "hash_alg",
                    "hash_key_id",
                    "description",
                ],
            ),
        })
    }

    fn to_value(&self) -> Value {
        let mut out = Map::new();
        out.insert("operation", Value::from(self.operation.as_str()));
        out.insert(
            "parameters_hash",
            Value::from(self.parameters_hash.as_str()),
        );
        if let Some(p) = &self.parameters {
            out.insert("parameters", Value::Object(p.clone()));
        }
        for (key, value) in [
            ("system_prompt_hash", &self.system_prompt_hash),
            ("input_hash", &self.input_hash),
            ("hash_alg", &self.hash_alg),
            ("hash_key_id", &self.hash_key_id),
            ("description", &self.description),
        ] {
            if let Some(v) = value {
                out.insert(key, Value::from(v.as_str()));
            }
        }
        extend(&mut out, &self.unknown_fields);
        Value::Object(out)
    }
}

/// Explicit model parameters (CPL 3.4); a helper, not a record member.
/// [`Parameters::to_map`] omits the `None` members and an empty
/// `stop_sequences` or `provider_specific`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Parameters {
    /// 0 to 2.
    pub temperature: Option<f64>,
    /// 0 to 1.
    pub top_p: Option<f64>,
    /// A non-negative integer.
    pub top_k: Option<i64>,
    /// A positive integer.
    pub max_tokens: Option<i64>,
    /// An integer.
    pub seed: Option<i64>,
    /// Stop sequences.
    pub stop_sequences: Vec<String>,
    /// Provider-specific parameters.
    pub provider_specific: Map,
}

impl Parameters {
    /// The parameter object.
    pub fn to_map(&self) -> Map {
        let mut out = Map::new();
        if let Some(v) = self.temperature {
            out.insert("temperature", Value::Float(v));
        }
        if let Some(v) = self.top_p {
            out.insert("top_p", Value::Float(v));
        }
        for (key, value) in [
            ("top_k", self.top_k),
            ("max_tokens", self.max_tokens),
            ("seed", self.seed),
        ] {
            if let Some(v) = value {
                out.insert(key, Value::Int(v));
            }
        }
        if !self.stop_sequences.is_empty() {
            out.insert("stop_sequences", string_list(&self.stop_sequences));
        }
        if !self.provider_specific.is_empty() {
            out.insert(
                "provider_specific",
                Value::Object(self.provider_specific.clone()),
            );
        }
        out
    }
}

/// Optional additional metadata (CPL 3.5); `None` members are absent.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Context {
    /// Models that contributed.
    pub models_used: Option<Vec<String>>,
    /// Datasets that were used.
    pub datasets: Option<Vec<String>>,
    /// Planning documents that were used.
    pub planning_docs: Option<Vec<String>>,
    /// Memory systems accessed.
    pub memory_sources: Option<Vec<String>>,
    /// Tools that were called.
    pub tools_invoked: Option<Vec<String>>,
    /// Provider-log correlation references.
    pub provider_refs: Option<Vec<ProviderRef>>,
    /// Members the model does not define, kept as received.
    pub unknown_fields: Map,
}

const CONTEXT_LISTS: [&str; 5] = [
    "models_used",
    "datasets",
    "planning_docs",
    "memory_sources",
    "tools_invoked",
];

impl Context {
    fn lists(&self) -> [&Option<Vec<String>>; 5] {
        [
            &self.models_used,
            &self.datasets,
            &self.planning_docs,
            &self.memory_sources,
            &self.tools_invoked,
        ]
    }

    fn from_value(data: &Value) -> Result<Self, CPLRecordError> {
        let data = object(data, "/context")?;
        let mut lists: Vec<Option<Vec<String>>> = Vec::with_capacity(5);
        for key in CONTEXT_LISTS {
            lists.push(match data.get(key) {
                None => None,
                Some(value) => {
                    let items = value
                        .as_array()
                        .and_then(|items| {
                            items
                                .iter()
                                .map(|i| i.as_str().map(str::to_owned))
                                .collect::<Option<Vec<_>>>()
                        })
                        .ok_or_else(|| {
                            invalid_field(format!("/context/{key}"), "expected an array of strings")
                        })?;
                    Some(items)
                }
            });
        }
        let provider_refs = match data.get("provider_refs") {
            None => None,
            Some(entries) => {
                let entries = entries
                    .as_array()
                    .ok_or_else(|| invalid_field("/context/provider_refs", "expected an array"))?;
                let mut refs = Vec::with_capacity(entries.len());
                for (index, entry) in entries.iter().enumerate() {
                    let path = format!("/context/provider_refs/{index}");
                    let entry = object(entry, &path)?;
                    refs.push(ProviderRef {
                        provider: required_str(entry, "provider", &format!("{path}/provider"))?,
                        request_id: required_str(
                            entry,
                            "request_id",
                            &format!("{path}/request_id"),
                        )?,
                        unknown_fields: unknown(entry, &["provider", "request_id"]),
                    });
                }
                Some(refs)
            }
        };
        let mut known = CONTEXT_LISTS.to_vec();
        known.push("provider_refs");
        let mut lists = lists.into_iter();
        let mut next = || lists.next().flatten();
        Ok(Context {
            models_used: next(),
            datasets: next(),
            planning_docs: next(),
            memory_sources: next(),
            tools_invoked: next(),
            provider_refs,
            unknown_fields: unknown(data, &known),
        })
    }

    fn to_value(&self) -> Value {
        let mut out = Map::new();
        for (key, list) in CONTEXT_LISTS.iter().zip(self.lists()) {
            if let Some(items) = list {
                out.insert(*key, string_list(items));
            }
        }
        if let Some(refs) = &self.provider_refs {
            let refs = refs
                .iter()
                .map(|r| {
                    let mut entry = Map::new();
                    entry.insert("provider", Value::from(r.provider.as_str()));
                    entry.insert("request_id", Value::from(r.request_id.as_str()));
                    extend(&mut entry, &r.unknown_fields);
                    Value::Object(entry)
                })
                .collect();
            out.insert("provider_refs", Value::Array(refs));
        }
        extend(&mut out, &self.unknown_fields);
        Value::Object(out)
    }
}

/// The signature object (CPL 3.6, PEL 4).
#[derive(Clone, Debug, PartialEq)]
pub struct Signature {
    /// `ed25519` in v0.2.
    pub algorithm: String,
    /// The signing key's identifier (PEL 4.2).
    pub key_id: String,
    /// The claimed signer.
    pub signer_id: String,
    /// The claimed signing time (CPL 3.1).
    pub signed_at: String,
    /// The unpadded base64url signature.
    pub value: String,
    /// An RFC 3161 time-stamp token (base64url), when present.
    pub timestamp_token: Option<String>,
    /// Members the model does not define, kept as received.
    pub unknown_fields: Map,
}

const SIGNATURE_MEMBERS: [&str; 6] = [
    "algorithm",
    "key_id",
    "signer_id",
    "signed_at",
    "value",
    "timestamp_token",
];

impl Signature {
    /// Parse a signature object (the checks of `CPLRecord.from_dict` for
    /// `integrity.signature`, with paths below `/integrity/signature`).
    pub fn from_value(data: &Value) -> Result<Self, CPLRecordError> {
        const P: &str = "/integrity/signature";
        let data = object(data, P)?;
        let algorithm = required_str(data, "algorithm", &format!("{P}/algorithm"))?;
        let key_id = required_str(data, "key_id", &format!("{P}/key_id"))?;
        let signer_id = required_str(data, "signer_id", &format!("{P}/signer_id"))?;
        let signed_at = required_str(data, "signed_at", &format!("{P}/signed_at"))?;
        if !is_valid_timestamp(&signed_at) {
            return Err(invalid_timestamp(format!("{P}/signed_at")));
        }
        let value = required_str(data, "value", &format!("{P}/value"))?;
        let timestamp_token = match data.get("timestamp_token") {
            None => None,
            Some(Value::String(s)) if is_timestamp_token(s) => Some(s.clone()),
            Some(_) => {
                return Err(invalid_field(
                    format!("{P}/timestamp_token"),
                    "expected a base64url time-stamp token of at least 64 characters",
                ))
            }
        };
        Ok(Signature {
            algorithm,
            key_id,
            signer_id,
            signed_at,
            value,
            timestamp_token,
            unknown_fields: unknown(data, &SIGNATURE_MEMBERS),
        })
    }

    /// The signature object.
    pub fn to_value(&self) -> Value {
        let mut out = Map::new();
        out.insert("algorithm", Value::from(self.algorithm.as_str()));
        out.insert("key_id", Value::from(self.key_id.as_str()));
        out.insert("signer_id", Value::from(self.signer_id.as_str()));
        out.insert("signed_at", Value::from(self.signed_at.as_str()));
        out.insert("value", Value::from(self.value.as_str()));
        if let Some(token) = &self.timestamp_token {
            out.insert("timestamp_token", Value::from(token.as_str()));
        }
        extend(&mut out, &self.unknown_fields);
        Value::Object(out)
    }
}

/// Cryptographic integrity data (CPL 3.6).
#[derive(Clone, Debug, PartialEq)]
pub struct Integrity {
    /// H(content) (PEL 3.2).
    pub content_hash: String,
    /// H(JCS(R')) (PEL 3.4).
    pub record_hash: String,
    /// The signature object, when signed.
    pub signature: Option<Signature>,
    /// Members the model does not define, kept as received.
    pub unknown_fields: Map,
}

impl Integrity {
    fn from_value(data: &Value) -> Result<Self, CPLRecordError> {
        let data = object(data, "/integrity")?;
        let content_hash = required_hash(data, "content_hash", "/integrity/content_hash")?;
        let record_hash = required_hash(data, "record_hash", "/integrity/record_hash")?;
        let signature = match data.get("signature") {
            None => None,
            Some(value) => Some(Signature::from_value(value)?),
        };
        Ok(Integrity {
            content_hash,
            record_hash,
            signature,
            unknown_fields: unknown(data, &["content_hash", "record_hash", "signature"]),
        })
    }

    fn to_value(&self) -> Value {
        let mut out = Map::new();
        out.insert("content_hash", Value::from(self.content_hash.as_str()));
        out.insert("record_hash", Value::from(self.record_hash.as_str()));
        if let Some(signature) = &self.signature {
            out.insert("signature", signature.to_value());
        }
        extend(&mut out, &self.unknown_fields);
        Value::Object(out)
    }
}

// ---------------------------------------------------------------------------
// The record
// ---------------------------------------------------------------------------

/// A CPL v0.2 provenance record (CPL 3).
///
/// The required members are `cpl_version`, `record_id`, `timestamp_utc`,
/// `origin`, `input_refs`, `transformation` and `integrity`; `context` and
/// `extensions` are optional. `input_refs` is the single source of truth
/// for linkage (CPL 3.3).
#[derive(Clone, Debug, PartialEq)]
pub struct CPLRecord {
    /// `"0.2"`.
    pub cpl_version: String,
    /// `cpl:` + a version-4 UUID.
    pub record_id: String,
    /// Creation time (CPL 3.1).
    pub timestamp_utc: String,
    /// The producer block.
    pub origin: Origin,
    /// The transformation block.
    pub transformation: Transformation,
    /// The integrity block.
    pub integrity: Integrity,
    /// References to inputs.
    pub input_refs: Vec<InputRef>,
    /// The optional context block.
    pub context: Option<Context>,
    /// The optional extensions object (CPL 3.9).
    pub extensions: Option<Map>,
    /// Members the model does not define, kept as received.
    pub unknown_fields: Map,
}

/// The optional arguments of [`CPLRecord::create`].
#[derive(Clone, Debug, Default)]
pub struct CreateOptions<'a> {
    /// References to inputs, following the parent references.
    pub input_refs: Vec<InputRef>,
    /// The context block.
    pub context: Option<Context>,
    /// Parent records, each referenced as `cpl_record` (first).
    pub parent_records: &'a [CPLRecord],
    /// The extensions object (non-empty, CPL 3.9 names).
    pub extensions: Option<Map>,
    /// A fixed record id (default: a fresh version-4 UUID).
    pub record_id: Option<String>,
    /// A fixed creation time (default: now, UTC, millisecond precision).
    pub timestamp_utc: Option<String>,
    /// Check the record built against the closed record model before it is
    /// hashed (as the emitter always does).
    pub validate: bool,
}

const TOP_LEVEL: [&str; 9] = [
    "cpl_version",
    "record_id",
    "timestamp_utc",
    "origin",
    "input_refs",
    "transformation",
    "integrity",
    "context",
    "extensions",
];

impl CPLRecord {
    /// Parse and structurally validate a record value (CPL 6.1).
    ///
    /// The checks run in the order of the reference SDK and the first
    /// failure is returned: `invalid_field` at `""` for a non-object,
    /// `unsupported_version`, `record_id`, `timestamp_utc`, `origin`,
    /// `input_refs` (then `duplicate_input_ref` at `/input_refs/<j>` for
    /// the first repeated `(ref_type, ref_id)`), `transformation`,
    /// `integrity`, `context` and `extensions` (`invalid_field` at
    /// `/extensions/<name>` for the first malformed name in UTF-16 order).
    /// Unknown members are kept, never rejected.
    pub fn from_value(value: &Value) -> Result<Self, CPLRecordError> {
        let data = object(value, "")?;
        if data.get("cpl_version").and_then(Value::as_str) != Some(CPL_VERSION) {
            return Err(CPLRecordError::new(
                ErrorCode::UnsupportedVersion,
                "/cpl_version",
                "",
            ));
        }
        let record_id = required_str(data, "record_id", "/record_id")?;
        if !is_record_id(&record_id) {
            return Err(invalid_field("/record_id", "expected cpl:<version-4 uuid>"));
        }
        let timestamp_utc = required_str(data, "timestamp_utc", "/timestamp_utc")?;
        if !is_valid_timestamp(&timestamp_utc) {
            return Err(invalid_timestamp("/timestamp_utc"));
        }
        let origin = Origin::from_value(required(data, "origin", "/origin")?)?;
        let entries = required(data, "input_refs", "/input_refs")?
            .as_array()
            .ok_or_else(|| invalid_field("/input_refs", "expected an array"))?;
        let input_refs = entries
            .iter()
            .enumerate()
            .map(|(i, e)| InputRef::from_value(e, &format!("/input_refs/{i}")))
            .collect::<Result<Vec<_>, _>>()?;
        check_duplicate_refs(&input_refs)?;
        let transformation =
            Transformation::from_value(required(data, "transformation", "/transformation")?)?;
        let integrity = Integrity::from_value(required(data, "integrity", "/integrity")?)?;
        let context = match data.get("context") {
            None => None,
            Some(v) => Some(Context::from_value(v)?),
        };
        let extensions = match data.get("extensions") {
            None => None,
            Some(v) => Some(check_extensions(v)?.clone()),
        };
        Ok(CPLRecord {
            cpl_version: CPL_VERSION.to_owned(),
            record_id,
            timestamp_utc,
            origin,
            transformation,
            integrity,
            input_refs,
            context,
            extensions,
            unknown_fields: unknown(data, &TOP_LEVEL),
        })
    }

    /// Parse the record text strictly (PEL 2.2; the PEL 2.5 code at `""`),
    /// then [`CPLRecord::from_value`].
    pub fn from_json(text: impl AsRef<[u8]>) -> Result<Self, CPLRecordError> {
        let value =
            pel::parse_strict(text).map_err(|e| CPLRecordError::new(e.code, "", e.message))?;
        CPLRecord::from_value(&value)
    }

    /// The record as a JSON value with exactly the present members (known
    /// members first, then the unknown ones, at every level).
    pub fn to_value(&self) -> Value {
        let mut out = Map::new();
        out.insert("cpl_version", Value::from(self.cpl_version.as_str()));
        out.insert("record_id", Value::from(self.record_id.as_str()));
        out.insert("timestamp_utc", Value::from(self.timestamp_utc.as_str()));
        out.insert("origin", self.origin.to_value());
        out.insert(
            "input_refs",
            Value::Array(self.input_refs.iter().map(InputRef::to_value).collect()),
        );
        out.insert("transformation", self.transformation.to_value());
        out.insert("integrity", self.integrity.to_value());
        if let Some(context) = &self.context {
            out.insert("context", context.to_value());
        }
        if let Some(extensions) = &self.extensions {
            out.insert("extensions", Value::Object(extensions.clone()));
        }
        extend(&mut out, &self.unknown_fields);
        Value::Object(out)
    }

    fn to_map(&self) -> Map {
        match self.to_value() {
            Value::Object(map) => map,
            _ => Map::new(),
        }
    }

    /// The RFC 8785 canonical JSON of the record (PEL 2.1). Fails only for
    /// a record built with values that cannot be canonicalized (a
    /// non-finite float, an integer beyond 2^53 - 1, nesting deeper than 256).
    pub fn to_canonical_json(&self) -> Result<String, PelError> {
        let bytes = pel::canonicalize(&self.to_value())?;
        String::from_utf8(bytes)
            .map_err(|_| PelError::new(ErrorCode::InvalidJson, "canonical output is not UTF-8"))
    }

    /// Create a record with computed integrity (CPL 3, PEL 3.2 and 3.4).
    ///
    /// Fails, before hashing, with `invalid_field` at `/record_id`,
    /// `invalid_timestamp` at `/timestamp_utc`, `invalid_field` at
    /// `/extensions` (empty) or `/extensions/<name>`, or
    /// `duplicate_input_ref` at `/input_refs/<j>` (parent references
    /// first); with `options.validate`, also with the first error finding
    /// of [`check_record_model`] on the record built. A value that cannot
    /// be canonicalized fails with its PEL code at `""`.
    pub fn create(
        origin: Origin,
        transformation: Transformation,
        content: &[u8],
        options: CreateOptions<'_>,
    ) -> Result<Self, CPLRecordError> {
        let record_id = options.record_id.unwrap_or_else(new_record_id);
        if !is_record_id(&record_id) {
            return Err(invalid_field("/record_id", "expected cpl:<version-4 uuid>"));
        }
        let timestamp_utc = options.timestamp_utc.unwrap_or_else(utc_now_timestamp);
        if !is_valid_timestamp(&timestamp_utc) {
            return Err(invalid_timestamp("/timestamp_utc"));
        }
        if let Some(extensions) = &options.extensions {
            check_extensions(&Value::Object(extensions.clone()))?;
        }
        let mut input_refs: Vec<InputRef> = options
            .parent_records
            .iter()
            .map(InputRef::for_record)
            .collect();
        input_refs.extend(options.input_refs);
        check_duplicate_refs(&input_refs)?;
        let mut record = CPLRecord {
            cpl_version: CPL_VERSION.to_owned(),
            record_id,
            timestamp_utc,
            origin,
            transformation,
            integrity: Integrity {
                content_hash: pel::content_hash(content),
                record_hash: pel::EMPTY_HASH.to_owned(),
                signature: None,
                unknown_fields: Map::new(),
            },
            input_refs,
            context: options.context,
            extensions: options.extensions,
            unknown_fields: Map::new(),
        };
        let provisional = record.to_value();
        if options.validate {
            if let Some(first) = check_record_model(&provisional)
                .into_iter()
                .find(|f| f.severity == Severity::Error)
            {
                return Err(CPLRecordError::new(first.code, first.path, ""));
            }
        }
        let map = provisional.as_object().cloned().unwrap_or_default();
        record.integrity.record_hash = pel::record_hash(&map)?;
        Ok(record)
    }

    /// A copy with `signature` attached (the `record_hash` does not change).
    pub fn with_signature(&self, signature: Signature) -> CPLRecord {
        let mut record = self.clone();
        record.integrity.signature = Some(signature);
        record
    }

    /// A copy with the signature object `signature` attached, parsed with
    /// the checks of [`Signature::from_value`].
    pub fn with_signature_object(&self, signature: &Map) -> Result<CPLRecord, CPLRecordError> {
        let signature = Signature::from_value(&Value::Object(signature.clone()))?;
        Ok(self.with_signature(signature))
    }

    /// The record hash of this record (PEL 3.4).
    pub fn compute_record_hash(&self) -> Result<String, PelError> {
        pel::record_hash(&self.to_map())
    }

    /// True when `integrity.record_hash` equals the recomputed hash.
    pub fn verify_record_hash(&self) -> bool {
        self.compute_record_hash()
            .is_ok_and(|h| h == self.integrity.record_hash)
    }

    /// True when `integrity.content_hash` covers `content` (PEL 3.2).
    pub fn verify_integrity(&self, content: &[u8]) -> bool {
        self.integrity.content_hash == pel::content_hash(content)
    }

    /// The CPL coordinate `(cpl_version, record_id, record_hash)`.
    pub fn coordinate(&self) -> (&str, &str, &str) {
        (
            &self.cpl_version,
            &self.record_id,
            &self.integrity.record_hash,
        )
    }
}

fn check_duplicate_refs(refs: &[InputRef]) -> Result<(), CPLRecordError> {
    let mut seen: Vec<(&str, &str)> = Vec::with_capacity(refs.len());
    for (index, r) in refs.iter().enumerate() {
        let key = (r.ref_type.as_str(), r.ref_id.as_str());
        if seen.contains(&key) {
            return Err(CPLRecordError::new(
                ErrorCode::DuplicateInputRef,
                format!("/input_refs/{index}"),
                "duplicate (ref_type, ref_id) pair",
            ));
        }
        seen.push(key);
    }
    Ok(())
}

/// A non-empty object whose member names all match `x-<vendor>-<name>`;
/// otherwise `invalid_field` at `/extensions` or at the first malformed
/// name's pointer (UTF-16 code-unit order).
fn check_extensions(value: &Value) -> Result<&Map, CPLRecordError> {
    let map = match value {
        Value::Object(map) if !map.is_empty() => map,
        _ => return Err(invalid_field("/extensions", "expected a non-empty object")),
    };
    let first_bad = map
        .keys()
        .filter(|k| !is_extension_name(k))
        .min_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    match first_bad {
        None => Ok(map),
        Some(name) => Err(invalid_field(
            format!("/extensions/{}", escape_token(name)),
            "member names must match x-<vendor>-<name>",
        )),
    }
}

/// A fresh `cpl:` + version-4 UUID. The 122 random bits come from the
/// standard library's randomly keyed SipHash (`RandomState`), mixed with
/// the time and a counter: unique, not secret.
pub fn new_record_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    let word = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u128(nanos);
        h.write_u64(count);
        h.write_u64(salt);
        h.finish()
    };
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&word(1).to_le_bytes());
    bytes[8..].copy_from_slice(&word(2).to_le_bytes());
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    let h = pel::hex(&bytes);
    format!(
        "cpl:{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_record_ids_are_v4_and_distinct() {
        let a = new_record_id();
        let b = new_record_id();
        assert!(is_record_id(&a), "{a}");
        assert!(is_record_id(&b), "{b}");
        assert_ne!(a, b);
    }

    #[test]
    fn parameters_helper_omits_absent_members() {
        let p = Parameters {
            temperature: Some(0.5),
            max_tokens: Some(10),
            ..Parameters::default()
        };
        let m = p.to_map();
        assert_eq!(m.keys().collect::<Vec<_>>(), ["temperature", "max_tokens"]);
        assert!(Parameters::default().to_map().is_empty());
    }
}
