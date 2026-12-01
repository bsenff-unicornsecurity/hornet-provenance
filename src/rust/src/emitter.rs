//! The CPL v0.2 emitter (the Python SDK's `CPLEmitter`).
//!
//! [`CPLEmitter::emit`] coerces the vocabulary arguments (CPL 3.2, 3.4;
//! extension values where allowed), computes `parameters_hash` and the
//! prompt hashes (PEL 3.3, 3.6), and builds the record with
//! [`CPLRecord::create`] with validation on: anything outside the closed
//! record model fails with its code and path *before* the record is hashed
//! or signed, so nothing invalid is emitted. An optional [`RecordSigner`]
//! then attaches the PEL signature block (PEL 4.3).

use crate::error::{ErrorCode, PelError};
use crate::pel;
use crate::record::{
    CPLRecord, Context, CreateOptions, InputRef, Origin, ProviderRef, Transformation,
};
use crate::signing::{
    b64url_encode, derive_public_key, is_valid_timestamp, key_id_for, sign_ed25519, signing_input,
    utc_now_timestamp,
};
use crate::types::{CPLRecordError, ExecutionEnvironment, Operation, ProducerType};
use crate::value::{Map, Value};

/// Produces the signature object of an unsigned record.
pub trait RecordSigner {
    /// The signature object (`algorithm`, `key_id`, `signer_id`,
    /// `signed_at`, `value`) for `record`, which is attached verbatim.
    fn signature_for(&self, record: &Map) -> Result<Map, PelError>;
}

/// An Ed25519 signer (the Python SDK's `Signer.signature_for`).
#[derive(Clone)]
pub struct Ed25519Signer {
    seed: String,
    signer_id: String,
    key_id: String,
    public_key: String,
    /// A fixed `signed_at`; `None` signs with the current time.
    pub signed_at: Option<String>,
}

impl std::fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519Signer")
            .field("signer_id", &self.signer_id)
            .field("key_id", &self.key_id)
            .field("signed_at", &self.signed_at)
            .finish_non_exhaustive()
    }
}

impl Ed25519Signer {
    /// A signer from a base64url 32-byte seed. Fails with
    /// `invalid_argument` for a malformed seed or an empty `signer_id`.
    pub fn new(seed_b64url: &str, signer_id: &str) -> Result<Self, PelError> {
        let public_key = derive_public_key(seed_b64url)?;
        if signer_id.is_empty() {
            return Err(PelError::new(
                ErrorCode::InvalidArgument,
                "signer_id must be a non-empty string",
            ));
        }
        Ok(Ed25519Signer {
            seed: seed_b64url.to_owned(),
            signer_id: signer_id.to_owned(),
            key_id: key_id_for(&public_key)?,
            public_key,
            signed_at: None,
        })
    }

    /// This signer with a fixed `signed_at`.
    pub fn with_signed_at(mut self, signed_at: impl Into<String>) -> Self {
        self.signed_at = Some(signed_at.into());
        self
    }

    /// The key identifier (PEL 4.2).
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The base64url public key.
    pub fn public_key(&self) -> &str {
        &self.public_key
    }

    /// The signer identifier.
    pub fn signer_id(&self) -> &str {
        &self.signer_id
    }
}

impl RecordSigner for Ed25519Signer {
    /// Fails with `invalid_argument` when the record has no `integrity`
    /// object, already carries a signature, or its `record_hash` differs
    /// from the recomputed one, or when `signed_at` is not a CPL 3.1
    /// timestamp.
    fn signature_for(&self, record: &Map) -> Result<Map, PelError> {
        let bad = |message: &str| PelError::new(ErrorCode::InvalidArgument, message);
        let integrity = record
            .get("integrity")
            .and_then(Value::as_object)
            .ok_or_else(|| bad("signature_for expects a record with an integrity object"))?;
        if integrity.contains_key("signature") {
            return Err(bad("record already has a signature"));
        }
        let recomputed = pel::record_hash(record)
            .map_err(|e| PelError::new(ErrorCode::InvalidArgument, e.message))?;
        if integrity.get("record_hash").and_then(Value::as_str) != Some(recomputed.as_str()) {
            return Err(bad(
                "integrity.record_hash does not equal the hash recomputed over the record",
            ));
        }
        let signed_at = self.signed_at.clone().unwrap_or_else(utc_now_timestamp);
        if !is_valid_timestamp(&signed_at) {
            return Err(bad("signed_at is not a valid CPL 3.1 timestamp"));
        }
        let mut fields = Map::new();
        fields.insert("algorithm", Value::from("ed25519"));
        fields.insert("key_id", Value::from(self.key_id.as_str()));
        fields.insert("signer_id", Value::from(self.signer_id.as_str()));
        fields.insert("signed_at", Value::String(signed_at));
        let mut signing_integrity = integrity.clone();
        signing_integrity.insert("signature", Value::Object(fields.clone()));
        let mut signing_record = record.clone();
        signing_record.insert("integrity", Value::Object(signing_integrity));
        let signature = sign_ed25519(&self.seed, &signing_input(&signing_record)?)?;
        fields.insert("value", Value::String(b64url_encode(&signature)));
        Ok(fields)
    }
}

/// The arguments of [`CPLEmitter::emit`]. Vocabulary members are strings
/// (a vocabulary enum's `as_str()`, or an extension value) and are coerced
/// by `emit`.
#[derive(Clone, Default)]
pub struct EmitRequest<'a> {
    /// Type of producer (CPL 3.2; extension values allowed).
    pub producer_type: String,
    /// Identifier of the producer.
    pub producer_id: String,
    /// The transformation (CPL 3.4; extension values allowed).
    pub operation: String,
    /// The output content: hashed, not stored.
    pub content: Vec<u8>,
    /// Version of the producer (`"unknown"` when `None`).
    pub producer_version: Option<String>,
    /// Where execution occurred (the emitter default when `None`).
    pub execution_environment: Option<String>,
    /// Model parameters, stored exactly as given and covered by
    /// `parameters_hash` (see [`crate::record::Parameters::to_map`]).
    pub parameters: Option<Map>,
    /// Description of the transformation.
    pub description: Option<String>,
    /// References to inputs, following the parent references.
    pub input_refs: Vec<InputRef>,
    /// Parent records, each referenced as `cpl_record`.
    pub parent_records: &'a [CPLRecord],
    /// Models that contributed.
    pub models_used: Option<Vec<String>>,
    /// Tools that were called.
    pub tools_invoked: Option<Vec<String>>,
    /// Memory systems accessed.
    pub memory_sources: Option<Vec<String>>,
    /// Datasets that were used.
    pub datasets: Option<Vec<String>>,
    /// Planning documents that were used.
    pub planning_docs: Option<Vec<String>>,
    /// The system prompt (only its hash is stored).
    pub system_prompt: Option<String>,
    /// The user input prompt (only its hash is stored).
    pub input_prompt: Option<String>,
    /// HMAC key of the prompt hashes (PEL 3.6); given with `hash_key_id`.
    pub prompt_hash_key: Option<Vec<u8>>,
    /// Identifier of `prompt_hash_key`; given with it.
    pub hash_key_id: Option<String>,
    /// Provider-log correlation references.
    pub provider_refs: Option<Vec<ProviderRef>>,
    /// The extensions object (CPL 3.9).
    pub extensions: Option<Map>,
    /// A fixed record id (default: a fresh version-4 UUID).
    pub record_id: Option<String>,
    /// A fixed creation time (default: now).
    pub timestamp_utc: Option<String>,
    /// Signs the record when given; the `record_hash` does not change.
    pub signer: Option<&'a dyn RecordSigner>,
}

impl<'a> EmitRequest<'a> {
    /// A request with the four required arguments.
    pub fn new(
        producer_type: impl AsRef<str>,
        producer_id: impl Into<String>,
        operation: impl AsRef<str>,
        content: impl Into<Vec<u8>>,
    ) -> Self {
        EmitRequest {
            producer_type: producer_type.as_ref().to_owned(),
            producer_id: producer_id.into(),
            operation: operation.as_ref().to_owned(),
            content: content.into(),
            ..EmitRequest::default()
        }
    }
}

/// Emits CPL v0.2 records and keeps the ones emitted.
#[derive(Clone, Debug, Default)]
pub struct CPLEmitter {
    /// The execution environment used when a request has none.
    pub default_environment: ExecutionEnvironment,
    records: Vec<CPLRecord>,
}

impl CPLEmitter {
    /// An emitter with `default_environment`.
    pub fn new(default_environment: ExecutionEnvironment) -> Self {
        CPLEmitter {
            default_environment,
            records: Vec::new(),
        }
    }

    /// Emit a record.
    ///
    /// Fails, in this order, with `invalid_field` for a bad vocabulary
    /// value (`/origin/producer_type`, `/transformation/operation`,
    /// `/origin/execution_environment`); `invalid_argument` at `""` when
    /// `prompt_hash_key` and `hash_key_id` are not given together or the key
    /// is shorter than 32 bytes, or for a signer failure; the errors of
    /// [`CPLRecord::create`] with validation (`record_id`, `timestamp_utc`,
    /// `extensions`, duplicate references, then the first error finding of
    /// the record model, for example `unknown_field` at
    /// `/transformation/parameters/k`). Nothing is hashed or signed before
    /// the record model passes.
    pub fn emit(&mut self, request: EmitRequest<'_>) -> Result<CPLRecord, CPLRecordError> {
        let record = build(self.default_environment, request)?;
        self.records.push(record.clone());
        Ok(record)
    }

    /// The records emitted so far.
    pub fn records(&self) -> &[CPLRecord] {
        &self.records
    }

    /// Forget the emitted records.
    pub fn clear(&mut self) {
        self.records.clear();
    }
}

fn build(
    default_environment: ExecutionEnvironment,
    r: EmitRequest<'_>,
) -> Result<CPLRecord, CPLRecordError> {
    let producer_type = ProducerType::coerce(&r.producer_type, "/origin/producer_type")?;
    let operation = Operation::coerce(&r.operation, "/transformation/operation")?;
    let environment = match &r.execution_environment {
        None => default_environment,
        Some(text) => ExecutionEnvironment::coerce(text, "/origin/execution_environment")?,
    };
    let parameters_hash = pel::parameters_hash(r.parameters.as_ref())?;
    let hash_alg = match (&r.prompt_hash_key, &r.hash_key_id) {
        (None, None) => None,
        (Some(_), Some(_)) => Some("hmac-sha256".to_owned()),
        _ => {
            return Err(CPLRecordError::new(
                ErrorCode::InvalidArgument,
                "",
                "prompt_hash_key and hash_key_id must be given together",
            ))
        }
    };
    let key = r.prompt_hash_key.as_deref();
    let prompt = |text: &Option<String>| -> Result<Option<String>, CPLRecordError> {
        text.as_ref()
            .map(|t| pel::prompt_hash(t, key))
            .transpose()
            .map_err(CPLRecordError::from)
    };
    let system_prompt_hash = prompt(&r.system_prompt)?;
    let input_hash = prompt(&r.input_prompt)?;

    let context = if r.models_used.is_some()
        || r.datasets.is_some()
        || r.planning_docs.is_some()
        || r.memory_sources.is_some()
        || r.tools_invoked.is_some()
        || r.provider_refs.is_some()
    {
        Some(Context {
            models_used: r.models_used,
            datasets: r.datasets,
            planning_docs: r.planning_docs,
            memory_sources: r.memory_sources,
            tools_invoked: r.tools_invoked,
            provider_refs: r.provider_refs,
            unknown_fields: Map::new(),
        })
    } else {
        None
    };

    let origin = Origin::new(
        producer_type,
        r.producer_id,
        r.producer_version.unwrap_or_else(|| "unknown".to_owned()),
        environment,
    );
    let mut transformation = Transformation::new(operation, parameters_hash);
    transformation.parameters = r.parameters;
    transformation.system_prompt_hash = system_prompt_hash;
    transformation.input_hash = input_hash;
    transformation.hash_alg = hash_alg;
    transformation.hash_key_id = r.hash_key_id;
    transformation.description = r.description;

    let record = CPLRecord::create(
        origin,
        transformation,
        &r.content,
        CreateOptions {
            input_refs: r.input_refs,
            context,
            parent_records: r.parent_records,
            extensions: r.extensions,
            record_id: r.record_id,
            timestamp_utc: r.timestamp_utc,
            validate: true,
        },
    )?;
    match r.signer {
        None => Ok(record),
        Some(signer) => {
            // CPL 3.14: a chained-only record carries no signature.
            if record
                .extensions
                .as_ref()
                .and_then(|e| e.get("x-hcpl-profile"))
                .and_then(|p| p.get("signing"))
                .and_then(Value::as_str)
                == Some("chained-only")
            {
                return Err(CPLRecordError::new(
                    ErrorCode::InvalidField,
                    "/extensions/x-hcpl-profile/signing",
                    "a chained-only record must not be signed",
                ));
            }
            let map = match record.to_value() {
                Value::Object(map) => map,
                _ => Map::new(),
            };
            let block = signer.signature_for(&map)?;
            record.with_signature_object(&block)
        }
    }
}
