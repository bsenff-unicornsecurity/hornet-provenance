//! The CPL v0.2 record validator (CPL 6) and the PEL 5.2 verification
//! procedure (steps 0 to 13) with the PEL 5.3 report.
//!
//! - [`check_record_model`] returns every CPL 6 finding of a parsed value:
//!   errors ordered by CPL 6.3 code precedence and then document order
//!   (CPL 6.2), followed by the `unknown_extension` warnings in document
//!   order.
//! - [`validate_record_bytes`] and [`validate_record`] run PEL 5.2: step 0
//!   (trust, [`Trust`]), step 1 (strict parse, or the value-level rules for
//!   a parsed [`Value`]), step 2 (the record model), steps 3 to 5 (the
//!   parameters, record and content hashes of PEL 3.7) and steps 6 to 13
//!   ([`crate::signing::verify_signature`]). The first failing step ends
//!   verification. Neither function panics; should any internal error
//!   occur anyway, the report is `invalid_field` at `""` (fail closed).
//!
//! The behaviour matches `hornet_cpl.validator` of the Python reference SDK
//! byte for byte (reports compared as canonical JSON).

use std::cmp::Ordering;
use std::panic::{self, AssertUnwindSafe};

use crate::error::ErrorCode;
use crate::pel::{self, MaxDepth};
use crate::signing::{is_valid_timestamp, verify_signature, Warning};
use crate::trust::{load_key_file, KeyLookup, KeyResolver, ResolverLookup, TrustStore};
use crate::types::{is_extension_name, ExecutionEnvironment, Operation, ProducerType, RefType};
use crate::value::{Map, Value};

/// The extension names registered in CPL 3.9.
pub const REGISTERED_EXTENSIONS: [&str; 6] = [
    "x-hcpl-retroactive",
    "x-hcpl-transition",
    "x-hcpl-relations",
    "x-hcpl-iteration",
    "x-hcpl-profile",
    "x-hcpl-release-source",
];

const TOP_LEVEL_FIELDS: [&str; 9] = [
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
const ORIGIN_FIELDS: [&str; 4] = [
    "producer_type",
    "producer_id",
    "producer_version",
    "execution_environment",
];
const INPUT_REF_FIELDS: [&str; 3] = ["ref_type", "ref_id", "hash"];
const TRANSFORMATION_FIELDS: [&str; 8] = [
    "operation",
    "parameters",
    "parameters_hash",
    "system_prompt_hash",
    "input_hash",
    "hash_alg",
    "hash_key_id",
    "description",
];
const PARAMETERS_FIELDS: [&str; 7] = [
    "temperature",
    "top_p",
    "top_k",
    "max_tokens",
    "seed",
    "stop_sequences",
    "provider_specific",
];
const CONTEXT_LIST_FIELDS: [&str; 5] = [
    "models_used",
    "datasets",
    "planning_docs",
    "memory_sources",
    "tools_invoked",
];
const PROVIDER_REF_FIELDS: [&str; 2] = ["provider", "request_id"];
const INTEGRITY_FIELDS: [&str; 3] = ["content_hash", "record_hash", "signature"];
const SIGNATURE_FIELDS: [&str; 6] = [
    "algorithm",
    "key_id",
    "signer_id",
    "signed_at",
    "value",
    "timestamp_token",
];
const RETROACTIVE_FIELDS: [&str; 2] = ["source", "recorded_at"];
const RELATIONS: [&str; 3] = ["derived_from", "triggered_by", "supersedes"];
const PROFILE_FIELDS: [&str; 3] = ["signing", "content", "content_reason"];
const ITERATION_FIELDS: [&str; 2] = ["loop_id", "iteration"];
const TRANSITION_FIELDS: [&str; 5] = ["subject_type", "subject_id", "from", "to", "sequence"];

// ---------------------------------------------------------------------------
// Patterns (CPL 3.1, 3.3, 3.4, 3.6)
// ---------------------------------------------------------------------------

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `sha256:` followed by 64 lowercase hex digits (PEL 3.1).
pub(crate) fn is_sha256_hash(text: &str) -> bool {
    text.strip_prefix("sha256:")
        .is_some_and(|rest| is_lower_hex(rest, 64))
}

/// `hmac-sha256:` followed by 64 lowercase hex digits (PEL 3.6).
fn is_hmac_hash(text: &str) -> bool {
    text.strip_prefix("hmac-sha256:")
        .is_some_and(|rest| is_lower_hex(rest, 64))
}

/// `cpl:` + a lowercase version-4 UUID (CPL 3.1).
pub(crate) fn is_record_id(text: &str) -> bool {
    let Some(uuid) = text.strip_prefix("cpl:") else {
        return false;
    };
    let b = uuid.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        let ok = match i {
            8 | 13 | 18 | 23 => c == b'-',
            14 => c == b'4',
            19 => matches!(c, b'8' | b'9' | b'a' | b'b'),
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        };
        if !ok {
            return false;
        }
    }
    true
}

/// `[A-Za-z0-9._:-]{1,128}` (CPL 3.4 `hash_key_id`).
pub(crate) fn is_hash_key_id(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// An unpadded base64url string of at least 64 characters (CPL 3.6
/// `timestamp_token`).
pub(crate) fn is_timestamp_token(text: &str) -> bool {
    text.len() >= 64
        && text.len() % 4 != 1
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_hash_value(value: &Value) -> bool {
    value.as_str().is_some_and(is_sha256_hash)
}

fn is_hash_like(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|s| is_sha256_hash(s) || is_hmac_hash(s))
}

fn is_nonempty_string(value: &Value) -> bool {
    value.as_str().is_some_and(|s| !s.is_empty())
}

fn is_timestamp_value(value: &Value) -> bool {
    value.as_str().is_some_and(is_valid_timestamp)
}

/// A JSON number as a double (`Int` values are within 2^53, so exact).
fn as_number(value: &Value) -> Option<f64> {
    match value {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

/// A JSON integer (CPL 3.4 "integer"): an `Int`, or a `Float` with an
/// integral value, within +/-(2^53 - 1).
fn as_integral(value: &Value) -> Option<f64> {
    let limit = pel::MAX_SAFE_INTEGER as f64;
    match value {
        Value::Int(i) if i.unsigned_abs() <= pel::MAX_SAFE_INTEGER as u64 => Some(*i as f64),
        Value::Float(f) if f.is_finite() && f.fract() == 0.0 && f.abs() <= limit => Some(*f),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// JSON Pointers and document order (CPL 6.2)
// ---------------------------------------------------------------------------

/// Escape one RFC 6901 reference token (`~` to `~0`, `/` to `~1`).
pub fn escape_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// The RFC 6901 JSON Pointer of `tokens` (`""` for none).
pub fn pointer<S: AsRef<str>>(tokens: &[S]) -> String {
    let mut out = String::new();
    for token in tokens {
        out.push('/');
        out.push_str(&escape_token(token.as_ref()));
    }
    out
}

/// The unescaped reference tokens of a JSON Pointer.
fn pointer_tokens(path: &str) -> Vec<String> {
    if path.is_empty() {
        return Vec::new();
    }
    path[1..]
        .split('/')
        .map(|t| t.replace("~1", "/").replace("~0", "~"))
        .collect()
}

fn is_index_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit())
}

/// Order of two reference tokens: tokens of ASCII digits (array indices)
/// before names and compared numerically; names by UTF-16 code units.
fn compare_tokens(a: &str, b: &str) -> Ordering {
    match (is_index_token(a), is_index_token(b)) {
        (true, true) => {
            let a = a.trim_start_matches('0');
            let b = b.trim_start_matches('0');
            a.len().cmp(&b.len()).then_with(|| a.cmp(b))
        }
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.encode_utf16().cmp(b.encode_utf16()),
    }
}

/// Document order of two JSON Pointers (CPL 6.2): a depth-first traversal
/// visiting object members in JCS member order (UTF-16 code units) and
/// array elements by ascending index, a path before every path it
/// prefixes.
pub fn document_order(a: &str, b: &str) -> Ordering {
    let (ta, tb) = (pointer_tokens(a), pointer_tokens(b));
    for (x, y) in ta.iter().zip(&tb) {
        match compare_tokens(x, y) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    ta.len().cmp(&tb.len())
}

// ---------------------------------------------------------------------------
// Findings (CPL 6)
// ---------------------------------------------------------------------------

/// Severity of a [`Finding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// Fails the record.
    Error,
    /// Reported only (`unknown_extension`).
    Warning,
}

/// A record-model finding (CPL 6.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// A CPL 6.3 code, or `unknown_extension` for a warning.
    pub code: ErrorCode,
    /// The RFC 6901 JSON Pointer of the finding.
    pub path: String,
    /// Error or warning.
    pub severity: Severity,
}

#[derive(Default)]
struct Ctx {
    findings: Vec<Finding>,
}

impl Ctx {
    fn error(&mut self, code: ErrorCode, path: impl Into<String>) {
        self.findings.push(Finding {
            code,
            path: path.into(),
            severity: Severity::Error,
        });
    }

    fn warning(&mut self, code: ErrorCode, path: impl Into<String>) {
        self.findings.push(Finding {
            code,
            path: path.into(),
            severity: Severity::Warning,
        });
    }

    /// `missing_field` for each absent required member, then
    /// `unknown_field` for each member outside `allowed`.
    fn closed(&mut self, map: &Map, base: &str, required: &[&str], allowed: &[&str]) {
        for member in required {
            if !map.contains_key(member) {
                self.error(ErrorCode::MissingField, format!("{base}/{member}"));
            }
        }
        for member in map.keys() {
            if !allowed.contains(&member.as_str()) {
                self.error(
                    ErrorCode::UnknownField,
                    format!("{base}/{}", escape_token(member)),
                );
            }
        }
    }
}

fn vocabulary_ok(value: &Value, registered: &[&str]) -> bool {
    value
        .as_str()
        .is_some_and(|s| registered.contains(&s) || is_extension_name(s))
}

fn check_origin(ctx: &mut Ctx, origin: &Value) {
    use ErrorCode::InvalidField;
    let Some(origin) = origin.as_object() else {
        ctx.error(InvalidField, "/origin");
        return;
    };
    ctx.closed(origin, "/origin", &ORIGIN_FIELDS, &ORIGIN_FIELDS);
    if let Some(value) = origin.get("producer_type") {
        if !vocabulary_ok(value, ProducerType::VALUES) {
            ctx.error(InvalidField, "/origin/producer_type");
        }
    }
    for member in ["producer_id", "producer_version"] {
        if let Some(value) = origin.get(member) {
            if !is_nonempty_string(value) {
                ctx.error(InvalidField, format!("/origin/{member}"));
            }
        }
    }
    if let Some(value) = origin.get("execution_environment") {
        if !value
            .as_str()
            .is_some_and(|s| ExecutionEnvironment::parse(s).is_some())
        {
            ctx.error(InvalidField, "/origin/execution_environment");
        }
    }
}

fn check_input_refs(ctx: &mut Ctx, refs: &Value) {
    use ErrorCode::InvalidField;
    let Some(refs) = refs.as_array() else {
        ctx.error(InvalidField, "/input_refs");
        return;
    };
    let mut seen: Vec<(&str, &str)> = Vec::new();
    for (index, entry) in refs.iter().enumerate() {
        let path = format!("/input_refs/{index}");
        let Some(entry) = entry.as_object() else {
            ctx.error(InvalidField, path);
            continue;
        };
        ctx.closed(entry, &path, &INPUT_REF_FIELDS, &INPUT_REF_FIELDS);
        if let Some(value) = entry.get("ref_type") {
            if !vocabulary_ok(value, RefType::VALUES) {
                ctx.error(InvalidField, format!("{path}/ref_type"));
            }
        }
        if let Some(value) = entry.get("ref_id") {
            if !is_nonempty_string(value) {
                ctx.error(InvalidField, format!("{path}/ref_id"));
            }
        }
        if let Some(value) = entry.get("hash") {
            if !is_hash_value(value) {
                ctx.error(InvalidField, format!("{path}/hash"));
            }
        }
        let ref_type = entry.get("ref_type").and_then(Value::as_str);
        let ref_id = entry.get("ref_id").and_then(Value::as_str);
        if let (Some(ref_type), Some(ref_id)) = (ref_type, ref_id) {
            if seen.contains(&(ref_type, ref_id)) {
                ctx.error(ErrorCode::DuplicateInputRef, path);
            } else {
                seen.push((ref_type, ref_id));
            }
        }
    }
}

fn check_parameters(ctx: &mut Ctx, params: &Value) {
    use ErrorCode::InvalidField;
    const BASE: &str = "/transformation/parameters";
    let Some(params) = params.as_object() else {
        ctx.error(InvalidField, BASE);
        return;
    };
    ctx.closed(params, BASE, &[], &PARAMETERS_FIELDS);
    let mut check = |member: &str, ok: fn(&Value) -> bool| {
        if let Some(value) = params.get(member) {
            if !ok(value) {
                ctx.error(InvalidField, format!("{BASE}/{member}"));
            }
        }
    };
    check("temperature", |v| {
        as_number(v).is_some_and(|x| (0.0..=2.0).contains(&x))
    });
    check("top_p", |v| {
        as_number(v).is_some_and(|x| (0.0..=1.0).contains(&x))
    });
    check("top_k", |v| as_integral(v).is_some_and(|x| x >= 0.0));
    check("max_tokens", |v| as_integral(v).is_some_and(|x| x >= 1.0));
    check("seed", |v| as_integral(v).is_some());
    if let Some(value) = params.get("stop_sequences") {
        match value.as_array() {
            None => ctx.error(InvalidField, format!("{BASE}/stop_sequences")),
            Some(items) => {
                for (index, item) in items.iter().enumerate() {
                    if item.as_str().is_none() {
                        ctx.error(InvalidField, format!("{BASE}/stop_sequences/{index}"));
                    }
                }
            }
        }
    }
    if let Some(value) = params.get("provider_specific") {
        if value.as_object().is_none() {
            ctx.error(InvalidField, format!("{BASE}/provider_specific"));
        }
    }
}

fn check_transformation(ctx: &mut Ctx, transformation: &Value) {
    use ErrorCode::InvalidField;
    let Some(t) = transformation.as_object() else {
        ctx.error(InvalidField, "/transformation");
        return;
    };
    ctx.closed(
        t,
        "/transformation",
        &["operation", "parameters_hash"],
        &TRANSFORMATION_FIELDS,
    );
    if let Some(value) = t.get("operation") {
        if !vocabulary_ok(value, Operation::VALUES) {
            ctx.error(InvalidField, "/transformation/operation");
        }
    }
    if let Some(params) = t.get("parameters") {
        check_parameters(ctx, params);
    }
    if let Some(value) = t.get("parameters_hash") {
        if !is_hash_value(value) {
            ctx.error(InvalidField, "/transformation/parameters_hash");
        }
    }
    for member in ["system_prompt_hash", "input_hash"] {
        if let Some(value) = t.get(member) {
            if !is_hash_like(value) {
                ctx.error(InvalidField, format!("/transformation/{member}"));
            }
        }
    }
    if let Some(value) = t.get("description") {
        if value.as_str().is_none() {
            ctx.error(InvalidField, "/transformation/description");
        }
    }

    // hash_alg / hash_key_id mode checks (CPL 3.4): the mode is hmac-sha256
    // only when declared so, sha256 otherwise.
    let hash_alg = t.get("hash_alg");
    if let Some(alg) = hash_alg {
        if !matches!(alg.as_str(), Some("sha256" | "hmac-sha256")) {
            ctx.error(InvalidField, "/transformation/hash_alg");
        }
    }
    let key_id = t.get("hash_key_id");
    let mode_hmac = hash_alg.and_then(Value::as_str) == Some("hmac-sha256");
    let key_id_bad = match key_id {
        Some(value) => !mode_hmac || !value.as_str().is_some_and(is_hash_key_id),
        None => mode_hmac,
    };
    if key_id_bad {
        ctx.error(InvalidField, "/transformation/hash_key_id");
    }
    for member in ["system_prompt_hash", "input_hash"] {
        if let Some(text) = t.get(member).and_then(Value::as_str) {
            let ok = if mode_hmac {
                is_hmac_hash(text)
            } else {
                is_sha256_hash(text)
            };
            if !ok {
                ctx.error(InvalidField, format!("/transformation/{member}"));
            }
        }
    }
}

fn check_context(ctx: &mut Ctx, context: &Value) {
    use ErrorCode::InvalidField;
    let Some(context) = context.as_object() else {
        ctx.error(InvalidField, "/context");
        return;
    };
    let mut allowed = CONTEXT_LIST_FIELDS.to_vec();
    allowed.push("provider_refs");
    ctx.closed(context, "/context", &[], &allowed);
    for member in CONTEXT_LIST_FIELDS {
        if let Some(value) = context.get(member) {
            match value.as_array() {
                None => ctx.error(InvalidField, format!("/context/{member}")),
                Some(items) => {
                    for (index, item) in items.iter().enumerate() {
                        if item.as_str().is_none() {
                            ctx.error(InvalidField, format!("/context/{member}/{index}"));
                        }
                    }
                }
            }
        }
    }
    let Some(refs) = context.get("provider_refs") else {
        return;
    };
    let Some(refs) = refs.as_array() else {
        ctx.error(InvalidField, "/context/provider_refs");
        return;
    };
    for (index, entry) in refs.iter().enumerate() {
        let path = format!("/context/provider_refs/{index}");
        let Some(entry) = entry.as_object() else {
            ctx.error(InvalidField, path);
            continue;
        };
        ctx.closed(entry, &path, &PROVIDER_REF_FIELDS, &PROVIDER_REF_FIELDS);
        for member in PROVIDER_REF_FIELDS {
            if let Some(value) = entry.get(member) {
                if !is_nonempty_string(value) {
                    ctx.error(InvalidField, format!("{path}/{member}"));
                }
            }
        }
    }
}

fn timestamp_member(ctx: &mut Ctx, value: &Value, path: &str) {
    if !is_timestamp_value(value) {
        let code = if value.as_str().is_some() {
            ErrorCode::InvalidTimestamp
        } else {
            ErrorCode::InvalidField
        };
        ctx.error(code, path);
    }
}

fn check_signature(ctx: &mut Ctx, signature: &Value) {
    use ErrorCode::InvalidField;
    const BASE: &str = "/integrity/signature";
    let Some(sig) = signature.as_object() else {
        ctx.error(InvalidField, BASE);
        return;
    };
    ctx.closed(sig, BASE, &SIGNATURE_FIELDS[..5], &SIGNATURE_FIELDS);
    for member in ["algorithm", "key_id", "signer_id"] {
        if let Some(value) = sig.get(member) {
            if !is_nonempty_string(value) {
                ctx.error(InvalidField, format!("{BASE}/{member}"));
            }
        }
    }
    if let Some(value) = sig.get("signed_at") {
        timestamp_member(ctx, value, "/integrity/signature/signed_at");
    }
    if let Some(value) = sig.get("value") {
        if value.as_str().is_none() {
            ctx.error(InvalidField, format!("{BASE}/value"));
        }
    }
    if let Some(value) = sig.get("timestamp_token") {
        if !value.as_str().is_some_and(is_timestamp_token) {
            ctx.error(InvalidField, format!("{BASE}/timestamp_token"));
        }
    }
}

fn check_integrity(ctx: &mut Ctx, integrity: &Value) {
    let Some(integrity) = integrity.as_object() else {
        ctx.error(ErrorCode::InvalidField, "/integrity");
        return;
    };
    ctx.closed(
        integrity,
        "/integrity",
        &INTEGRITY_FIELDS[..2],
        &INTEGRITY_FIELDS,
    );
    for member in ["content_hash", "record_hash"] {
        if let Some(value) = integrity.get(member) {
            if !is_hash_value(value) {
                ctx.error(ErrorCode::InvalidField, format!("/integrity/{member}"));
            }
        }
    }
    if let Some(signature) = integrity.get("signature") {
        check_signature(ctx, signature);
    }
}

fn check_retroactive(ctx: &mut Ctx, value: &Value) {
    use ErrorCode::InvalidField;
    const RETRO: &str = "/extensions/x-hcpl-retroactive";
    let Some(retro) = value.as_object() else {
        ctx.error(InvalidField, RETRO);
        return;
    };
    ctx.closed(retro, RETRO, &RETROACTIVE_FIELDS, &RETROACTIVE_FIELDS);
    if let Some(source) = retro.get("source") {
        if !is_nonempty_string(source) {
            ctx.error(InvalidField, format!("{RETRO}/source"));
        }
    }
    if let Some(recorded_at) = retro.get("recorded_at") {
        timestamp_member(ctx, recorded_at, &format!("{RETRO}/recorded_at"));
    }
}

/// Check an `x-hcpl-transition` value (CPL 3.12) against `refs`, the
/// record's `input_refs` (`None` when absent).
fn check_transition(ctx: &mut Ctx, value: &Value, refs: Option<&Value>) {
    use ErrorCode::InvalidField;
    const PATH: &str = "/extensions/x-hcpl-transition";
    let Some(transition) = value.as_object() else {
        ctx.error(InvalidField, PATH);
        return;
    };
    ctx.closed(
        transition,
        PATH,
        &TRANSITION_FIELDS[..4],
        &TRANSITION_FIELDS,
    );
    let subject_type = transition
        .get("subject_type")
        .and_then(Value::as_str)
        .filter(|s| vocabulary_ok(&Value::from(*s), RefType::VALUES));
    if transition.contains_key("subject_type") && subject_type.is_none() {
        ctx.error(InvalidField, format!("{PATH}/subject_type"));
    }
    let subject_id = transition
        .get("subject_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    if transition.contains_key("subject_id") && subject_id.is_none() {
        ctx.error(InvalidField, format!("{PATH}/subject_id"));
    }
    for member in ["from", "to"] {
        if let Some(state) = transition.get(member) {
            if !state.is_null() && !is_nonempty_string(state) {
                ctx.error(InvalidField, format!("{PATH}/{member}"));
            }
        }
    }
    if let Some(sequence) = transition.get("sequence") {
        if !as_integral(sequence).is_some_and(|x| x >= 1.0) {
            ctx.error(InvalidField, format!("{PATH}/sequence"));
        }
    }
    // The subject reference rule, only when the subject and refs are valid.
    if let (Some(subject_type), Some(subject_id), Some(refs)) =
        (subject_type, subject_id, refs.and_then(Value::as_array))
    {
        let listed = refs.iter().any(|entry| {
            entry.get("ref_type").and_then(Value::as_str) == Some(subject_type)
                && entry.get("ref_id").and_then(Value::as_str) == Some(subject_id)
        });
        if !listed {
            ctx.error(InvalidField, format!("{PATH}/subject_id"));
        }
    }
}

/// Check an `x-hcpl-relations` value (CPL 3.13) against `refs`, the
/// record's `input_refs`: one finding per offending member.
fn check_relations(ctx: &mut Ctx, value: &Value, refs: Option<&Value>) {
    const PATH: &str = "/extensions/x-hcpl-relations";
    let Some(relations) = value.as_object().filter(|m| !m.is_empty()) else {
        ctx.error(ErrorCode::InvalidField, PATH);
        return;
    };
    let parent_ids: Option<Vec<&str>> = refs.and_then(Value::as_array).map(|refs| {
        refs.iter()
            .filter(|e| e.get("ref_type").and_then(Value::as_str) == Some("cpl_record"))
            .filter_map(|e| e.get("ref_id").and_then(Value::as_str))
            .collect()
    });
    for (name, relation) in relations.iter() {
        let name_bad = parent_ids
            .as_ref()
            .is_some_and(|ids| !ids.contains(&name.as_str()));
        if name_bad || !vocabulary_ok(relation, &RELATIONS) {
            ctx.error(
                ErrorCode::InvalidField,
                format!("{PATH}/{}", escape_token(name)),
            );
        }
    }
}

/// Check an `x-hcpl-iteration` value (CPL 3.13).
fn check_iteration(ctx: &mut Ctx, value: &Value) {
    use ErrorCode::InvalidField;
    const PATH: &str = "/extensions/x-hcpl-iteration";
    let Some(iteration) = value.as_object() else {
        ctx.error(InvalidField, PATH);
        return;
    };
    ctx.closed(iteration, PATH, &ITERATION_FIELDS, &ITERATION_FIELDS);
    if let Some(loop_id) = iteration.get("loop_id") {
        if !is_nonempty_string(loop_id) {
            ctx.error(InvalidField, format!("{PATH}/loop_id"));
        }
    }
    if let Some(number) = iteration.get("iteration") {
        if !as_integral(number).is_some_and(|x| x >= 1.0) {
            ctx.error(InvalidField, format!("{PATH}/iteration"));
        }
    }
}

/// Check an `x-hcpl-profile` value (CPL 3.14); `integrity` is the record's
/// `integrity` (a chained-only record carries no signature).
fn check_profile(ctx: &mut Ctx, value: &Value, integrity: Option<&Value>) {
    use ErrorCode::InvalidField;
    const PATH: &str = "/extensions/x-hcpl-profile";
    let Some(profile) = value.as_object().filter(|m| !m.is_empty()) else {
        ctx.error(InvalidField, PATH);
        return;
    };
    ctx.closed(profile, PATH, &[], &PROFILE_FIELDS);
    if let Some(signing) = profile.get("signing") {
        match signing.as_str() {
            Some("signed") => {}
            Some("chained-only") => {
                if integrity
                    .and_then(Value::as_object)
                    .is_some_and(|i| i.contains_key("signature"))
                {
                    ctx.error(InvalidField, format!("{PATH}/signing"));
                }
            }
            _ => ctx.error(InvalidField, format!("{PATH}/signing")),
        }
    }
    if let Some(content) = profile.get("content") {
        if !matches!(content.as_str(), Some("full" | "digest-only")) {
            ctx.error(InvalidField, format!("{PATH}/content"));
        }
    }
    if let Some(reason) = profile.get("content_reason") {
        let digest_only = profile.get("content").and_then(Value::as_str) == Some("digest-only");
        if !is_nonempty_string(reason) || !digest_only {
            ctx.error(InvalidField, format!("{PATH}/content_reason"));
        }
    }
}

fn check_release_source(ctx: &mut Ctx, value: &Value) {
    use ErrorCode::{InvalidField, MissingField, UnknownField};
    const PATH: &str = "/extensions/x-hcpl-release-source";
    let Some(source) = value.as_object() else {
        ctx.error(InvalidField, PATH);
        return;
    };
    let fields = ["commit", "tree", "manifest_sha256"];
    for (name, _) in source.iter() {
        if !fields.contains(&name.as_str()) {
            ctx.error(UnknownField, format!("{PATH}/{}", escape_token(name)));
        }
    }
    for field in fields {
        match source.get(field) {
            None => ctx.error(MissingField, format!("{PATH}/{field}")),
            Some(value)
                if value.as_str().is_some_and(|text| {
                    if field == "manifest_sha256" {
                        is_sha256_hash(text)
                    } else {
                        text.len() == 40
                            && text
                                .bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    }
                }) => {}
            Some(_) => ctx.error(InvalidField, format!("{PATH}/{field}")),
        }
    }
}

fn check_extensions(
    ctx: &mut Ctx,
    extensions: &Value,
    refs: Option<&Value>,
    integrity: Option<&Value>,
) {
    use ErrorCode::InvalidField;
    let Some(extensions) = extensions.as_object() else {
        ctx.error(InvalidField, "/extensions");
        return;
    };
    if extensions.is_empty() {
        ctx.error(InvalidField, "/extensions");
    }
    for (name, value) in extensions.iter() {
        if !is_extension_name(name) {
            ctx.error(InvalidField, format!("/extensions/{}", escape_token(name)));
            continue;
        }
        if !REGISTERED_EXTENSIONS.contains(&name.as_str()) {
            ctx.warning(ErrorCode::UnknownExtension, format!("/extensions/{name}"));
            continue;
        }
        if name == "x-hcpl-retroactive" {
            check_retroactive(ctx, value);
        } else if name == "x-hcpl-transition" {
            check_transition(ctx, value, refs);
        } else if name == "x-hcpl-relations" {
            check_relations(ctx, value, refs);
        } else if name == "x-hcpl-iteration" {
            check_iteration(ctx, value);
        } else if name == "x-hcpl-profile" {
            check_profile(ctx, value, integrity);
        } else {
            check_release_source(ctx, value);
        }
    }
}

fn code_rank(code: ErrorCode) -> usize {
    ErrorCode::RECORD_MODEL_CODES
        .iter()
        .position(|&c| c == code)
        .unwrap_or(ErrorCode::RECORD_MODEL_CODES.len())
}

/// Every CPL 6 finding of the parsed value `value`.
///
/// A non-object is a single `invalid_field` at `""`. Otherwise every rule
/// of the record model (CPL 3.1 to 3.9) is applied: errors come first,
/// ordered by CPL 6.3 code precedence ([`ErrorCode::RECORD_MODEL_CODES`])
/// and then [`document_order`]; the `unknown_extension` warnings follow in
/// document order.
pub fn check_record_model(value: &Value) -> Vec<Finding> {
    let mut ctx = Ctx::default();
    let Some(record) = value.as_object() else {
        ctx.error(ErrorCode::InvalidField, "");
        return ctx.findings;
    };
    if record.get("cpl_version").and_then(Value::as_str) != Some(crate::types::CPL_VERSION) {
        ctx.error(ErrorCode::UnsupportedVersion, "/cpl_version");
    }
    ctx.closed(record, "", &TOP_LEVEL_FIELDS[..7], &TOP_LEVEL_FIELDS);
    if let Some(id) = record.get("record_id") {
        if !id.as_str().is_some_and(is_record_id) {
            ctx.error(ErrorCode::InvalidField, "/record_id");
        }
    }
    if let Some(ts) = record.get("timestamp_utc") {
        timestamp_member(&mut ctx, ts, "/timestamp_utc");
    }
    if let Some(v) = record.get("origin") {
        check_origin(&mut ctx, v);
    }
    if let Some(v) = record.get("input_refs") {
        check_input_refs(&mut ctx, v);
    }
    if let Some(v) = record.get("transformation") {
        check_transformation(&mut ctx, v);
    }
    if let Some(v) = record.get("context") {
        check_context(&mut ctx, v);
    }
    if let Some(v) = record.get("integrity") {
        check_integrity(&mut ctx, v);
    }
    if let Some(v) = record.get("extensions") {
        check_extensions(
            &mut ctx,
            v,
            record.get("input_refs"),
            record.get("integrity"),
        );
    }
    let (mut errors, mut warnings): (Vec<Finding>, Vec<Finding>) = ctx
        .findings
        .into_iter()
        .partition(|f| f.severity == Severity::Error);
    // Both sorts are stable, as in the reference SDK.
    errors.sort_by(|a, b| {
        code_rank(a.code)
            .cmp(&code_rank(b.code))
            .then_with(|| document_order(&a.path, &b.path))
    });
    warnings.sort_by(|a, b| document_order(&a.path, &b.path));
    errors.extend(warnings);
    errors
}

// ---------------------------------------------------------------------------
// Trust (step 0)
// ---------------------------------------------------------------------------

/// The verifier's trust input (PEL 5.2 step 0).
#[derive(Clone, Copy, Default)]
pub enum Trust<'a> {
    /// No trust store: every signed record fails with `unknown_key`.
    #[default]
    None,
    /// Key-file bytes (PEL 5.1), loaded with [`load_key_file`]; a file that
    /// does not load fails every record with `invalid_key_file`.
    KeyFile(&'a [u8]),
    /// A loaded store.
    Store(&'a TrustStore),
    /// Any exact `key_id` lookup (its entries' `signer_id` and windows apply).
    Lookup(&'a dyn KeyLookup),
    /// A key resolver, adapted with [`ResolverLookup`] (no `signer_id`, no
    /// window: the resolver enforces its own).
    Resolver(&'a dyn KeyResolver),
}

pub(crate) enum Resolved<'a> {
    Empty,
    Owned(TrustStore),
    Borrowed(&'a dyn KeyLookup),
    Resolver(ResolverLookup<'a, dyn KeyResolver + 'a>),
}

impl Resolved<'_> {
    pub(crate) fn lookup(&self) -> Option<&dyn KeyLookup> {
        match self {
            Resolved::Empty => None,
            Resolved::Owned(store) => Some(store),
            Resolved::Borrowed(lookup) => Some(*lookup),
            Resolved::Resolver(adapter) => Some(adapter),
        }
    }
}

pub(crate) fn resolve_trust(trust: Trust<'_>) -> Option<Resolved<'_>> {
    Some(match trust {
        Trust::None => Resolved::Empty,
        Trust::KeyFile(bytes) => Resolved::Owned(load_key_file(bytes).ok()?),
        Trust::Store(store) => Resolved::Borrowed(store),
        Trust::Lookup(lookup) => Resolved::Borrowed(lookup),
        Trust::Resolver(resolver) => Resolved::Resolver(ResolverLookup(resolver)),
    })
}

// ---------------------------------------------------------------------------
// The report (PEL 5.3) and the procedure (PEL 5.2)
// ---------------------------------------------------------------------------

/// The result of a record verification (PEL 5.3), plus every record-model
/// finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationReport {
    /// True only when every step of PEL 5.2 passed.
    pub valid: bool,
    /// The failing step's code; `None` when valid.
    pub error_code: Option<ErrorCode>,
    /// The JSON Pointer of the failure; `None` when valid or for
    /// `invalid_key_file`.
    pub error_path: Option<String>,
    /// The recomputed record hash (PEL 3.4) whenever it can be computed.
    pub record_hash: Option<String>,
    /// True only when the signature step 12 passed.
    pub signed: bool,
    /// `integrity.signature.key_id` when it is a string.
    pub key_id: Option<String>,
    /// The `unknown_extension` warnings, whenever the record-model step ran.
    pub warnings: Vec<Warning>,
    /// Every record-model finding (not part of the PEL 5.3 object).
    pub findings: Vec<Finding>,
}

impl ValidationReport {
    fn early(code: ErrorCode, path: Option<&str>) -> Self {
        ValidationReport {
            valid: false,
            error_code: Some(code),
            error_path: path.map(str::to_owned),
            record_hash: None,
            signed: false,
            key_id: None,
            warnings: Vec::new(),
            findings: Vec::new(),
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
        let warnings = self
            .warnings
            .iter()
            .map(|w| {
                let mut m = Map::new();
                m.insert("code", Value::from(w.code.as_str()));
                m.insert("path", Value::from(w.path.as_str()));
                Value::Object(m)
            })
            .collect();
        map.insert("warnings", Value::Array(warnings));
        Value::Object(map)
    }

    /// The RFC 8785 canonical JSON of [`Self::to_value`].
    pub fn to_canonical_json(&self) -> String {
        // The report holds only strings, booleans and nulls: always
        // canonicalizable, and the output is UTF-8.
        pel::canonicalize(&self.to_value())
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_default()
    }
}

fn report_key_id(record: &Map) -> Option<String> {
    record
        .get("integrity")?
        .get("signature")?
        .get("key_id")?
        .as_str()
        .map(str::to_owned)
}

/// Steps 2 to 13 on a value that passed step 1.
pub(crate) fn verify(
    value: &Value,
    lookup: Option<&dyn KeyLookup>,
    content: Option<&[u8]>,
    require_signature: bool,
) -> ValidationReport {
    let findings = check_record_model(value);
    let warnings: Vec<Warning> = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .map(|f| Warning {
            code: f.code.as_str().to_owned(),
            path: f.path.clone(),
        })
        .collect();
    let record = value.as_object();
    let record_hash = record.and_then(|r| pel::record_hash(r).ok());
    let key_id = record.and_then(report_key_id);
    let mut report = ValidationReport {
        valid: false,
        error_code: None,
        error_path: None,
        record_hash,
        signed: false,
        key_id,
        warnings,
        findings,
    };
    let fail = |mut report: ValidationReport, code: ErrorCode, path: &str| {
        report.error_code = Some(code);
        report.error_path = Some(path.to_owned());
        report
    };

    // Step 2: the record model.
    if let Some(first) = report
        .findings
        .iter()
        .find(|f| f.severity == Severity::Error)
    {
        let (code, path) = (first.code, first.path.clone());
        return fail(report, code, &path);
    }
    // The model passed, so the record is an object with an integrity object.
    let (Some(record), Some(integrity)) = (
        record,
        record
            .and_then(|r| r.get("integrity"))
            .and_then(Value::as_object),
    ) else {
        return fail(report, ErrorCode::InvalidField, "");
    };

    // Step 3: parameters_hash (PEL 3.3).
    if let Some(transformation) = record.get("transformation").and_then(Value::as_object) {
        let parameters = transformation.get("parameters").and_then(Value::as_object);
        let expected = pel::parameters_hash(parameters).ok();
        let claimed = transformation
            .get("parameters_hash")
            .and_then(Value::as_str);
        if expected.is_none() || claimed != expected.as_deref() {
            return fail(
                report,
                ErrorCode::ParametersHashMismatch,
                "/transformation/parameters_hash",
            );
        }
    }
    // Step 4: record_hash (PEL 3.4).
    let claimed = integrity.get("record_hash").and_then(Value::as_str);
    if report.record_hash.is_none() || claimed != report.record_hash.as_deref() {
        return fail(
            report,
            ErrorCode::RecordHashMismatch,
            "/integrity/record_hash",
        );
    }
    // Step 5: content_hash (PEL 3.2), only when content is supplied.
    if let Some(content) = content {
        let claimed = integrity.get("content_hash").and_then(Value::as_str);
        if claimed != Some(pel::content_hash(content).as_str()) {
            return fail(
                report,
                ErrorCode::ContentHashMismatch,
                "/integrity/content_hash",
            );
        }
    }
    // Steps 6 to 13.
    let result = verify_signature(value, lookup, require_signature);
    report.valid = result.valid;
    report.error_code = result.error_code;
    report.error_path = result.error_path;
    report.signed = result.signed;
    report
}

/// Run `body`; a panic (which no input should cause) becomes the
/// fail-closed report `invalid_field` at `""`.
fn fail_closed(body: impl FnOnce() -> ValidationReport) -> ValidationReport {
    panic::catch_unwind(AssertUnwindSafe(body))
        .unwrap_or_else(|_| ValidationReport::early(ErrorCode::InvalidField, Some("")))
}

/// Verify the record document `data` per PEL 5.2 and return the PEL 5.3
/// report.
///
/// Step 0 resolves `trust` (a key file that does not load is
/// `invalid_key_file` with a null path); step 1 is [`pel::parse_strict`]
/// (its code at `""`); step 2 is [`check_record_model`] (the first error
/// finding); steps 3 to 5 compare `parameters_hash`, `record_hash` and,
/// when `content` is given, `content_hash`; steps 6 to 13 are
/// [`verify_signature`]. `require_signature` turns an unsigned record into
/// `signature_missing`. Never panics.
pub fn validate_record_bytes(
    data: &[u8],
    trust: Trust<'_>,
    content: Option<&[u8]>,
    require_signature: bool,
) -> ValidationReport {
    fail_closed(|| {
        let Some(resolved) = resolve_trust(trust) else {
            return ValidationReport::early(ErrorCode::InvalidKeyFile, None);
        };
        match pel::parse_strict(data) {
            Ok(value) => verify(&value, resolved.lookup(), content, require_signature),
            Err(err) => ValidationReport::early(err.code, Some("")),
        }
    })
}

/// [`validate_record_bytes`] for an already parsed value: step 1 applies
/// the value-level rules ([`pel::check_value`]). For every value this
/// gives the same report as validating its JSON text. Never panics.
pub fn validate_record(
    value: &Value,
    trust: Trust<'_>,
    content: Option<&[u8]>,
    require_signature: bool,
) -> ValidationReport {
    fail_closed(|| {
        let Some(resolved) = resolve_trust(trust) else {
            return ValidationReport::early(ErrorCode::InvalidKeyFile, None);
        };
        if let Some(code) = pel::check_value(value, MaxDepth::DEFAULT) {
            return ValidationReport::early(code, Some(""));
        }
        verify(value, resolved.lookup(), content, require_signature)
    })
}

/// A validator with fixed trust and `require_signature` (the Python SDK's
/// `CPLValidator`).
#[derive(Clone, Copy, Default)]
pub struct CPLValidator<'a> {
    /// The trust input of step 0.
    pub trust: Trust<'a>,
    /// Fail unsigned records with `signature_missing`.
    pub require_signature: bool,
}

impl<'a> CPLValidator<'a> {
    /// A validator.
    pub fn new(trust: Trust<'a>, require_signature: bool) -> Self {
        CPLValidator {
            trust,
            require_signature,
        }
    }

    /// [`validate_record_bytes`] with this validator's settings.
    pub fn validate(&self, data: &[u8], content: Option<&[u8]>) -> ValidationReport {
        validate_record_bytes(data, self.trust, content, self.require_signature)
    }

    /// [`validate_record`] with this validator's settings.
    pub fn validate_value(&self, value: &Value, content: Option<&[u8]>) -> ValidationReport {
        validate_record(value, self.trust, content, self.require_signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        assert!(is_record_id("cpl:550e8400-e29b-41d4-a716-446655440000"));
        assert!(!is_record_id("cpl:550e8400-e29b-31d4-a716-446655440000"));
        assert!(!is_record_id("cpl:550e8400-e29b-41d4-c716-446655440000"));
        assert!(!is_record_id("cpl:550E8400-e29b-41d4-a716-446655440000"));
        assert!(is_sha256_hash(pel::EMPTY_HASH));
        assert!(!is_sha256_hash(&pel::EMPTY_HASH.to_uppercase()));
        assert!(is_hash_key_id("a.b_c:d-E9"));
        assert!(!is_hash_key_id(""));
        assert!(!is_hash_key_id(&"a".repeat(129)));
        assert!(is_timestamp_token(&"A".repeat(64)));
        assert!(!is_timestamp_token(&"A".repeat(65)));
        assert!(is_timestamp_token(&"A".repeat(66)));
        assert!(!is_timestamp_token(&"A".repeat(63)));
        assert!(!is_timestamp_token(&format!("{}=", "A".repeat(64))));
    }

    #[test]
    fn document_order_rules() {
        let mut paths = vec![
            "/input_refs/10",
            "/b",
            "/input_refs/9",
            "",
            "/input_refs",
            "/\u{e000}",
            "/\u{1f600}",
            "/10",
            "/9",
            "/a~1b",
        ];
        paths.sort_by(|a, b| document_order(a, b));
        assert_eq!(
            paths,
            [
                "",
                "/9",
                "/10",
                "/a~1b",
                "/b",
                "/input_refs",
                "/input_refs/9",
                "/input_refs/10",
                "/\u{1f600}",
                "/\u{e000}",
            ]
        );
        assert_eq!(document_order("/007", "/7"), Ordering::Equal);
        assert_eq!(pointer(&["a/b", "c~d"]), "/a~1b/c~0d");
        assert_eq!(pointer::<&str>(&[]), "");
    }

    #[test]
    fn numbers() {
        assert_eq!(as_integral(&Value::Float(3.0)), Some(3.0));
        assert_eq!(as_integral(&Value::Float(3.5)), None);
        assert_eq!(as_integral(&Value::Float(9_007_199_254_740_992.0)), None);
        assert_eq!(as_integral(&Value::Bool(true)), None);
        assert_eq!(as_number(&Value::Int(2)), Some(2.0));
    }
}
