//! Registered extensions and extension values of CPL v0.2 (CPL 3.9, 3.11
//! to 3.14).
//!
//! The record model is closed except for `extensions`, so v0.2 states what
//! it has no member for through names and values with the reserved vendor
//! segment `hcpl`. Registering them is not a wire change (CPL 3.10): every
//! v0.2 validator accepts the values, and one that predates a registered
//! name reports only the warning `unknown_extension`.
//!
//! This module holds the registered vocabulary and small builders and
//! accessors for it. The rules a validator applies to registered names are
//! in [`crate::validator`]; this module validates nothing a record would
//! not be checked for anyway when it is emitted.
//!
//! The behaviour matches `hornet_cpl.extensions` of the Python reference SDK.

use crate::error::ErrorCode;
use crate::pel;
use crate::record::InputRef;
use crate::types::{CPLRecordError, RefType};
use crate::value::{Map, Value};

/// The retroactive marker (CPL 3.9, 4.3).
pub const RETROACTIVE: &str = "x-hcpl-retroactive";

/// The state-transition extension (CPL 3.12).
pub const TRANSITION: &str = "x-hcpl-transition";

/// The input-relations extension (CPL 3.13).
pub const RELATIONS: &str = "x-hcpl-relations";

/// The loop-iteration extension (CPL 3.13).
pub const ITERATION: &str = "x-hcpl-iteration";

/// The profile declaration (CPL 3.14).
pub const PROFILE: &str = "x-hcpl-profile";

/// Registered lifecycle values of `transformation.operation` (CPL 3.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LifecycleOperation {
    /// `x-hcpl-create`.
    Create,
    /// `x-hcpl-provision`.
    Provision,
    /// `x-hcpl-advertise`.
    Advertise,
    /// `x-hcpl-grant`.
    Grant,
    /// `x-hcpl-deny`.
    Deny,
    /// `x-hcpl-renew`.
    Renew,
    /// `x-hcpl-attach`.
    Attach,
    /// `x-hcpl-update`.
    Update,
    /// `x-hcpl-retain`.
    Retain,
    /// `x-hcpl-release`.
    Release,
    /// `x-hcpl-expire`.
    Expire,
    /// `x-hcpl-revoke`.
    Revoke,
    /// `x-hcpl-evict`.
    Evict,
    /// `x-hcpl-delete`.
    Delete,
    /// `x-hcpl-transition`.
    Transition,
}

impl LifecycleOperation {
    /// Every registered value, in the order of the specification.
    pub const ALL: [LifecycleOperation; 15] = [
        LifecycleOperation::Create,
        LifecycleOperation::Provision,
        LifecycleOperation::Advertise,
        LifecycleOperation::Grant,
        LifecycleOperation::Deny,
        LifecycleOperation::Renew,
        LifecycleOperation::Attach,
        LifecycleOperation::Update,
        LifecycleOperation::Retain,
        LifecycleOperation::Release,
        LifecycleOperation::Expire,
        LifecycleOperation::Revoke,
        LifecycleOperation::Evict,
        LifecycleOperation::Delete,
        LifecycleOperation::Transition,
    ];

    /// The wire string.
    pub fn as_str(&self) -> &'static str {
        match self {
            LifecycleOperation::Create => "x-hcpl-create",
            LifecycleOperation::Provision => "x-hcpl-provision",
            LifecycleOperation::Advertise => "x-hcpl-advertise",
            LifecycleOperation::Grant => "x-hcpl-grant",
            LifecycleOperation::Deny => "x-hcpl-deny",
            LifecycleOperation::Renew => "x-hcpl-renew",
            LifecycleOperation::Attach => "x-hcpl-attach",
            LifecycleOperation::Update => "x-hcpl-update",
            LifecycleOperation::Retain => "x-hcpl-retain",
            LifecycleOperation::Release => "x-hcpl-release",
            LifecycleOperation::Expire => "x-hcpl-expire",
            LifecycleOperation::Revoke => "x-hcpl-revoke",
            LifecycleOperation::Evict => "x-hcpl-evict",
            LifecycleOperation::Delete => "x-hcpl-delete",
            LifecycleOperation::Transition => "x-hcpl-transition",
        }
    }
}

/// Registered resource values of `input_refs[].ref_type` (CPL 3.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResourceRefType {
    /// `x-hcpl-lease`.
    Lease,
    /// `x-hcpl-capability`.
    Capability,
    /// `x-hcpl-lane`.
    Lane,
    /// `x-hcpl-storage-object`.
    StorageObject,
    /// `x-hcpl-unresolved-record`.
    UnresolvedRecord,
}

impl ResourceRefType {
    /// Every registered value, in the order of the specification.
    pub const ALL: [ResourceRefType; 5] = [
        ResourceRefType::Lease,
        ResourceRefType::Capability,
        ResourceRefType::Lane,
        ResourceRefType::StorageObject,
        ResourceRefType::UnresolvedRecord,
    ];

    /// The wire string.
    pub fn as_str(&self) -> &'static str {
        match self {
            ResourceRefType::Lease => "x-hcpl-lease",
            ResourceRefType::Capability => "x-hcpl-capability",
            ResourceRefType::Lane => "x-hcpl-lane",
            ResourceRefType::StorageObject => "x-hcpl-storage-object",
            ResourceRefType::UnresolvedRecord => "x-hcpl-unresolved-record",
        }
    }
}

/// Registered relations of a `cpl_record` input (CPL 3.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Relation {
    /// `derived_from`: the parent's output was consumed (the default).
    DerivedFrom,
    /// `triggered_by`: the parent triggered the record.
    TriggeredBy,
    /// `supersedes`: the record supersedes the parent.
    Supersedes,
}

impl Relation {
    /// Every registered relation, in the order of the specification.
    pub const ALL: [Relation; 3] = [
        Relation::DerivedFrom,
        Relation::TriggeredBy,
        Relation::Supersedes,
    ];

    /// The wire string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Relation::DerivedFrom => "derived_from",
            Relation::TriggeredBy => "triggered_by",
            Relation::Supersedes => "supersedes",
        }
    }
}

/// Signing profiles (CPL 3.14).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SigningProfile {
    /// `signed`: the default, a signature is required.
    Signed,
    /// `chained-only`: no signature; the record is bound only by its chain.
    ChainedOnly,
}

impl SigningProfile {
    /// Every signing profile, in the order of the specification.
    pub const ALL: [SigningProfile; 2] = [SigningProfile::Signed, SigningProfile::ChainedOnly];

    /// The wire string.
    pub fn as_str(&self) -> &'static str {
        match self {
            SigningProfile::Signed => "signed",
            SigningProfile::ChainedOnly => "chained-only",
        }
    }
}

/// Content profiles (CPL 3.14).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContentProfile {
    /// `full`: the default, content can be supplied to a verifier.
    Full,
    /// `digest-only`: the content is kept only as its digest.
    DigestOnly,
}

impl ContentProfile {
    /// Every content profile, in the order of the specification.
    pub const ALL: [ContentProfile; 2] = [ContentProfile::Full, ContentProfile::DigestOnly];

    /// The wire string.
    pub fn as_str(&self) -> &'static str {
        match self {
            ContentProfile::Full => "full",
            ContentProfile::DigestOnly => "digest-only",
        }
    }
}

/// An identity-binding reference to a subject (CPL 3.11).
///
/// `hash` is the content hash of the UTF-8 bytes of `subject_id`: it binds
/// the subject's name and nothing about its state.
pub fn subject_ref(subject_type: &str, subject_id: &str) -> InputRef {
    InputRef::for_content(
        RefType::from(subject_type),
        subject_id,
        subject_id.as_bytes(),
    )
}

/// An `x-hcpl-unresolved-record` reference to `record_id` (CPL 3.11).
///
/// Use it only when the record's `record_hash` is not available; it is not
/// an edge, so chain verification ignores it.
pub fn unresolved_record_ref(record_id: &str) -> InputRef {
    subject_ref(ResourceRefType::UnresolvedRecord.as_str(), record_id)
}

/// An `x-hcpl-transition` value (CPL 3.12).
///
/// `subject_type` and `subject_id` are the `ref_type` and `ref_id` of the
/// subject reference. `from` is the state before the transition (`None`
/// when the subject did not exist), `to` the state after (`None` when it no
/// longer exists). `sequence` is the position in the subject's history (at
/// least 1); `None` omits it.
///
/// The record must also list the subject reference in its `input_refs` (for
/// example [`subject_ref`]); emitting validates that.
pub fn transition(
    subject_type: &str,
    subject_id: &str,
    from: Option<&str>,
    to: Option<&str>,
    sequence: Option<u64>,
) -> Value {
    let state = |s: Option<&str>| s.map_or(Value::Null, Value::from);
    let mut value = Map::new();
    value.insert("subject_type", Value::from(subject_type));
    value.insert("subject_id", Value::from(subject_id));
    value.insert("from", state(from));
    value.insert("to", state(to));
    if let Some(sequence) = sequence {
        // Sequences beyond i64 are not representable in the value model.
        value.insert(
            "sequence",
            i64::try_from(sequence).map_or(Value::Float(sequence as f64), Value::Int),
        );
    }
    Value::Object(value)
}

/// The transition document of CPL 3.12.
///
/// The document holds `operation` and the `subject_type`, `subject_id`,
/// `from` and `to` members of the transition `value`, plus any further
/// `members` (which must not carry personal data or secrets).
///
/// Fails with `invalid_argument` when `value` lacks one of the four
/// members or a further member would replace one of the five.
pub fn transition_document(
    operation: &str,
    value: &Value,
    members: &[(&str, Value)],
) -> Result<Value, CPLRecordError> {
    let mut document = Map::new();
    document.insert("operation", Value::from(operation));
    for name in ["subject_type", "subject_id", "from", "to"] {
        let member = value.get(name).ok_or_else(|| {
            CPLRecordError::new(
                ErrorCode::InvalidArgument,
                "",
                format!("transition value lacks {name:?}"),
            )
        })?;
        document.insert(name, member.clone());
    }
    for (name, member) in members {
        if document.contains_key(name) {
            return Err(CPLRecordError::new(
                ErrorCode::InvalidArgument,
                "",
                format!("member {name:?} is set by the transition"),
            ));
        }
        document.insert(*name, member.clone());
    }
    Ok(Value::Object(document))
}

/// The JCS bytes of [`transition_document`] (the record content).
pub fn transition_content(
    operation: &str,
    value: &Value,
    members: &[(&str, Value)],
) -> Result<Vec<u8>, CPLRecordError> {
    let document = transition_document(operation, value, members)?;
    Ok(pel::canonicalize(&document)?)
}

/// The `x-hcpl-transition` value of `record` (a record object), or `None`.
///
/// The value is returned as stored; validate the record to know it is
/// well-formed.
pub fn transition_of(record: &Value) -> Option<&Value> {
    record
        .get("extensions")?
        .as_object()?
        .get(TRANSITION)
        .filter(|v| v.as_object().is_some())
}

/// An `x-hcpl-relations` value (CPL 3.13): a parent's `record_id` mapped to
/// its relation (a [`Relation`] string or an extension value).
///
/// The record must reference every parent as a `cpl_record` input (for
/// example through `parent_records`); emitting validates that.
///
/// Fails with `invalid_argument` when `mapping` is empty.
pub fn relations(mapping: &[(&str, &str)]) -> Result<Value, CPLRecordError> {
    if mapping.is_empty() {
        return Err(CPLRecordError::new(
            ErrorCode::InvalidArgument,
            "",
            "x-hcpl-relations needs at least one member",
        ));
    }
    let mut value = Map::new();
    for (record_id, relation) in mapping {
        value.insert(*record_id, Value::from(*relation));
    }
    Ok(Value::Object(value))
}

/// An `x-hcpl-iteration` value (CPL 3.13): pass `number` (1 for the first)
/// of the loop `loop_id`.
pub fn iteration(loop_id: &str, number: u64) -> Value {
    let mut value = Map::new();
    value.insert("loop_id", Value::from(loop_id));
    value.insert(
        "iteration",
        i64::try_from(number).map_or(Value::Float(number as f64), Value::Int),
    );
    Value::Object(value)
}

/// `(ref_id, relation)` for every `cpl_record` input of `record` (a record
/// object), in `input_refs` order (CPL 3.13).
///
/// A parent without a member in `x-hcpl-relations` is `derived_from`; a
/// member that is not a string maps to `""`. For chain verification every
/// parent is an edge.
pub fn parents(record: &Value) -> Vec<(String, String)> {
    let Some(refs) = record.get("input_refs").and_then(Value::as_array) else {
        return Vec::new();
    };
    let explicit = extension(record, RELATIONS);
    let mut out = Vec::new();
    for entry in refs {
        if entry.get("ref_type").and_then(Value::as_str) != Some("cpl_record") {
            continue;
        }
        if let Some(ref_id) = entry.get("ref_id").and_then(Value::as_str) {
            let relation = match explicit.and_then(|m| m.get(ref_id)) {
                None => Relation::DerivedFrom.as_str(),
                Some(v) => v.as_str().unwrap_or(""),
            };
            out.push((ref_id.to_owned(), relation.to_owned()));
        }
    }
    out
}

/// The `x-hcpl-iteration` value of `record` (a record object), or `None`.
pub fn iteration_of(record: &Value) -> Option<&Value> {
    record
        .get("extensions")?
        .as_object()?
        .get(ITERATION)
        .filter(|v| v.as_object().is_some())
}

/// `extensions[name]` of `record` when it is an object.
fn extension<'a>(record: &'a Value, name: &str) -> Option<&'a Map> {
    record
        .get("extensions")?
        .as_object()?
        .get(name)?
        .as_object()
}

/// An `x-hcpl-profile` value (CPL 3.14) with the given members.
///
/// A `chained-only` record must be emitted without a signer, and
/// `content_reason` goes only with `digest-only` content; emitting
/// validates both.
///
/// Fails with `invalid_argument` when no member is given.
pub fn profile(
    signing: Option<&str>,
    content: Option<&str>,
    content_reason: Option<&str>,
) -> Result<Value, CPLRecordError> {
    let mut value = Map::new();
    for (name, member) in [
        ("signing", signing),
        ("content", content),
        ("content_reason", content_reason),
    ] {
        if let Some(member) = member {
            value.insert(name, Value::from(member));
        }
    }
    if value.is_empty() {
        return Err(CPLRecordError::new(
            ErrorCode::InvalidArgument,
            "",
            "x-hcpl-profile needs at least one member",
        ));
    }
    Ok(Value::Object(value))
}

/// The `x-hcpl-profile` value of `record` (a record object), or `None`
/// when it declares no profile (the default signed profile with full
/// content).
pub fn profile_of(record: &Value) -> Option<&Value> {
    record
        .get("extensions")?
        .as_object()?
        .get(PROFILE)
        .filter(|v| v.as_object().is_some())
}

/// True when `record` declares `digest-only` content (CPL 3.14).
///
/// Withheld content will not be supplied to a verifier, by design; a record
/// without the declaration whose content is not supplied is merely absent
/// from that verification.
pub fn content_withheld(record: &Value) -> bool {
    profile_of(record)
        .and_then(|p| p.get("content"))
        .and_then(Value::as_str)
        == Some(ContentProfile::DigestOnly.as_str())
}
