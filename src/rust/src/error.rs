//! Error codes (PEL 2.5, 3.7, 5.4, the CPL 6.3 record-model codes and the
//! `unknown_extension` warning) and the error type carried by every
//! fallible function.

use std::fmt;

/// A PEL / CPL error code. [`ErrorCode::as_str`] is the exact wire string.
///
/// `InvalidArgument` is not a specification code: it marks API misuse (for
/// example an HMAC key shorter than 32 bytes) and is never produced by
/// parsing or verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// PEL 2.5: not valid UTF-8, a byte order mark, or not exactly one JSON text.
    InvalidJson,
    /// PEL 2.5 / CPL 4.4: nesting depth above `max_nesting_depth`.
    LimitExceeded,
    /// PEL 2.5: two member names equal after unescaping.
    DuplicateKey,
    /// PEL 2.5: `NaN`, `Infinity`, `-Infinity`, or a number that overflows a double.
    NumberNotFinite,
    /// PEL 2.5: an integer literal outside -(2^53-1) to 2^53-1.
    IntegerOutOfRange,
    /// PEL 2.5: a `\uD800`-`\uDFFF` escape that is not part of a valid pair.
    LoneSurrogate,
    /// CPL 6.3: `cpl_version` is not `"0.2"`.
    UnsupportedVersion,
    /// CPL 6.3: a required member is missing.
    MissingField,
    /// CPL 6.3: a member not defined by the record model.
    UnknownField,
    /// CPL 6.3: a member has the wrong type or format.
    InvalidField,
    /// CPL 6.3: a timestamp string that is not a CPL 3.1 timestamp.
    InvalidTimestamp,
    /// CPL 6.3: two `input_refs` entries with the same `(ref_type, ref_id)`.
    DuplicateInputRef,
    /// CPL 6.2: an unregistered extension name (a warning, never an error).
    UnknownExtension,
    /// PEL 3.7.
    ParametersHashMismatch,
    /// PEL 3.7.
    RecordHashMismatch,
    /// PEL 3.7.
    ContentHashMismatch,
    /// PEL 5.4 step 0.
    InvalidKeyFile,
    /// PEL 5.4 step 6.
    SignatureMissing,
    /// PEL 5.4 step 6: the record declares a signing profile the verifier
    /// does not accept (CPL 3.14).
    ProfileNotAccepted,
    /// PEL 5.4 step 7.
    UnsupportedAlgorithm,
    /// PEL 5.4 step 8.
    MalformedSignature,
    /// PEL 5.4 step 9.
    UnknownKey,
    /// PEL 5.4 step 10.
    SignerMismatch,
    /// PEL 5.4 step 11.
    KeyOutsideValidity,
    /// PEL 5.4 step 12.
    SignatureInvalid,
    /// CPL 5.4: the bundle's top level or shape is not the object of CPL 5.1.
    InvalidBundle,
    /// CPL 5.4: `bundle_version` is not the string `"0.2"` (CPL 5.1).
    UnsupportedBundleVersion,
    /// CPL 4.5 step 3: two bundle records carry the same `record_id`.
    DuplicateRecordId,
    /// CPL 4.5 step 4: a `cpl_record` `ref_id` does not resolve into the
    /// bundle's records.
    MissingAncestor,
    /// CPL 4.5 step 5: the `cpl_record` references form a cycle.
    CycleDetected,
    /// CPL 4.5 step 6: an input reference's hash differs from its parent's
    /// `integrity.record_hash`.
    InputHashMismatch,
    /// CPL 4.5 step 7: a record appears before one of its parents.
    NotTopological,
    /// CPL 4.5 step 8: a record is not an ancestor of the last record.
    OrphanRecord,
    /// CPL 4.5 step 9: the last record's `integrity.content_hash` differs
    /// from the subject's `content_hash`.
    SubjectMismatch,
    /// CPL 4.5 step 10: the artifact's hash differs from the subject's
    /// `content_hash`.
    ArtifactMismatch,
    /// Not a specification code: a caller passed an unusable argument.
    InvalidArgument,
}

impl ErrorCode {
    /// The PEL 2.5 parse codes in rank order (PEL 2.2).
    pub const PARSE_CODES: [ErrorCode; 6] = [
        ErrorCode::InvalidJson,
        ErrorCode::LimitExceeded,
        ErrorCode::DuplicateKey,
        ErrorCode::NumberNotFinite,
        ErrorCode::IntegerOutOfRange,
        ErrorCode::LoneSurrogate,
    ];

    /// The CPL 6.3 record-model error codes in precedence order (the order
    /// of the CPL 6.3 table).
    pub const RECORD_MODEL_CODES: [ErrorCode; 6] = [
        ErrorCode::UnsupportedVersion,
        ErrorCode::MissingField,
        ErrorCode::UnknownField,
        ErrorCode::InvalidField,
        ErrorCode::InvalidTimestamp,
        ErrorCode::DuplicateInputRef,
    ];

    /// The CPL 4.5 / 5.4 chain and bundle codes in order.
    pub const CHAIN_CODES: [ErrorCode; 10] = [
        ErrorCode::InvalidBundle,
        ErrorCode::UnsupportedBundleVersion,
        ErrorCode::DuplicateRecordId,
        ErrorCode::MissingAncestor,
        ErrorCode::CycleDetected,
        ErrorCode::InputHashMismatch,
        ErrorCode::NotTopological,
        ErrorCode::OrphanRecord,
        ErrorCode::SubjectMismatch,
        ErrorCode::ArtifactMismatch,
    ];

    /// Every code, in declaration order.
    pub const ALL: [ErrorCode; 36] = [
        ErrorCode::InvalidJson,
        ErrorCode::LimitExceeded,
        ErrorCode::DuplicateKey,
        ErrorCode::NumberNotFinite,
        ErrorCode::IntegerOutOfRange,
        ErrorCode::LoneSurrogate,
        ErrorCode::UnsupportedVersion,
        ErrorCode::MissingField,
        ErrorCode::UnknownField,
        ErrorCode::InvalidField,
        ErrorCode::InvalidTimestamp,
        ErrorCode::DuplicateInputRef,
        ErrorCode::UnknownExtension,
        ErrorCode::ParametersHashMismatch,
        ErrorCode::RecordHashMismatch,
        ErrorCode::ContentHashMismatch,
        ErrorCode::InvalidKeyFile,
        ErrorCode::SignatureMissing,
        ErrorCode::ProfileNotAccepted,
        ErrorCode::UnsupportedAlgorithm,
        ErrorCode::MalformedSignature,
        ErrorCode::UnknownKey,
        ErrorCode::SignerMismatch,
        ErrorCode::KeyOutsideValidity,
        ErrorCode::SignatureInvalid,
        ErrorCode::InvalidBundle,
        ErrorCode::UnsupportedBundleVersion,
        ErrorCode::DuplicateRecordId,
        ErrorCode::MissingAncestor,
        ErrorCode::CycleDetected,
        ErrorCode::InputHashMismatch,
        ErrorCode::NotTopological,
        ErrorCode::OrphanRecord,
        ErrorCode::SubjectMismatch,
        ErrorCode::ArtifactMismatch,
        ErrorCode::InvalidArgument,
    ];

    /// The code whose wire string is `text`, if any.
    pub fn from_code(text: &str) -> Option<ErrorCode> {
        ErrorCode::ALL.iter().copied().find(|c| c.as_str() == text)
    }

    /// The exact code string of the specification (for example `"invalid_json"`).
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::InvalidJson => "invalid_json",
            ErrorCode::LimitExceeded => "limit_exceeded",
            ErrorCode::DuplicateKey => "duplicate_key",
            ErrorCode::NumberNotFinite => "number_not_finite",
            ErrorCode::IntegerOutOfRange => "integer_out_of_range",
            ErrorCode::LoneSurrogate => "lone_surrogate",
            ErrorCode::UnsupportedVersion => "unsupported_version",
            ErrorCode::MissingField => "missing_field",
            ErrorCode::UnknownField => "unknown_field",
            ErrorCode::InvalidField => "invalid_field",
            ErrorCode::InvalidTimestamp => "invalid_timestamp",
            ErrorCode::DuplicateInputRef => "duplicate_input_ref",
            ErrorCode::UnknownExtension => "unknown_extension",
            ErrorCode::ParametersHashMismatch => "parameters_hash_mismatch",
            ErrorCode::RecordHashMismatch => "record_hash_mismatch",
            ErrorCode::ContentHashMismatch => "content_hash_mismatch",
            ErrorCode::InvalidKeyFile => "invalid_key_file",
            ErrorCode::SignatureMissing => "signature_missing",
            ErrorCode::ProfileNotAccepted => "profile_not_accepted",
            ErrorCode::UnsupportedAlgorithm => "unsupported_algorithm",
            ErrorCode::MalformedSignature => "malformed_signature",
            ErrorCode::UnknownKey => "unknown_key",
            ErrorCode::SignerMismatch => "signer_mismatch",
            ErrorCode::KeyOutsideValidity => "key_outside_validity",
            ErrorCode::SignatureInvalid => "signature_invalid",
            ErrorCode::InvalidBundle => "invalid_bundle",
            ErrorCode::UnsupportedBundleVersion => "unsupported_bundle_version",
            ErrorCode::DuplicateRecordId => "duplicate_record_id",
            ErrorCode::MissingAncestor => "missing_ancestor",
            ErrorCode::CycleDetected => "cycle_detected",
            ErrorCode::InputHashMismatch => "input_hash_mismatch",
            ErrorCode::NotTopological => "not_topological",
            ErrorCode::OrphanRecord => "orphan_record",
            ErrorCode::SubjectMismatch => "subject_mismatch",
            ErrorCode::ArtifactMismatch => "artifact_mismatch",
            ErrorCode::InvalidArgument => "invalid_argument",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An error carrying its [`ErrorCode`], a human-readable message and, where
/// the specification defines one, an RFC 6901 JSON Pointer `path` (parse
/// errors use the empty pointer `""`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PelError {
    /// The error code.
    pub code: ErrorCode,
    /// A human-readable description (not part of any wire format).
    pub message: String,
    /// The JSON Pointer of the failure, when the specification defines one.
    pub path: Option<String>,
}

impl PelError {
    /// Build an error with no path.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        PelError {
            code,
            message: message.into(),
            path: None,
        }
    }

    /// Build an error with a JSON Pointer path.
    pub fn at(code: ErrorCode, path: impl Into<String>, message: impl Into<String>) -> Self {
        PelError {
            code,
            message: message.into(),
            path: Some(path.into()),
        }
    }
}

impl fmt::Display for PelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.path {
            Some(path) => write!(f, "{} at {:?}: {}", self.code, path, self.message),
            None => write!(f, "{}: {}", self.code, self.message),
        }
    }
}

impl std::error::Error for PelError {}
