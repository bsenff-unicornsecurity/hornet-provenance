//! CPL v0.2 vocabularies (CPL 3.2, 3.3, 3.4), the extension-name rule of
//! CPL 3.9 and the record-model error type.
//!
//! [`ProducerType`], [`Operation`] and [`RefType`] accept extension values
//! (`x-<vendor>-<name>`, CPL 3.9) through their `Extension` variant;
//! [`ExecutionEnvironment`] has no extension values. `From<&str>` maps a
//! registered value to its variant and anything else to `Extension`
//! *without* checking the pattern (like a plain string in the Python SDK);
//! `parse` and `coerce` check it.

use std::fmt;

use crate::error::{ErrorCode, PelError};

/// Wire-format version of the record model (CPL 3.1, 3.10).
pub const CPL_VERSION: &str = "0.2";

/// True when `text` matches the extension pattern of CPL 3.9,
/// `x-[a-z0-9]+(-[a-z0-9]+)+` (ASCII only, the whole string).
pub fn is_extension_name(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("x-") else {
        return false;
    };
    let mut segments = 0;
    for segment in rest.split('-') {
        if segment.is_empty()
            || !segment
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return false;
        }
        segments += 1;
    }
    segments >= 2
}

/// A structural error in a CPL record (CPL 6.2): a CPL 6.3 or PEL 2.5
/// code and the RFC 6901 JSON Pointer of the failure (`""` for the whole
/// document; for a missing member, the pointer to where it would be).
///
/// API misuse (for example an HMAC key without its `hash_key_id`) is
/// [`ErrorCode::InvalidArgument`] at `""`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CPLRecordError {
    /// The error code.
    pub code: ErrorCode,
    /// The JSON Pointer of the failure.
    pub path: String,
    /// A human-readable description (not part of any wire format).
    pub message: String,
}

impl CPLRecordError {
    /// Build an error.
    pub fn new(code: ErrorCode, path: impl Into<String>, message: impl Into<String>) -> Self {
        CPLRecordError {
            code,
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for CPLRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = if self.path.is_empty() {
            "/"
        } else {
            &self.path
        };
        write!(f, "{} at {}", self.code, path)?;
        if !self.message.is_empty() {
            write!(f, " ({})", self.message)?;
        }
        Ok(())
    }
}

impl std::error::Error for CPLRecordError {}

impl From<CPLRecordError> for PelError {
    fn from(e: CPLRecordError) -> Self {
        PelError::at(e.code, e.path, e.message)
    }
}

impl From<PelError> for CPLRecordError {
    /// A PEL error at its path, or at `""` when it has none.
    fn from(e: PelError) -> Self {
        CPLRecordError::new(e.code, e.path.unwrap_or_default(), e.message)
    }
}

macro_rules! extensible_vocabulary {
    (
        $(#[$meta:meta])*
        $name:ident, $section:literal {
            $($(#[$vmeta:meta])* $variant:ident => $text:literal),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$vmeta])* $variant,)+
            /// An extension value (CPL 3.9). Values built by `parse` or
            /// `coerce` match `x-<vendor>-<name>`; `From<&str>` does not check.
            Extension(String),
        }

        impl $name {
            /// The registered values, in the order of the specification.
            pub const VALUES: &'static [&'static str] = &[$($text),+];

            /// The wire string.
            pub fn as_str(&self) -> &str {
                match self {
                    $($name::$variant => $text,)+
                    $name::Extension(text) => text,
                }
            }

            /// The registered variant for `text`, if any (no extensions).
            pub fn registered(text: &str) -> Option<Self> {
                match text {
                    $($text => Some($name::$variant),)+
                    _ => None,
                }
            }

            /// A registered value, or an extension value matching
            /// `x-<vendor>-<name>`; `None` otherwise.
            pub fn parse(text: &str) -> Option<Self> {
                Self::registered(text).or_else(|| {
                    is_extension_name(text).then(|| $name::Extension(text.to_owned()))
                })
            }

            /// [`Self::parse`], failing with `invalid_field` at `path`.
            pub fn coerce(text: &str, path: &str) -> Result<Self, CPLRecordError> {
                Self::parse(text).ok_or_else(|| {
                    CPLRecordError::new(
                        ErrorCode::InvalidField,
                        path,
                        concat!(
                            "expected a value of ",
                            stringify!($name),
                            " (",
                            $section,
                            "), or an extension value matching x-<vendor>-<name>"
                        ),
                    )
                })
            }

            /// True for a registered value; false for an extension value
            /// (even one spelled like a registered value).
            pub fn is_registered(&self) -> bool {
                !matches!(self, $name::Extension(_))
            }
        }

        impl From<&str> for $name {
            fn from(text: &str) -> Self {
                Self::registered(text).unwrap_or_else(|| $name::Extension(text.to_owned()))
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

extensible_vocabulary! {
    /// Type of entity that produced the output (CPL 3.2).
    ProducerType, "CPL 3.2" {
        /// `local_llm`.
        LocalLlm => "local_llm",
        /// `external_llm`.
        ExternalLlm => "external_llm",
        /// `tool`.
        Tool => "tool",
        /// `orchestrator`.
        Orchestrator => "orchestrator",
        /// `agent`.
        Agent => "agent",
        /// `human`.
        Human => "human",
    }
}

extensible_vocabulary! {
    /// Type of transformation performed (CPL 3.4).
    Operation, "CPL 3.4" {
        /// `generate`.
        Generate => "generate",
        /// `summarize`.
        Summarize => "summarize",
        /// `translate`.
        Translate => "translate",
        /// `plan`.
        Plan => "plan",
        /// `route`.
        Route => "route",
        /// `compose`.
        Compose => "compose",
        /// `retrieve`.
        Retrieve => "retrieve",
        /// `edit`.
        Edit => "edit",
        /// `review`.
        Review => "review",
        /// `verify`.
        Verify => "verify",
        /// `build`.
        Build => "build",
        /// `publish`.
        Publish => "publish",
        /// `decide`.
        Decide => "decide",
    }
}

extensible_vocabulary! {
    /// Type of input reference (CPL 3.3).
    RefType, "CPL 3.3" {
        /// `cpl_record`: `hash` is the referenced record's `record_hash`.
        CplRecord => "cpl_record",
        /// `user_input`.
        UserInput => "user_input",
        /// `memory`.
        Memory => "memory",
        /// `document`.
        Document => "document",
        /// `tool_result`.
        ToolResult => "tool_result",
        /// `artifact`.
        Artifact => "artifact",
        /// `attestation`.
        Attestation => "attestation",
    }
}

/// Where the execution occurred (CPL 3.2); there are no extension values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum ExecutionEnvironment {
    /// `local` (the emitter default).
    #[default]
    Local,
    /// `remote`.
    Remote,
    /// `hybrid`.
    Hybrid,
}

impl ExecutionEnvironment {
    /// The registered values, in the order of the specification.
    pub const VALUES: &'static [&'static str] = &["local", "remote", "hybrid"];

    /// The wire string.
    pub fn as_str(self) -> &'static str {
        match self {
            ExecutionEnvironment::Local => "local",
            ExecutionEnvironment::Remote => "remote",
            ExecutionEnvironment::Hybrid => "hybrid",
        }
    }

    /// The variant for `text`, if registered.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "local" => Some(ExecutionEnvironment::Local),
            "remote" => Some(ExecutionEnvironment::Remote),
            "hybrid" => Some(ExecutionEnvironment::Hybrid),
            _ => None,
        }
    }

    /// [`Self::parse`], failing with `invalid_field` at `path`.
    pub fn coerce(text: &str, path: &str) -> Result<Self, CPLRecordError> {
        Self::parse(text).ok_or_else(|| {
            CPLRecordError::new(
                ErrorCode::InvalidField,
                path,
                "expected a value of ExecutionEnvironment (CPL 3.2)",
            )
        })
    }
}

impl AsRef<str> for ExecutionEnvironment {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for ExecutionEnvironment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_pattern() {
        for good in ["x-acme-bot", "x-a-b-c", "x-0-9", "x-hcpl-retroactive"] {
            assert!(is_extension_name(good), "{good}");
        }
        for bad in [
            "", "x-", "x-a", "x-a-", "x--a", "x-a--b", "X-a-b", "x-A-b", "y-a-b", "x-a-b ",
            "x-é-b", "x-a_b-c",
        ] {
            assert!(!is_extension_name(bad), "{bad}");
        }
    }

    #[test]
    fn vocabulary_parsing() {
        assert_eq!(ProducerType::parse("tool"), Some(ProducerType::Tool));
        assert_eq!(
            ProducerType::parse("x-acme-bot"),
            Some(ProducerType::Extension("x-acme-bot".into()))
        );
        assert_eq!(ProducerType::parse("robot"), None);
        assert_eq!(
            ProducerType::from("robot"),
            ProducerType::Extension("robot".into())
        );
        let err = Operation::coerce("frobnicate", "/transformation/operation").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidField);
        assert_eq!(err.path, "/transformation/operation");
        assert_eq!(RefType::VALUES.len(), 7);
        assert_eq!(Operation::VALUES.len(), 13);
        assert_eq!(ProducerType::VALUES.len(), 6);
        assert!(RefType::CplRecord.is_registered());
        assert_eq!(RefType::Artifact.to_string(), "artifact");
        assert_eq!(
            ExecutionEnvironment::parse("hybrid"),
            Some(ExecutionEnvironment::Hybrid)
        );
        assert!(ExecutionEnvironment::coerce("x-acme-env", "/p").is_err());
        assert_eq!(ExecutionEnvironment::default().as_ref(), "local");
    }

    #[test]
    fn error_display() {
        let e = CPLRecordError::new(ErrorCode::MissingField, "", "");
        assert_eq!(e.to_string(), "missing_field at /");
        let e = CPLRecordError::new(ErrorCode::InvalidField, "/a", "why");
        assert_eq!(e.to_string(), "invalid_field at /a (why)");
        let p: PelError = e.clone().into();
        assert_eq!(p.path.as_deref(), Some("/a"));
        assert_eq!(CPLRecordError::from(p), e);
    }
}
