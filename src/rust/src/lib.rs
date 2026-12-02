//! HORNET CPL v0.2 for Rust: the Provenance Encoding Layer (PEL), the
//! record model, the emitter and the validator.
//!
//! - [`pel`]: strict JSON parsing (PEL 2.2 / 2.5), RFC 8785 canonicalization,
//!   hashing (PEL 3) and key identifiers (PEL 4.2).
//! - [`signing`]: strict base64url, the PEL 4.6 point checks, the signing
//!   input (PEL 4.3), Ed25519 signing and the cofactorless verification of
//!   PEL 4.6, and signature verification (PEL 5.2 steps 6 to 13, result of
//!   PEL 5.3).
//! - [`trust`]: pinned keys and key files (PEL 5.1).
//! - [`types`]: the CPL 3 vocabularies and the record-model error.
//! - [`record`]: the CPL v0.2 record model (CPL 3, 6.1).
//! - [`emitter`]: record creation with validation and optional signing.
//! - [`build`]: build identification ([`build_info`]).
//! - [`extensions`]: the registered extensions and lifecycle vocabulary
//!   (CPL 3.9, 3.11, 3.12).
//! - [`export_inventory`]: checked ancestry against a signed export's inventory.
//! - [`validator`]: the record-model findings (CPL 6) and the verification
//!   procedure of PEL 5.2 with the PEL 5.3 report.
//! - [`cli`]: the `hornet-cpl` command-line interface (CPL/PEL v0.2).
//!
//! The behaviour matches the Python reference SDK (`hornet_cpl`) and the
//! TypeScript SDK byte for byte; the conformance corpus in `test-vectors/`
//! decides correctness.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod build;
pub mod chain;
pub mod cli;
pub mod emitter;
pub mod error;
pub mod export_inventory;
pub mod extensions;
pub mod pel;
pub mod record;
pub mod signing;
pub mod trust;
pub mod types;
pub mod validator;
pub mod value;

pub use build::{build_info, BuildInfo};
pub use chain::{
    collect, collect_to, verify_bundle, verify_bundle_with, verify_export_policy, AcceptedProfiles,
    ChainReport, CollectToError, ExportPolicy, ExportPolicyReport, Limits,
};
pub use emitter::{CPLEmitter, Ed25519Signer, EmitRequest, RecordSigner};
pub use error::{ErrorCode, PelError};
pub use export_inventory::{build_export_inventory, verify_export_inventory, EXPORT_INVENTORY};
pub use record::CPLRecord;
pub use types::CPLRecordError;
pub use validator::{validate_record, validate_record_bytes, Trust, ValidationReport};
pub use value::{Map, Value};
