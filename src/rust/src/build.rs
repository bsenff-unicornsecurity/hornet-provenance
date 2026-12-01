//! Build identification of the Rust SDK (docs/FORMATS.md, "Build
//! information").
//!
//! [`build_info`] names the implementation, the SDK and CPL versions and the
//! commit the crate was built from. The commit is recorded by `build.rs`
//! when the crate is built from a git checkout of this repository; the
//! Python and TypeScript SDKs report theirs the same way, so comparing the
//! three tells a stale build (a `target/` older than the source) from a
//! current one.

use crate::types::CPL_VERSION;
use crate::value::{Map, Value};

/// The implementation name reported by [`build_info`].
pub const IMPLEMENTATION: &str = "rust";

/// The identification of a build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildInfo {
    /// The implementation name: `"rust"`.
    pub implementation: &'static str,
    /// The SDK version (the crate version).
    pub sdk_version: &'static str,
    /// The CPL version the SDK implements.
    pub cpl_version: &'static str,
    /// The 40-hex commit the crate was built from, or `None` when it
    /// cannot be determined (a packaged crate, or git was missing).
    pub commit: Option<String>,
}

impl BuildInfo {
    /// The info as an object with `implementation`, `sdk_version`,
    /// `cpl_version` and `commit` (null when unknown).
    pub fn to_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("implementation", Value::from(self.implementation));
        map.insert("sdk_version", Value::from(self.sdk_version));
        map.insert("cpl_version", Value::from(self.cpl_version));
        map.insert(
            "commit",
            self.commit.as_deref().map_or(Value::Null, Value::from),
        );
        Value::Object(map)
    }
}

/// The identification of this build.
pub fn build_info() -> BuildInfo {
    let commit = env!("HORNET_CPL_COMMIT");
    BuildInfo {
        implementation: IMPLEMENTATION,
        sdk_version: env!("CARGO_PKG_VERSION"),
        cpl_version: CPL_VERSION,
        commit: (!commit.is_empty()).then(|| commit.to_owned()),
    }
}
