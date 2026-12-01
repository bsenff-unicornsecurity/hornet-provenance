//! Records the git commit the crate is built from as `HORNET_CPL_COMMIT`
//! (docs/FORMATS.md, "Build information"). The value is the 40-hex commit
//! of this repository's checkout, or empty when it cannot be determined (a
//! packaged crate, or git missing); this script never fails the build.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The stripped stdout of `git args` run in `dir`, when it succeeds.
fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
}

/// A path printed by `git rev-parse --git-path`, made absolute.
fn git_path(dir: &Path, name: &str) -> Option<PathBuf> {
    let path = PathBuf::from(git(dir, &["rev-parse", "--git-path", name])?);
    Some(if path.is_absolute() {
        path
    } else {
        dir.join(path)
    })
}

fn commit(dir: &Path) -> Option<String> {
    // Only this repository's src/rust counts: a copy inside another
    // repository reports no commit.
    let top = PathBuf::from(git(dir, &["rev-parse", "--show-toplevel"])?);
    let here = std::fs::canonicalize(dir).ok()?;
    if std::fs::canonicalize(top.join("src").join("rust")).ok()? != here {
        return None;
    }
    let head = git(dir, &["rev-parse", "HEAD"])?;
    (head.len() == 40 && head.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then_some(head)
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    let found = commit(&dir);
    if found.is_some() {
        // A new commit moves HEAD, or the ref HEAD points to.
        if let Some(head_file) = git_path(&dir, "HEAD") {
            println!("cargo:rerun-if-changed={}", head_file.display());
            if let Ok(text) = std::fs::read_to_string(&head_file) {
                if let Some(reference) = text.trim().strip_prefix("ref: ") {
                    if let Some(path) = git_path(&dir, reference) {
                        println!("cargo:rerun-if-changed={}", path.display());
                    }
                    if let Some(packed) = git_path(&dir, "packed-refs") {
                        println!("cargo:rerun-if-changed={}", packed.display());
                    }
                }
            }
        }
    }
    println!(
        "cargo:rustc-env=HORNET_CPL_COMMIT={}",
        found.unwrap_or_default()
    );
}
