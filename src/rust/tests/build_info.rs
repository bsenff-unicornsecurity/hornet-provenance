//! `build_info` and the legacy key identifier helpers (`legacy_key_id`,
//! `TrustStore::find_legacy`; PEL 4.2 note).

use hornet_cpl::signing::{key_id_for, legacy_key_id};
use hornet_cpl::trust::{load_key_file, TrustStore};
use hornet_cpl::{build_info, Value};

const TEST1_PUBLIC: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
const TEST2_PUBLIC: &str = "PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw";

#[test]
fn build_info_shape() {
    let info = build_info();
    assert_eq!(info.implementation, "rust");
    assert_eq!(info.sdk_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(info.cpl_version, "0.2");
    if let Some(commit) = &info.commit {
        assert!(commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()));
    }
    let value = info.to_value();
    assert_eq!(
        value.get("implementation").and_then(Value::as_str),
        Some("rust")
    );
    assert!(value.get("commit").is_some());
}

#[test]
fn build_info_commit_is_the_checkout_head() {
    let head = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output();
    if let Some(head) = head.ok().filter(|h| h.status.success()) {
        // The build script ran at the last build; HEAD is unchanged unless
        // the test run itself races a commit, so compare only when set.
        if let Some(commit) = build_info().commit {
            assert_eq!(commit, String::from_utf8_lossy(&head.stdout).trim());
        }
    }
}

#[test]
fn legacy_key_id_is_the_v01_prefix() {
    assert_eq!(
        key_id_for(TEST1_PUBLIC).unwrap(),
        "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk"
    );
    assert_eq!(
        legacy_key_id(TEST1_PUBLIC).unwrap(),
        "ed25519:If4x36FUomFia_hU"
    );
    assert!(legacy_key_id("AAAA").is_err());
}

#[test]
fn find_legacy_maps_a_registry_row_forward() {
    let text = format!(
        r#"[{{"key_id":"{}","algorithm":"ed25519","public_key":"{TEST1_PUBLIC}"}},{{"key_id":"{}","algorithm":"ed25519","public_key":"{TEST2_PUBLIC}"}}]"#,
        key_id_for(TEST1_PUBLIC).unwrap(),
        key_id_for(TEST2_PUBLIC).unwrap()
    );
    let store = load_key_file(text.as_bytes()).unwrap();
    let found = store.find_legacy(&legacy_key_id(TEST2_PUBLIC).unwrap());
    let ids: Vec<&str> = found.iter().map(|k| k.key_id.as_str()).collect();
    assert_eq!(ids, [key_id_for(TEST2_PUBLIC).unwrap()]);
    assert!(store.find_legacy("ed25519:AAAAAAAAAAAAAAAA").is_empty());
    assert!(TrustStore::new()
        .find_legacy(&legacy_key_id(TEST1_PUBLIC).unwrap())
        .is_empty());
}
