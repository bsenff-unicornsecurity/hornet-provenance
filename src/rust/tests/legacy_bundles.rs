//! Verify exact signed receipts produced by the historical CPL 0.2 SDK.

mod common;

use hornet_cpl::chain::{verify_bundle, Limits};
use hornet_cpl::pel;
use hornet_cpl::validator::Trust;
use hornet_cpl::{ErrorCode, Value};

#[test]
fn verifies_frozen_wire_02_bundles() {
    let root = common::repo_root()
        .join("tests")
        .join("compatibility")
        .join("v0.2");
    let manifest = common::load_json(&root.join("MANIFEST.json"));
    let fixtures = manifest.get("fixtures").and_then(Value::as_array).unwrap();
    assert!(!fixtures.is_empty());
    for fixture in fixtures {
        let id = fixture.get("id").and_then(Value::as_str).unwrap();
        let read = |name: &str| std::fs::read(root.join(id).join(name)).unwrap();
        for (name, expected) in fixture
            .get("files")
            .and_then(Value::as_object)
            .unwrap()
            .iter()
        {
            assert_eq!(
                Some(pel::hash_bytes(&read(name)).as_str()),
                expected.as_str(),
                "{id}/{name}"
            );
        }

        let bundle = read("bundle.json");
        let keys = read("public-keys.json");
        let mut artifact = read("artifact.json");
        let limits = Limits::default();
        let report = verify_bundle(&bundle, Trust::KeyFile(&keys), Some(&artifact), &limits);
        assert!(report.valid && report.artifact_checked, "{id}: {report:?}");
        assert_eq!(
            Some(report.records.len() as i64),
            fixture.get("record_count").and_then(Value::as_i64)
        );
        assert!(report.records.iter().all(|record| record.result.signed));
        assert_eq!(
            report.records.last().unwrap().record_id.as_deref(),
            fixture.get("terminal_record_id").and_then(Value::as_str),
        );
        assert_eq!(
            pel::canonicalize(&report.to_value()).unwrap(),
            read("report.json")
        );
        assert_eq!(
            verify_bundle(&bundle, Trust::KeyFile(b"[]"), Some(&artifact), &limits).error_code,
            Some(ErrorCode::UnknownKey),
        );
        artifact.push(b'\n');
        assert_eq!(
            verify_bundle(&bundle, Trust::KeyFile(&keys), Some(&artifact), &limits).error_code,
            Some(ErrorCode::ArtifactMismatch),
        );
    }
}
