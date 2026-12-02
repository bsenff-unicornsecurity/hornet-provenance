//! The signed export policy is checked after the ordinary CPL verdict.

mod common;

use std::fs;

use common::rfc8032_seed;
use hornet_cpl::chain::{collect, verify_bundle, Limits, MemoryRecordStore};
use hornet_cpl::export_inventory::InventoryEntry;
use hornet_cpl::pel::{canonicalize, parse_strict};
use hornet_cpl::{
    build_export_inventory, verify_export_inventory, CPLEmitter, CPLRecord, Ed25519Signer,
    EmitRequest, ErrorCode, Map, Trust, Value, EXPORT_INVENTORY,
};

const ARTIFACT: &[u8] = b"report";
const PRESENT_ID: &str = "cpl:00000002-0000-4000-8000-000000000002";
const OMITTED_ID: &str = "cpl:00000001-0000-4000-8000-000000000001";
const TERMINAL_ID: &str = "cpl:00000003-0000-4000-8000-000000000003";

struct Example {
    signer: Ed25519Signer,
    present: CPLRecord,
    omitted: CPLRecord,
    keys: Vec<u8>,
}

impl Example {
    fn new() -> Self {
        let signer = Ed25519Signer::new(&rfc8032_seed(0), "example-publisher").unwrap();
        let emit = |id: &str, content: &str| {
            let mut req = EmitRequest::new("tool", "case-service", "retrieve", content);
            req.record_id = Some(id.to_owned());
            req.signer = Some(&signer);
            CPLEmitter::default().emit(req).unwrap()
        };
        let present = emit(PRESENT_ID, "included");
        let omitted = emit(OMITTED_ID, "omitted");
        let mut key = Map::new();
        key.insert("key_id", Value::from(signer.key_id()));
        key.insert("public_key", Value::from(signer.public_key()));
        key.insert("algorithm", Value::from("ed25519"));
        let keys = canonicalize(&Value::Array(vec![Value::Object(key)])).unwrap();
        Self {
            signer,
            present,
            omitted,
            keys,
        }
    }

    fn bundle(&self, entries: &[InventoryEntry]) -> Vec<u8> {
        let mut extension = Map::new();
        extension.insert(
            EXPORT_INVENTORY,
            Value::Array(entries.iter().map(InventoryEntry::to_value).collect()),
        );
        let mut req = EmitRequest::new("tool", "case-service", "compose", ARTIFACT);
        req.signer = Some(&self.signer);
        req.parent_records = std::slice::from_ref(&self.present);
        req.record_id = Some(TERMINAL_ID.to_owned());
        req.extensions = Some(extension);
        let terminal = CPLEmitter::default().emit(req).unwrap().to_value();
        let mut store = MemoryRecordStore::new();
        store.put(&self.present.to_value()).unwrap();
        canonicalize(&collect(terminal.as_object().unwrap(), &store, "report", None).unwrap())
            .unwrap()
    }
}

#[test]
fn signed_inventory_has_separate_sorted_findings() {
    let ex = Example::new();
    let limits = Limits::default();
    let trust = Trust::KeyFile(&ex.keys);
    let present = build_export_inventory(std::slice::from_ref(&ex.present)).unwrap();
    let both = build_export_inventory(&[ex.present.clone(), ex.omitted.clone()]).unwrap();
    assert_eq!(both[0].record_id, OMITTED_ID);
    assert_eq!(both[1].record_id, PRESENT_ID);
    assert!(build_export_inventory(&[ex.present.clone(), ex.present.clone()]).is_err());

    let exact = ex.bundle(&present);
    let report = verify_export_inventory(&exact, trust, Some(ARTIFACT), &limits);
    assert!(report.valid);
    assert_eq!(
        report.chain,
        verify_bundle(&exact, trust, Some(ARTIFACT), &limits)
    );
    assert_eq!(report.inventory.unwrap().error_code, None);

    let missing = ex.bundle(&both);
    let report = verify_export_inventory(&missing, trust, Some(ARTIFACT), &limits);
    assert!(report.chain.valid);
    assert!(!report.valid);
    let inventory = report.inventory.unwrap();
    assert_eq!(inventory.error_code, Some("inventory_mismatch"));
    assert_eq!(inventory.missing, [OMITTED_ID]);

    let extra = verify_export_inventory(&ex.bundle(&[]), trust, Some(ARTIFACT), &limits);
    assert_eq!(extra.inventory.unwrap().extra, [PRESENT_ID]);
    let wrong = InventoryEntry {
        record_id: PRESENT_ID.to_owned(),
        record_hash: ex.omitted.integrity.record_hash.clone(),
    };
    let wrong = verify_export_inventory(&ex.bundle(&[wrong]), trust, Some(ARTIFACT), &limits);
    assert_eq!(wrong.inventory.unwrap().hash_mismatch, [PRESENT_ID]);

    for invalid in [
        vec![present[0].clone(), present[0].clone()],
        vec![InventoryEntry {
            record_id: TERMINAL_ID.to_owned(),
            record_hash: ex.present.integrity.record_hash.clone(),
        }],
    ] {
        let bundle = ex.bundle(&invalid);
        let report = verify_export_inventory(&bundle, trust, Some(ARTIFACT), &limits);
        assert!(report.chain.valid);
        assert_eq!(
            report.inventory.unwrap().error_code,
            Some("invalid_inventory")
        );
    }

    let reduced = limits.with("max_records", 2).unwrap();
    let report = verify_export_inventory(&missing, trust, Some(ARTIFACT), &reduced);
    assert!(report.chain.valid);
    assert_eq!(
        report.inventory.unwrap().error_code,
        Some("invalid_inventory")
    );
}

#[test]
fn artifact_failure_does_not_evaluate_the_inventory() {
    let ex = Example::new();
    let bundle = ex.bundle(&[]);
    let report = verify_export_inventory(
        &bundle,
        Trust::KeyFile(&ex.keys),
        Some(b"changed"),
        &Limits::default(),
    );
    assert!(!report.valid);
    assert_eq!(report.chain.error_code, Some(ErrorCode::ArtifactMismatch));
    assert!(report.inventory.is_none());
}

#[test]
fn default_inventory_policy_rejects_an_unsigned_export() {
    let mut signing = Map::new();
    signing.insert("signing", Value::from("chained-only"));
    let mut extensions = Map::new();
    extensions.insert("x-hcpl-profile", Value::Object(signing));
    extensions.insert(EXPORT_INVENTORY, Value::Array(Vec::new()));
    let mut req = EmitRequest::new("tool", "case-service", "compose", ARTIFACT);
    req.extensions = Some(extensions);
    let terminal = CPLEmitter::default().emit(req).unwrap().to_value();
    let bundle = collect(
        terminal.as_object().unwrap(),
        &MemoryRecordStore::new(),
        "report",
        None,
    )
    .unwrap();
    let report = verify_export_inventory(
        &canonicalize(&bundle).unwrap(),
        Trust::None,
        Some(ARTIFACT),
        &Limits::default(),
    );
    assert!(!report.valid);
    assert_eq!(report.chain.error_code, Some(ErrorCode::ProfileNotAccepted));
    assert!(report.inventory.is_none());
}

#[test]
fn cli_reports_inventory_and_rejects_incompatible_flags() {
    let ex = Example::new();
    let both = build_export_inventory(&[ex.present.clone(), ex.omitted.clone()]).unwrap();
    let bundle = ex.bundle(&both);
    let keyfile =
        std::env::temp_dir().join(format!("hornet-inventory-{}.json", std::process::id()));
    fs::write(&keyfile, &ex.keys).unwrap();
    let args = [
        "verify-chain",
        "--bundle",
        "-",
        "--keys",
        keyfile.to_str().unwrap(),
        "--verify-export-inventory",
        "--json",
    ];
    let run = |extra: &[&str]| {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let cli_args: Vec<_> = args.iter().chain(extra).map(|s| s.to_string()).collect();
        let code =
            hornet_cpl::cli::run(&cli_args, &mut bundle.as_slice(), &mut stdout, &mut stderr);
        (code, stdout, stderr)
    };

    let (code, stdout, stderr) = run(&[]);
    assert_eq!(code, 1);
    assert!(stderr.is_empty());
    let actual = parse_strict(&stdout).unwrap();
    let expected =
        verify_export_inventory(&bundle, Trust::KeyFile(&ex.keys), None, &Limits::default());
    assert_eq!(
        stdout.strip_suffix(b"\n").unwrap(),
        canonicalize(&expected.to_value()).unwrap()
    );
    assert_eq!(
        actual
            .get("inventory")
            .unwrap()
            .get("errorCode")
            .unwrap()
            .as_str(),
        Some("inventory_mismatch")
    );

    let (code, stdout, stderr) = run(&["--required-signer", "example-publisher"]);
    assert_eq!(code, 1);
    assert!(stderr.is_empty());
    let checked = parse_strict(&stdout).unwrap();
    assert_eq!(
        checked.get("scopePolicy").unwrap().get("valid"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        checked
            .get("inventory")
            .unwrap()
            .get("errorCode")
            .and_then(Value::as_str),
        Some("inventory_mismatch")
    );

    let (code, stdout, stderr) = run(&["--accept-profile", "chained-only"]);
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert!(String::from_utf8(stderr)
        .unwrap()
        .contains("cannot be combined"));
    fs::remove_file(keyfile).unwrap();
}
