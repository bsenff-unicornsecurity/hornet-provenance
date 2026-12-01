//! The v0.2 conformance corpus (test-vectors/v0.2), loaded through
//! MANIFEST.json with every file's sha256 checked: all 376 vectors.
//!
//! - `pel/`: every vector must give exactly the expected canonical bytes or
//!   parse code.
//! - `record/`: every vector must give exactly the expected PEL 5.3 report
//!   from `validate_record_bytes` (all seven members, warnings included,
//!   compared as values and as canonical bytes), and the same report from
//!   `validate_record` on the parsed value. The earlier piecewise replay of
//!   steps 0, 1 and 6 to 13 is kept.
//! - `chain/`: every vector must give exactly the expected CPL 4.6 report
//!   from `verify_bundle` (compared as values and as canonical bytes, valid
//!   only when positive), and the same report from `verify_bundle_value` on
//!   the parsed bundle whenever the bundle bytes parse and the failure is
//!   not a code at `""`. The earlier key-file and parse-code checks are
//!   kept.
//! - `every_vector_exactly`: for every manifest entry the actual result is
//!   computed as canonical JSON bytes and compared with the canonical bytes
//!   of the vector's `expected` object; a mismatch names the differing
//!   vectors.

mod common;

use std::collections::BTreeMap;

use common::{byte_string, corpus, load_json};
use hornet_cpl::chain::{verify_bundle_value_with, verify_bundle_with, AcceptedProfiles, Limits};
use hornet_cpl::pel::{self, canonicalize, parse_strict};
use hornet_cpl::signing::verify_signature;
use hornet_cpl::trust::{load_key_file, KeyLookup, TrustStore};
use hornet_cpl::validator::{validate_record, validate_record_bytes, Trust};
use hornet_cpl::{ErrorCode, Map, Value};

struct Entry {
    id: String,
    kind: String,
    polarity: String,
    value: Value,
}

fn manifest() -> Vec<Entry> {
    let root = corpus();
    let manifest = load_json(&root.join("MANIFEST.json"));
    assert_eq!(
        manifest.get("cpl_version").and_then(Value::as_str),
        Some("0.2")
    );
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    let mut out = Vec::new();
    for item in manifest.get("vectors").and_then(Value::as_array).unwrap() {
        let s = |k: &str| item.get(k).and_then(Value::as_str).unwrap().to_owned();
        let bytes = std::fs::read(root.join(s("path"))).unwrap();
        assert_eq!(
            pel::hash_bytes(&bytes),
            s("sha256"),
            "sha256 of {}",
            s("path")
        );
        let value = parse_strict(&bytes).unwrap();
        assert_eq!(
            value.get("id").and_then(Value::as_str),
            Some(s("id").as_str())
        );
        *counts
            .entry(format!("{}/{}", s("kind"), s("polarity")))
            .or_default() += 1;
        out.push(Entry {
            id: s("id"),
            kind: s("kind"),
            polarity: s("polarity"),
            value,
        });
    }
    let declared = manifest.get("counts").and_then(Value::as_object).unwrap();
    for (key, count) in declared.iter() {
        assert_eq!(
            counts.get(key.as_str()).copied(),
            count.as_i64(),
            "count of {key}"
        );
    }
    assert_eq!(out.len(), 376, "corpus size");
    out
}

/// The optional `accept_profiles` member of a chain vector.
fn accepted_of(v: &Value) -> AcceptedProfiles {
    let names: Vec<&str> = v
        .get("accept_profiles")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    AcceptedProfiles::from_names(&names).unwrap()
}

fn expected(entry: &Entry) -> &Value {
    entry.value.get("expected").unwrap()
}

fn expected_code(entry: &Entry) -> Option<&str> {
    expected(entry).get("error_code").and_then(Value::as_str)
}

fn parse_code(code: &str) -> Option<ErrorCode> {
    ErrorCode::PARSE_CODES
        .iter()
        .copied()
        .find(|c| c.as_str() == code)
}

#[test]
fn pel_vectors() {
    let mut passed = 0;
    for entry in manifest().iter().filter(|e| e.kind == "pel") {
        let input = byte_string(entry.value.get("input").unwrap()).unwrap();
        let exp = expected(entry);
        let hex = exp.get("canonical_hex").and_then(Value::as_str);
        let code = exp.get("error_code").and_then(Value::as_str);
        match parse_strict(&input) {
            Ok(value) => {
                assert_eq!(
                    entry.polarity, "positive",
                    "{} parsed but must fail",
                    entry.id
                );
                let bytes = canonicalize(&value).unwrap();
                assert_eq!(Some(pel::hex(&bytes).as_str()), hex, "{}", entry.id);
                assert_eq!(code, None);
            }
            Err(err) => {
                assert_eq!(entry.polarity, "negative", "{}: {err}", entry.id);
                assert_eq!(Some(err.code.as_str()), code, "{}", entry.id);
                assert_eq!(err.path.as_deref(), Some(""));
                assert_eq!(hex, None);
            }
        }
        passed += 1;
    }
    assert_eq!(passed, 71, "pel vectors");
}

const SIGNATURE_STEP_CODES: [&str; 8] = [
    "signature_missing",
    "profile_not_accepted",
    "unsupported_algorithm",
    "malformed_signature",
    "unknown_key",
    "signer_mismatch",
    "key_outside_validity",
    "signature_invalid",
];

#[test]
fn record_vectors_steps_0_1_and_6_to_13() {
    let (mut key_files, mut parsed, mut full) = (0, 0, 0);
    for entry in manifest().iter().filter(|e| e.kind == "record") {
        let v = &entry.value;
        let code = expected_code(entry);
        // Step 0.
        let trust: Option<TrustStore> = match byte_string(v.get("keys").unwrap()) {
            None => None,
            Some(keys) => match load_key_file(&keys) {
                Ok(store) => {
                    assert_ne!(code, Some("invalid_key_file"), "{} loaded", entry.id);
                    Some(store)
                }
                Err(err) => {
                    assert_eq!(code, Some("invalid_key_file"), "{}: {err}", entry.id);
                    key_files += 1;
                    let exp = expected(entry);
                    assert_eq!(exp.get("error_path"), Some(&Value::Null));
                    assert_eq!(exp.get("record_hash"), Some(&Value::Null));
                    continue;
                }
            },
        };
        let input = byte_string(v.get("input").unwrap()).unwrap();
        // Step 1.
        let record = match parse_strict(&input) {
            Ok(record) => {
                assert!(
                    code.and_then(parse_code).is_none(),
                    "{} must fail parsing",
                    entry.id
                );
                record
            }
            Err(err) => {
                assert_eq!(Some(err.code.as_str()), code, "{}", entry.id);
                parsed += 1;
                continue;
            }
        };
        // Steps 6 to 13, compared as the complete PEL 5.3 object (the
        // warnings of step 2 are taken from the vector).
        if code.is_none() || SIGNATURE_STEP_CODES.contains(&code.unwrap_or("")) {
            let require = v.get("require_signature").and_then(Value::as_bool).unwrap();
            let lookup = trust.as_ref().map(|t| t as &dyn KeyLookup);
            let mut result = verify_signature(&record, lookup, require).to_value();
            let exp = expected(entry);
            result
                .as_object_mut()
                .unwrap()
                .insert("warnings", exp.get("warnings").unwrap().clone());
            assert_eq!(&result, exp, "{}", entry.id);
            full += 1;
        }
    }
    // Every positive, every signature-step code and every key-file code.
    assert!(key_files >= 20, "invalid_key_file vectors: {key_files}");
    assert!(parsed >= 6, "parse-code vectors: {parsed}");
    assert!(full >= 60, "fully replayed vectors: {full}");
    eprintln!("record/: {key_files} key-file, {parsed} parse, {full} signature-step vectors");
}

#[test]
fn record_vectors_full_reports() {
    let (mut positive, mut negative, mut with_warnings, mut via_value) = (0, 0, 0, 0);
    for entry in manifest().iter().filter(|e| e.kind == "record") {
        let v = &entry.value;
        let input = byte_string(v.get("input").unwrap()).unwrap();
        let keys = byte_string(v.get("keys").unwrap());
        let content = byte_string(v.get("content").unwrap());
        let require = v.get("require_signature").and_then(Value::as_bool).unwrap();
        let trust = keys.as_deref().map_or(Trust::None, Trust::KeyFile);
        let report = validate_record_bytes(&input, trust, content.as_deref(), require);
        let exp = expected(entry);
        assert_eq!(&report.to_value(), exp, "{}", entry.id);
        assert_eq!(
            report.to_canonical_json().as_bytes(),
            canonicalize(exp).unwrap(),
            "{}",
            entry.id
        );
        assert_eq!(report.valid, entry.polarity == "positive", "{}", entry.id);
        if entry.polarity == "positive" {
            positive += 1;
        } else {
            negative += 1;
        }
        if !report.warnings.is_empty() {
            with_warnings += 1;
        }
        // The same report for the parsed value (step 1 on a value).
        if let Ok(value) = parse_strict(&input) {
            let again = validate_record(&value, trust, content.as_deref(), require);
            assert_eq!(&again.to_value(), exp, "{} (value)", entry.id);
            via_value += 1;
        }
    }
    assert!(positive >= 37 && negative >= 100, "{positive} {negative}");
    assert!(with_warnings >= 2, "vectors with warnings: {with_warnings}");
    eprintln!(
        "record/: {positive} positive and {negative} negative full reports, \
         {with_warnings} with warnings, {via_value} also as parsed values"
    );
}

#[test]
fn chain_vectors_key_files_and_bundle_parse_codes() {
    let (mut keys_checked, mut parse_checked) = (0, 0);
    for entry in manifest().iter().filter(|e| e.kind == "chain") {
        let v = &entry.value;
        let code = expected_code(entry);
        if let Some(keys) = byte_string(v.get("keys").unwrap()) {
            let loaded = load_key_file(&keys);
            assert_eq!(
                loaded.is_err(),
                code == Some("invalid_key_file"),
                "{}",
                entry.id
            );
            keys_checked += 1;
            if loaded.is_err() {
                continue;
            }
        }
        let bundle = byte_string(v.get("bundle").unwrap()).unwrap();
        let path = expected(entry).get("error_path").and_then(Value::as_str);
        if let Some(parse) = code.and_then(parse_code) {
            if parse != ErrorCode::LimitExceeded && path == Some("") {
                assert_eq!(
                    parse_strict(&bundle).unwrap_err().code,
                    parse,
                    "{}",
                    entry.id
                );
                parse_checked += 1;
            }
        }
    }
    assert!(
        keys_checked >= 60 && parse_checked >= 5,
        "{keys_checked} {parse_checked}"
    );
}

#[test]
fn chain_vectors_full_reports() {
    let (mut positive, mut negative, mut via_value) = (0, 0, 0);
    for entry in manifest().iter().filter(|e| e.kind == "chain") {
        let v = &entry.value;
        let keys = byte_string(v.get("keys").unwrap());
        let artifact = byte_string(v.get("artifact").unwrap());
        let bundle = byte_string(v.get("bundle").unwrap()).unwrap();
        let limits = Limits::from_value(v.get("limits").unwrap()).unwrap();
        let accepted = accepted_of(v);
        let trust = keys.as_deref().map_or(Trust::None, Trust::KeyFile);
        let report = verify_bundle_with(&bundle, trust, artifact.as_deref(), &limits, &accepted);
        let exp = expected(entry);
        assert_eq!(&report.to_value(), exp, "{}", entry.id);
        assert_eq!(
            report.to_canonical_json().as_bytes(),
            canonicalize(exp).unwrap(),
            "{}",
            entry.id
        );
        assert_eq!(report.valid, entry.polarity == "positive", "{}", entry.id);
        if entry.polarity == "positive" {
            positive += 1;
        } else {
            negative += 1;
        }
        // The same report through the parsed value (no size step there),
        // whenever the bytes parse and the failure is not a code at "".
        if let Ok(value) = parse_strict(&bundle) {
            if report.error_path.as_deref() != Some("") {
                let again = verify_bundle_value_with(
                    &value,
                    trust,
                    artifact.as_deref(),
                    &limits,
                    &accepted,
                );
                assert_eq!(&again.to_value(), exp, "{} (value)", entry.id);
                via_value += 1;
            }
        }
    }
    assert_eq!(positive, 22, "chain positives");
    assert_eq!(negative, 56, "chain negatives");
    eprintln!(
        "chain/: {positive} positive and {negative} negative full reports, \
         {via_value} also as parsed values"
    );
}

/// The actual result of *entry*, as canonical JSON bytes.
fn actual_bytes(entry: &Entry) -> Vec<u8> {
    let v = &entry.value;
    match entry.kind.as_str() {
        "pel" => {
            let input = byte_string(v.get("input").unwrap()).unwrap();
            let mut map = Map::new();
            for member in expected(entry).as_object().unwrap().keys() {
                let value = match (member.as_str(), parse_strict(&input)) {
                    ("canonical_hex", Ok(parsed)) => {
                        Value::String(pel::hex(&canonicalize(&parsed).unwrap()))
                    }
                    ("canonical_hex", Err(_)) => Value::Null,
                    ("error_code", Ok(_)) => Value::Null,
                    ("error_code", Err(err)) => Value::from(err.code.as_str()),
                    _ => panic!("unexpected pel expected member {member:?} in {}", entry.id),
                };
                map.insert(member.clone(), value);
            }
            canonicalize(&Value::Object(map)).unwrap()
        }
        "record" => {
            let input = byte_string(v.get("input").unwrap()).unwrap();
            let keys = byte_string(v.get("keys").unwrap());
            let content = byte_string(v.get("content").unwrap());
            let require = v.get("require_signature").and_then(Value::as_bool).unwrap();
            let trust = keys.as_deref().map_or(Trust::None, Trust::KeyFile);
            validate_record_bytes(&input, trust, content.as_deref(), require)
                .to_canonical_json()
                .into_bytes()
        }
        "chain" => {
            let keys = byte_string(v.get("keys").unwrap());
            let artifact = byte_string(v.get("artifact").unwrap());
            let bundle = byte_string(v.get("bundle").unwrap()).unwrap();
            let limits = Limits::from_value(v.get("limits").unwrap()).unwrap();
            let trust = keys.as_deref().map_or(Trust::None, Trust::KeyFile);
            let accepted = accepted_of(v);
            verify_bundle_with(&bundle, trust, artifact.as_deref(), &limits, &accepted)
                .to_canonical_json()
                .into_bytes()
        }
        kind => panic!("unexpected vector kind {kind:?}"),
    }
}

#[test]
fn every_vector_exactly() {
    let entries = manifest();
    assert_eq!(entries.len(), 376, "corpus size");
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    let mut failed: Vec<String> = Vec::new();
    for entry in &entries {
        *counts
            .entry(format!("{}/{}", entry.kind, entry.polarity))
            .or_default() += 1;
        let actual = actual_bytes(entry);
        let expected = canonicalize(expected(entry)).unwrap();
        if actual != expected {
            failed.push(entry.id.clone());
        }
    }
    assert!(failed.is_empty(), "vectors that differ: {failed:?}");
    eprintln!("all {} vectors exact: {counts:?}", entries.len());
}
