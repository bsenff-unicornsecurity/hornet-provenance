//! Chains and bundles (CPL sections 4 and 5): the 68 `chain/` conformance
//! vectors, the limits rules, the collect rules, the CPL 5.1 example rebuilt
//! by `collect` from memory and directory stores, a signed 100,000-record
//! chain, and the never-panic guarantee.

mod common;

use std::panic;

use common::{byte_string, corpus, load_json, rfc8032_seed, EXAMPLE_KEY_FILE};
use hornet_cpl::chain::{
    collect, collect_by_id, verify_bundle, verify_bundle_value, verify_bundle_value_with,
    verify_bundle_with, verify_bundle_with_coverage, AcceptedProfiles, DirectoryRecordStore,
    Limits, LimitsError, MemoryRecordStore, UncheckedInput, BUNDLE_VERSION,
};
use hornet_cpl::pel::{self, canonicalize, content_hash, parse_strict, record_hash};
use hornet_cpl::signing::sign_record;
use hornet_cpl::validator::Trust;
use hornet_cpl::{ErrorCode, Map, Value};

fn chain_entries() -> Vec<Value> {
    let root = corpus();
    let manifest = load_json(&root.join("MANIFEST.json"));
    let mut out = Vec::new();
    for item in manifest.get("vectors").and_then(Value::as_array).unwrap() {
        if item.get("kind").and_then(Value::as_str) == Some("chain") {
            let path = item.get("path").and_then(Value::as_str).unwrap();
            let bytes = std::fs::read(root.join(path)).unwrap();
            out.push(parse_strict(&bytes).unwrap());
        }
    }
    out.sort_by(|a, b| {
        a.get("id")
            .and_then(Value::as_str)
            .unwrap()
            .cmp(b.get("id").and_then(Value::as_str).unwrap())
    });
    out
}

fn limits_of(v: &Value) -> Limits {
    match v.get("limits") {
        Some(Value::Object(map)) => Limits::from_value(&Value::Object(map.clone())).unwrap(),
        _ => Limits::default(),
    }
}

// ---------------------------------------------------------------------------
// The conformance vectors
// ---------------------------------------------------------------------------

#[test]
fn chain_vectors() {
    let (mut positive, mut negative) = (0usize, 0usize);
    for v in chain_entries() {
        let id = v.get("id").and_then(Value::as_str).unwrap().to_owned();
        let bundle = byte_string(v.get("bundle").unwrap()).unwrap();
        let keys = byte_string(v.get("keys").unwrap());
        let artifact = byte_string(v.get("artifact").unwrap());
        let limits = limits_of(&v);
        let trust = keys.as_deref().map_or(Trust::None, Trust::KeyFile);
        let expected = v.get("expected").unwrap();
        let names: Vec<&str> = v
            .get("accept_profiles")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let accepted = AcceptedProfiles::from_names(&names).unwrap();
        let report = verify_bundle_with(&bundle, trust, artifact.as_deref(), &limits, &accepted);
        assert_eq!(&report.to_value(), expected, "{id}");
        assert_eq!(
            report.to_canonical_json().as_bytes(),
            canonicalize(expected).unwrap(),
            "{id}"
        );
        // The same report through the parsed value (no size step there).
        if let Ok(value) = parse_strict(&bundle) {
            if (bundle.len() as u64) <= limits.max_bundle_bytes() {
                let again = verify_bundle_value_with(
                    &value,
                    trust,
                    artifact.as_deref(),
                    &limits,
                    &accepted,
                );
                assert_eq!(&again, &report, "{id} (value)");
            }
        }
        match report.valid {
            true => positive += 1,
            false => negative += 1,
        }
    }
    assert_eq!(positive + negative, 78, "chain vector count");
    assert!(positive >= 10 && negative >= 40, "{positive} {negative}");
    eprintln!("chain vectors: {positive} positive, {negative} negative");
}

// ---------------------------------------------------------------------------
// The limits rules (CPL 4.4)
// ---------------------------------------------------------------------------

#[test]
fn limits_rules() {
    let d = Limits::default();
    assert_eq!(
        (
            d.max_bundle_bytes(),
            d.max_records(),
            d.max_record_bytes(),
            d.max_input_refs(),
            d.max_nesting_depth()
        ),
        (268_435_456, 100_000, 1_048_576, 1024, 256)
    );
    assert_eq!(
        d.with("max_nesting_depth", 257),
        Err(LimitsError::DepthAboveMaximum(257))
    );
    assert!(d.with("max_nesting_depth", 256).is_ok());
    assert!(d.with("max_records", 0).is_err());
    assert!(d.with("max_x", 5).is_err());
    assert!(d.with("max_records", 9_007_199_254_740_991).is_ok());
    assert!(d.with("max_records", 9_007_199_254_740_992).is_err());

    assert_eq!(
        Limits::from_value(&parse_strict(r#"{"max_nesting_depth": 300}"#).unwrap()),
        Err(LimitsError::DepthAboveMaximum(300))
    );
    assert!(Limits::from_value(&Value::Array(vec![])).is_err());
    assert!(Limits::from_value(&parse_strict(r#"{"max_records": 0}"#).unwrap()).is_err());
    assert!(Limits::from_value(&parse_strict(r#"{"max_records": 1.5}"#).unwrap()).is_err());
    assert!(Limits::from_value(&parse_strict(r#"{"max_y": 1}"#).unwrap()).is_err());
    assert!(Limits::from_value(&parse_strict(r#"{"max_records": true}"#).unwrap()).is_err());
    assert_eq!(Limits::from_value(&Value::Null), Ok(d));
    assert_eq!(
        Limits::from_value(&parse_strict(r#"{"max_records": 7}"#).unwrap())
            .unwrap()
            .get("max_records"),
        Some(7)
    );
    // The five names, in table order.
    assert_eq!(
        Limits::default().to_value(),
        parse_strict(
            r#"{"max_bundle_bytes":268435456,"max_records":100000,"max_record_bytes":1048576,"max_input_refs":1024,"max_nesting_depth":256}"#
        )
        .unwrap()
    );
}

// ---------------------------------------------------------------------------
// The collect rules (CPL 5.3)
// ---------------------------------------------------------------------------

/// A minimal unsigned record (no signature: verification, not collection,
/// is what is under test here).
fn record(id: &str, parents: &[&str]) -> Map {
    let mut m: Map = Map::new();
    m.insert("cpl_version", Value::from("0.2"));
    m.insert("record_id", Value::from(id));
    m.insert("timestamp_utc", Value::from("2026-01-19T10:30:00.000Z"));
    let mut origin = Map::new();
    origin.insert("producer_type", Value::from("tool"));
    origin.insert("producer_id", Value::from("t"));
    origin.insert("producer_version", Value::from("1"));
    origin.insert("execution_environment", Value::from("local"));
    m.insert("origin", Value::Object(origin));
    let refs: Vec<Value> = parents
        .iter()
        .map(|p| {
            let mut r = Map::new();
            r.insert("ref_type", Value::from("cpl_record"));
            r.insert("ref_id", Value::from(*p));
            r.insert("hash", Value::from(pel::EMPTY_HASH));
            Value::Object(r)
        })
        .collect();
    m.insert("input_refs", Value::Array(refs));
    m
}

fn rid(n: u32) -> String {
    format!("cpl:{n:08x}-0000-4000-8000-000000000000")
}

#[test]
fn collect_rules() {
    let mut store = MemoryRecordStore::new();
    let mut put = |m: &Map| store.put(&Value::Object(m.clone())).expect("put");
    let a = rid(1);
    let b = rid(2);
    let c = rid(3);
    put(&record(&a, &[]));
    put(&record(&b, &[&a]));
    // The terminal is not in the store: the given subject wins.
    let terminal = record(&c, &[&b]);
    let terminal_value = Value::Object(terminal.clone());

    // A back-reference to the given subject is a cycle, even when the
    // store lacks it.
    let self_ref = record(&c, &[&c]);
    let e = collect(&self_ref, &store, "n", None).unwrap_err();
    assert_eq!(
        (e.code, e.record_id.as_str()),
        (ErrorCode::CycleDetected, c.as_str())
    );

    // A missing ancestor.
    let missing = record(&c, &[&rid(99)]);
    let e = collect(&missing, &store, "n", None).unwrap_err();
    assert_eq!(
        (e.code, e.record_id.as_str()),
        (ErrorCode::MissingAncestor, rid(99).as_str())
    );

    // An empty name is a caller error.
    let e = collect(&terminal, &store, "", None).unwrap_err();
    assert_eq!(
        (e.code, e.record_id.as_str()),
        (ErrorCode::InvalidArgument, "")
    );
    let _ = terminal_value;

    // A good collection: the given subject last, Kahn order before it.
    let bundle = collect(&terminal, &store, "n", None).unwrap();
    let ids: Vec<&str> = bundle
        .get("records")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.get("record_id").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![a.as_str(), b.as_str(), c.as_str()]);
    assert_eq!(
        bundle.get("subject").unwrap().get("name").unwrap(),
        &Value::from("n")
    );
    assert_eq!(
        bundle.get("bundle_version").unwrap(),
        &Value::from(BUNDLE_VERSION)
    );

    // collect_by_id: the stored terminal.
    store.put(&Value::Object(terminal.clone())).unwrap();
    let by_id = collect_by_id(&c, &store, "n", None).unwrap();
    assert_eq!(
        by_id.get("records").unwrap(),
        bundle.get("records").unwrap()
    );
    // collect_by_id: an absent id.
    let e = collect_by_id(&rid(99), &store, "n", None).unwrap_err();
    assert_eq!(
        (e.code, e.record_id.as_str()),
        (ErrorCode::MissingAncestor, rid(99).as_str())
    );
    // collect_by_id: an empty name.
    let e = collect_by_id(&c, &store, "", None).unwrap_err();
    assert_eq!(
        (e.code, e.record_id.as_str()),
        (ErrorCode::InvalidArgument, "")
    );
}

#[test]
fn collect_tie_order() {
    // Two roots and a child of each: the tie between the two ready
    // children is broken by ascending record_id.
    let mut store = MemoryRecordStore::new();
    let a = rid(1);
    let b = rid(2);
    let c = rid(3);
    let d = rid(4);
    store.put(&Value::Object(record(&a, &[]))).unwrap();
    store.put(&Value::Object(record(&b, &[]))).unwrap();
    store.put(&Value::Object(record(&c, &[&a]))).unwrap();
    store.put(&Value::Object(record(&d, &[&b]))).unwrap();
    let e = rid(5);
    let terminal = record(&e, &[&c, &d]);
    let bundle = collect(&terminal, &store, "n", None).unwrap();
    let ids: Vec<&str> = bundle
        .get("records")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.get("record_id").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        vec![a.as_str(), b.as_str(), c.as_str(), d.as_str(), e.as_str()]
    );
}

// ---------------------------------------------------------------------------
// The CPL 5.1 example, rebuilt by collect from memory and directory stores
// ---------------------------------------------------------------------------

fn example_a_records() -> (Vec<Value>, String) {
    let v = common::vector("record", "positive", "record-valid-example-a");
    let input = byte_string(v.get("input").unwrap()).unwrap();
    let record = parse_strict(&input).unwrap();
    let keys = byte_string(v.get("keys").unwrap()).unwrap();
    (
        vec![record],
        String::from_utf8(keys).expect("keys are utf-8"),
    )
}

#[test]
fn verify_coverage_lists_external_inputs_separately() {
    let (records, keys) = example_a_records();
    let mut store = MemoryRecordStore::new();
    store.put(&records[0]).unwrap();
    let bundle = collect(
        records[0].as_object().unwrap(),
        &store,
        "example-a.txt",
        None,
    )
    .unwrap();
    let bytes = canonicalize(&bundle).unwrap();
    let trust = Trust::KeyFile(keys.as_bytes());
    let limits = Limits::default();
    let accepted = AcceptedProfiles::default();
    let content = byte_string(
        common::vector("record", "positive", "record-valid-example-a-content")
            .get("content")
            .unwrap(),
    )
    .unwrap();
    let coverage = verify_bundle_with_coverage(&bytes, trust, Some(&content), &limits, &accepted);
    assert!(coverage.report.valid && coverage.report.artifact_checked);
    assert_eq!(
        coverage.unchecked_inputs,
        Some(vec![UncheckedInput {
            record_id: "cpl:550e8400-e29b-41d4-a716-446655440000".to_owned(),
            input_index: 0,
            ref_type: "user_input".to_owned(),
            ref_id: "request:abc123".to_owned(),
        }])
    );
    assert_eq!(
        coverage.report,
        verify_bundle(&bytes, trust, Some(&content), &limits)
    );
    let failure = verify_bundle_with_coverage(&bytes, trust, Some(b"wrong"), &limits, &accepted);
    assert_eq!(failure.report.error_code, Some(ErrorCode::ArtifactMismatch));
    assert!(failure.unchecked_inputs.is_none());
}

#[test]
fn collect_cpl_5_1_example() {
    let (records, keys) = example_a_records();
    let terminal = &records[0];
    let name = "example-a.txt";

    // From a memory store.
    let mut mem = MemoryRecordStore::new();
    mem.put(terminal).unwrap();
    // The `keys` member is the key-file array itself (CPL 5.1).
    let keys_value = parse_strict(keys.as_bytes()).unwrap();
    let bundle = collect(terminal.as_object().unwrap(), &mem, name, Some(&keys_value)).unwrap();
    let subject = bundle.get("subject").unwrap().as_object().unwrap();
    assert_eq!(subject.get("name").unwrap(), &Value::from(name));
    let content_hash = terminal
        .get("integrity")
        .unwrap()
        .as_object()
        .unwrap()
        .get("content_hash")
        .unwrap()
        .as_str()
        .unwrap();
    assert_eq!(
        subject.get("content_hash").unwrap(),
        &Value::from(content_hash)
    );
    // The bundle verifies, with the real artifact (whose hash is S).
    let content = byte_string(
        common::vector("record", "positive", "record-valid-example-a-content")
            .get("content")
            .unwrap(),
    )
    .unwrap();
    let trust = Trust::KeyFile(keys.as_bytes());
    let report = verify_bundle(
        &canonicalize(&bundle).unwrap(),
        trust,
        Some(content.as_slice()),
        &Limits::default(),
    );
    assert!(report.valid, "{report:?}");

    // From a directory store, in a fresh temp directory.
    let dir = std::env::temp_dir().join(format!("hcpl-chain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let dir_store = DirectoryRecordStore::new(&dir);
    dir_store.put(terminal).unwrap();
    let dir_bundle = collect(terminal.as_object().unwrap(), &dir_store, name, None).unwrap();
    let mem_bundle = collect(terminal.as_object().unwrap(), &mem, name, None).unwrap();
    assert_eq!(dir_bundle, mem_bundle, "directory and memory stores agree");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// The signed 100,000-record chain
// ---------------------------------------------------------------------------

fn signed_chain(n: usize, seed: &str) -> (Vec<Value>, Vec<u8>) {
    let mut records: Vec<Value> = Vec::with_capacity(n);
    let mut prev: Option<(String, String)> = None;
    for i in 0..n {
        let id = format!("cpl:{:08x}-0000-4000-8000-{:012x}", i + 1, i + 1);
        let refs = match &prev {
            None => String::new(),
            Some((p, h)) => format!(r#"{{"ref_type":"cpl_record","ref_id":"{p}","hash":"{h}"}}"#),
        };
        let text = format!(
            r#"{{"cpl_version":"0.2","record_id":"{id}","timestamp_utc":"2026-01-19T10:30:00.000Z","origin":{{"producer_type":"tool","producer_id":"t","producer_version":"1","execution_environment":"local"}},"input_refs":[{refs}],"transformation":{{"operation":"compose","parameters_hash":"{EMPTY}"}},"integrity":{{"content_hash":"{CH}"}}}}"#,
            EMPTY = pel::EMPTY_HASH,
            CH = content_hash(format!("c{i}"))
        );
        let mut m: Map = parse_strict(&text).unwrap().as_object().unwrap().clone();
        let h = record_hash(&m).unwrap();
        m.get_mut("integrity")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("record_hash", Value::from(h.as_str()));
        let signed =
            sign_record(&m, seed, "example-signer", Some("2026-01-19T10:30:00.250Z")).unwrap();
        records.push(Value::Object(signed));
        prev = Some((id, h));
    }
    let mut b = Map::new();
    let mut s = Map::new();
    s.insert("name", Value::from("big.txt"));
    s.insert(
        "content_hash",
        Value::from(content_hash(format!("c{}", n - 1))),
    );
    b.insert("bundle_version", Value::from("0.2"));
    b.insert("subject", Value::Object(s));
    b.insert("records", Value::Array(records.clone()));
    (records, canonicalize(&Value::Object(b)).unwrap())
}

#[test]
fn signed_100_000_record_chain() {
    let seed = rfc8032_seed(0);
    let (records, bytes) = signed_chain(100_000, &seed);
    let keys = EXAMPLE_KEY_FILE.as_bytes();
    // The artifact whose hash is S (the subject content_hash): the bytes
    // "c99999" (the last content), not the hash string itself.
    let artifact = "c99999";

    // The forward chain verifies (artifact_checked: the artifact is given
    // and the step is reached).
    let report = verify_bundle(
        &bytes,
        Trust::KeyFile(keys),
        Some(artifact.as_bytes()),
        &Limits::default(),
    );
    assert!(report.valid, "{report:?}");
    assert_eq!(report.records.len(), 100_000);
    assert!(report.artifact_checked);

    // The reversed chain is not topological at /records/0.
    let mut reversed = records.clone();
    reversed.reverse();
    let mut b = Map::new();
    let mut s = Map::new();
    s.insert("name", Value::from("big.txt"));
    s.insert("content_hash", Value::from(content_hash("c99999")));
    b.insert("bundle_version", Value::from("0.2"));
    b.insert("subject", Value::Object(s));
    b.insert("records", Value::Array(reversed));
    let report = verify_bundle_value(
        &Value::Object(b),
        Trust::KeyFile(keys),
        None,
        &Limits::default(),
    );
    assert!(!report.valid);
    assert_eq!(report.error_code, Some(ErrorCode::NotTopological));
    assert_eq!(report.error_path.as_deref(), Some("/records/0"));

    // One more record than the limit is a limit miss at /records.
    let small = Limits::default().with("max_records", 100_000).unwrap();
    let mut too_big_records = records.clone();
    too_big_records.push(too_big_records[0].clone());
    let mut b2 = Map::new();
    let mut s2 = Map::new();
    s2.insert("name", Value::from("big.txt"));
    s2.insert("content_hash", Value::from(content_hash("c99999")));
    b2.insert("bundle_version", Value::from("0.2"));
    b2.insert("subject", Value::Object(s2));
    b2.insert("records", Value::Array(too_big_records));
    let report = verify_bundle_value(&Value::Object(b2), Trust::KeyFile(keys), None, &small);
    assert!(!report.valid);
    assert_eq!(report.error_code, Some(ErrorCode::LimitExceeded));
    assert_eq!(report.error_path.as_deref(), Some("/records"));
}

// ---------------------------------------------------------------------------
// The never-panic guarantee
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::type_complexity)]
fn verify_never_panics() {
    // `verify_bundle` and `verify_bundle_value` never panic (CPL 5.4): a
    // battery of inputs (valid bundles, corruptions, bad trust, an
    // artifact, limits) is run inside `catch_unwind`; any panic fails the
    // test.
    let keys = EXAMPLE_KEY_FILE.as_bytes();
    let seed = rfc8032_seed(0);
    let (_, bytes) = signed_chain(24, &seed);
    let limits = Limits::default();
    let artifact = content_hash("c23");
    let inputs: Vec<(&[u8], Trust<'_>, Option<&[u8]>, Limits)> = vec![
        (
            bytes.as_slice(),
            Trust::KeyFile(keys),
            Some(artifact.as_bytes()),
            limits,
        ),
        (bytes.as_slice(), Trust::None, None, limits),
        (b"not json at all", Trust::KeyFile(keys), None, limits),
        (b"[]", Trust::KeyFile(keys), None, limits),
        (b"{}", Trust::KeyFile(keys), None, limits),
    ];
    let result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
        for (bundle, trust, art, lims) in &inputs {
            let _ = verify_bundle(bundle, *trust, *art, lims);
            if let Ok(value) = parse_strict(bundle) {
                let _ = verify_bundle_value(&value, *trust, *art, lims);
            }
        }
        // A too-large bundle (the size step fails before the parse).
        let big = Limits::default().with("max_bundle_bytes", 1).unwrap();
        let _ = verify_bundle(bytes.as_slice(), Trust::KeyFile(keys), None, &big);
    }));
    assert!(
        result.is_ok(),
        "a verify panicked: {:?}",
        result
            .err()
            .map(|p| p.downcast_ref::<&str>().map_or("panic", |s| *s))
    );
}
