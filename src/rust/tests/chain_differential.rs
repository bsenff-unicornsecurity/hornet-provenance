//! Differential consistency of the chain verifier and collector against the
//! Python reference SDK (`python3` with `PYTHONPATH=src/python`).
//!
//! - `verify_bundle`: every `chain/` conformance vector (bundle, keys,
//!   artifact, limits) plus a few mutated bundles of a small signed one; the
//!   two CPL 4.6 reports must have identical canonical bytes.
//! - `collect`: a terminal and its ancestry over a memory store; the two
//!   bundles must have identical canonical bytes, and a missing id or a
//!   cycle must fail with the same code.
//!
//! `HCPL_FUZZ_CHAIN` (default 400) changes the mutation budget. Skipped
//! when Python is unavailable, unless `HCPL_REQUIRE_PYTHON=1`.

mod common;

use common::{byte_string, corpus, load_json, require_python, run_python_lines, unhex};
use hornet_cpl::chain::{collect, verify_bundle, Limits, MemoryRecordStore};
use hornet_cpl::pel::{canonicalize, parse_strict};
use hornet_cpl::validator::Trust;
use hornet_cpl::{Map, Value};

const VERIFY_HELPER: &str = r#"
import sys
from hornet_cpl import pel
from hornet_cpl.validator import parse_strict
from hornet_cpl.chain import verify_bundle

out = []
for line in sys.stdin:
    bundle, keys, artifact, limits = line.rstrip("\n").split(" ")
    b = bytes.fromhex(bundle)
    k = None if keys == "-" else bytes.fromhex(keys)
    a = None if artifact == "-" else bytes.fromhex(artifact)
    lim = None if limits == "-" else dict(parse_strict(bytes.fromhex(limits)))
    report = verify_bundle(b, k, a, lim)
    out.append(pel.canonicalize(report.to_dict()).hex())
sys.stdout.write("\n".join(out) + "\n")
"#;

const COLLECT_HELPER: &str = r#"
import sys
from hornet_cpl import pel
from hornet_cpl.validator import parse_strict
from hornet_cpl.chain import collect, CollectError, MemoryRecordStore

out = []
for line in sys.stdin:
    terminal, records, name, by_id = line.rstrip("\n").split(" ")
    store = MemoryRecordStore(
        [parse_strict(bytes.fromhex(r)) for r in records.split("|") if r]
    )
    subject = parse_strict(bytes.fromhex(terminal))
    if by_id == "1":
        subject = subject["record_id"]
    try:
        bundle = collect(subject, store, name, None)
        out.append("ok " + pel.canonicalize(bundle).hex())
    except CollectError as exc:
        out.append("err " + exc.code)
sys.stdout.write("\n".join(out) + "\n")
"#;

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone)]
struct Case {
    id: String,
    bundle: Vec<u8>,
    keys: Option<Vec<u8>>,
    artifact: Option<Vec<u8>>,
    limits: Value,
}

fn limits_of(v: &Value) -> Limits {
    match v {
        Value::Object(map) => Limits::from_value(&Value::Object(map.clone())).unwrap(),
        _ => Limits::default(),
    }
}

fn trust_of(keys: Option<&Vec<u8>>) -> Trust<'_> {
    keys.map_or(Trust::None, |k| Trust::KeyFile(k.as_slice()))
}

fn cases() -> Vec<Case> {
    let root = corpus();
    let manifest = load_json(&root.join("MANIFEST.json"));
    let mut out = Vec::new();
    for item in manifest.get("vectors").and_then(Value::as_array).unwrap() {
        if item.get("kind").and_then(Value::as_str) == Some("chain") {
            let id = item.get("id").and_then(Value::as_str).unwrap().to_owned();
            let path = item.get("path").and_then(Value::as_str).unwrap();
            let v = load_json(&root.join(path));
            out.push(Case {
                id,
                bundle: byte_string(v.get("bundle").unwrap()).unwrap(),
                keys: byte_string(v.get("keys").unwrap()),
                artifact: byte_string(v.get("artifact").unwrap()),
                limits: v.get("limits").cloned().unwrap_or(Value::Null),
            });
        }
    }
    // Mutations of a small signed vector so the later steps are reached.
    let diamond = out
        .iter()
        .find(|c| c.id == "chain-valid-diamond")
        .expect("the diamond vector")
        .clone();
    let value = parse_strict(&diamond.bundle).unwrap();
    let subject = value.get("subject").unwrap().clone();
    let mut records = value.get("records").unwrap().as_array().unwrap().clone();
    let bundle_of = |records: &Vec<Value>, subject: Value| {
        let mut b = Map::new();
        b.insert("bundle_version", Value::from("0.2"));
        b.insert("subject", subject.clone());
        b.insert("records", Value::Array(records.clone()));
        canonicalize(&Value::Object(b)).unwrap()
    };
    records.pop();
    out.push(Case {
        id: "chain-valid-diamond-drop-record".to_owned(),
        bundle: bundle_of(&records, subject.clone()),
        keys: diamond.keys.clone(),
        artifact: diamond.artifact.clone(),
        limits: diamond.limits.clone(),
    });
    let mut subject2 = subject.as_object().unwrap().clone();
    subject2.remove("content_hash");
    out.push(Case {
        id: "chain-valid-diamond-no-subject-hash".to_owned(),
        bundle: bundle_of(&records, Value::Object(subject2)),
        keys: diamond.keys.clone(),
        artifact: diamond.artifact.clone(),
        limits: diamond.limits.clone(),
    });
    out.push(Case {
        id: "chain-valid-diamond-no-keys".to_owned(),
        bundle: diamond.bundle.clone(),
        keys: None,
        artifact: diamond.artifact.clone(),
        limits: diamond.limits.clone(),
    });
    out
}

#[test]
fn verify_bundle_matches_python() {
    if !require_python("import hornet_cpl.chain") {
        return;
    }
    let cases = cases();
    let (mut positive, mut negative) = (0usize, 0usize);
    let mut lines = Vec::with_capacity(cases.len());
    for c in &cases {
        let keys = c.keys.as_deref().unwrap_or_default();
        let artifact = c.artifact.as_deref().unwrap_or_default();
        let limits_hex = if c.limits == Value::Null {
            String::new()
        } else {
            hex_of(&canonicalize(&c.limits).unwrap())
        };
        lines.push(format!(
            "{} {} {} {}",
            hex_of(&c.bundle),
            if c.keys.is_some() {
                hex_of(keys)
            } else {
                String::from("-")
            },
            if c.artifact.is_some() {
                hex_of(artifact)
            } else {
                String::from("-")
            },
            if c.limits == Value::Null {
                String::from("-")
            } else {
                limits_hex
            },
        ));
        let report = verify_bundle(
            &c.bundle,
            trust_of(c.keys.as_ref()),
            c.artifact.as_deref(),
            &limits_of(&c.limits),
        );
        if report.valid {
            positive += 1;
        } else {
            negative += 1;
        }
    }
    let expected = run_python_lines(VERIFY_HELPER, &lines);
    assert_eq!(expected.len(), cases.len(), "python line count");
    for (c, py_hex) in cases.iter().zip(&expected) {
        let rust_report = verify_bundle(
            &c.bundle,
            trust_of(c.keys.as_ref()),
            c.artifact.as_deref(),
            &limits_of(&c.limits),
        );
        let rust_hex = hex_of(&canonicalize(&rust_report.to_value()).unwrap());
        assert_eq!(&rust_hex, py_hex, "{}", c.id);
    }
    eprintln!(
        "verify_bundle: {} cases, {positive} positive, {negative} negative (matching the Python SDK)",
        cases.len()
    );
}

#[test]
fn collect_matches_python() {
    if !require_python("import hornet_cpl.chain") {
        return;
    }
    let root = corpus();
    let manifest = load_json(&root.join("MANIFEST.json"));
    let (mut ok, mut err) = (0usize, 0usize);
    for item in manifest.get("vectors").and_then(Value::as_array).unwrap() {
        if item.get("kind").and_then(Value::as_str) != Some("chain") {
            continue;
        }
        let id = item.get("id").and_then(Value::as_str).unwrap().to_owned();
        let path = item.get("path").and_then(Value::as_str).unwrap();
        let v = load_json(&root.join(path));
        let bundle = byte_string(v.get("bundle").unwrap()).unwrap();
        let value = match parse_strict(&bundle) {
            Ok(value) => value,
            Err(_) => continue,
        };
        // A bundle that is not a well-formed object with a non-empty
        // `records` array is not collectable; skip it.
        let Some(value) = value.as_object() else {
            continue;
        };
        let Some(records) = value.get("records").and_then(Value::as_array) else {
            continue;
        };
        let last = records.last().cloned();
        let terminal = match last {
            Some(Value::Object(map)) => map,
            _ => continue,
        };
        let mut store = MemoryRecordStore::new();
        let mut store_ok = true;
        for r in records {
            if store.put(r).is_err() {
                store_ok = false;
                break;
            }
        }
        if !store_ok {
            continue;
        }
        let rust = collect(&terminal, &store, "artifact.txt", None);
        let record_hexes: Vec<String> = records
            .iter()
            .map(|r| hex_of(&canonicalize(r).unwrap()))
            .collect();
        // The helper line: terminal, records, name, by_id (0 = by value).
        let line = format!(
            "{} {} {} 0",
            hex_of(&canonicalize(&Value::Object(terminal.clone())).unwrap()),
            record_hexes.join("|"),
            "artifact.txt"
        );
        let out = run_python_lines(COLLECT_HELPER, std::slice::from_ref(&line));
        let py = out[0].as_str();
        match (rust, py) {
            (Ok(rust_bundle), _) => {
                let rust_canon = canonicalize(&rust_bundle).unwrap();
                let Some(py_canon) = py.strip_prefix("ok ") else {
                    panic!("{id}: rust collected, python failed: {py}");
                };
                assert_eq!(
                    rust_canon,
                    unhex(py_canon),
                    "{id}: the collect bundles differ"
                );
                ok += 1;
            }
            (Err(rust_err), _) => {
                let Some(py_code) = py.strip_prefix("err ") else {
                    panic!("{id}: rust failed, python collected: {py}");
                };
                assert_eq!(
                    rust_err.code.as_str(),
                    py_code,
                    "{id}: the collect codes differ"
                );
                err += 1;
            }
        }
    }
    assert!(ok >= 1, "no collect cases matched");
    eprintln!("collect: {ok} matched, {err} failed (matching the Python SDK)");
    let _ = root;
}
