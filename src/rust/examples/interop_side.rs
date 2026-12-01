//! The Rust side of the cross-language interop runner (run_interop.py).
//!
//! Reads one JSON request on stdin and writes one JSON response on stdout.
//! It uses the SDK through its public API only (std and this crate; no other
//! dependencies).
//!
//! Requests:
//!   {"op": "build", "inputs": <the DAG inputs>, "keys": <key file text>}
//!     -> {"bundle_b64": <base64 of the JCS bundle bytes>}
//!   {"op": "verify", "keys": <key file text>,
//!    "cases": [{"bundle_b64": ..., "artifact_b64": <base64 or null>}, ...]}
//!     -> {"reports": [<JCS text of each CPL 4.6 report>, ...]}
//!   {"op": "info"} -> the SDK's build_info() (docs/FORMATS.md, "Build information")

use std::collections::HashMap;
use std::io::Read;

use hornet_cpl::chain::{collect, verify_bundle, Limits, MemoryRecordStore};
use hornet_cpl::emitter::{CPLEmitter, Ed25519Signer, EmitRequest, RecordSigner};
use hornet_cpl::pel::{canonicalize, parse_strict};
use hornet_cpl::record::InputRef;
use hornet_cpl::types::{ExecutionEnvironment, RefType};
use hornet_cpl::{CPLRecord, Map, Trust, Value};

/// Standard base64 (with padding) of *bytes*.
fn b64_encode(bytes: &[u8]) -> String {
    const CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(CHARS[(n >> 18 & 63) as usize] as char);
        out.push(CHARS[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            CHARS[(n >> 6 & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            CHARS[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// The standard-base64 (with padding) bytes of *text*.
fn b64_decode(text: &str) -> Vec<u8> {
    fn rank(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a') as u32 + 26),
            b'0'..=b'9' => Some((b - b'0') as u32 + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits = 0;
    for b in text.bytes().filter(|&b| b != b'=') {
        let Some(r) = rank(b) else {
            panic!("bad base64 input");
        };
        buf = (buf << 6) | r;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits & 0xFF) as u8);
        }
    }
    out
}

/// Build the DAG described by `inputs` exactly as run_interop.py's Python
/// builder does, sign every record, and collect the bundle for the terminal
/// record.
fn build(inputs: &Map, keys_text: &str) -> Map {
    let mut signers: HashMap<String, Ed25519Signer> = HashMap::new();
    for spec in inputs.get("signers").and_then(Value::as_array).unwrap() {
        let name = spec.get("name").and_then(Value::as_str).unwrap().to_owned();
        let seed = spec.get("seed").and_then(Value::as_str).unwrap();
        let signer_id = spec.get("signer_id").and_then(Value::as_str).unwrap();
        signers.insert(name, Ed25519Signer::new(seed, signer_id).unwrap());
    }
    let mut emitter = CPLEmitter::new(ExecutionEnvironment::Local);
    let mut built: HashMap<String, CPLRecord> = HashMap::new();
    for spec in inputs.get("records").and_then(Value::as_array).unwrap() {
        let name = spec.get("name").and_then(Value::as_str).unwrap().to_owned();
        let parents: Vec<CPLRecord> = spec
            .get("parents")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .map(|p| built.get(p.as_str().unwrap()).unwrap().clone())
            .collect();
        let request = {
            let mut request = EmitRequest::new(
                spec.get("producer_type").and_then(Value::as_str).unwrap(),
                spec.get("producer_id").and_then(Value::as_str).unwrap(),
                spec.get("operation").and_then(Value::as_str).unwrap(),
                spec.get("content").and_then(Value::as_str).unwrap(),
            );
            request.producer_version = spec
                .get("producer_version")
                .and_then(Value::as_str)
                .map(str::to_owned);
            request.execution_environment = spec
                .get("execution_environment")
                .and_then(Value::as_str)
                .map(str::to_owned);
            request.parameters = spec.get("parameters").and_then(Value::as_object).cloned();
            request.description = spec
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned);
            request.parent_records = &parents;
            request.input_refs = spec
                .get("external_inputs")
                .and_then(Value::as_array)
                .unwrap_or(&Vec::new())
                .iter()
                .map(|r| {
                    InputRef::for_content(
                        RefType::parse(r.get("ref_type").and_then(Value::as_str).unwrap())
                            .expect("a registered ref_type"),
                        r.get("ref_id").and_then(Value::as_str).unwrap(),
                        r.get("content").and_then(Value::as_str).unwrap().as_bytes(),
                    )
                })
                .collect();
            request.models_used = spec
                .get("models_used")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(|v| v.as_str().unwrap().to_owned()).collect());
            request.tools_invoked = spec
                .get("tools_invoked")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(|v| v.as_str().unwrap().to_owned()).collect());
            request.extensions = spec.get("extensions").and_then(Value::as_object).cloned();
            request.record_id = spec
                .get("record_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            request.timestamp_utc = spec
                .get("timestamp_utc")
                .and_then(Value::as_str)
                .map(str::to_owned);
            request
        };
        let unsigned = emitter
            .emit(request)
            .expect("the interop records are valid");
        let signer = signers
            .get(spec.get("signer").and_then(Value::as_str).unwrap())
            .unwrap();
        let signed_at = spec
            .get("signed_at")
            .and_then(Value::as_str)
            .unwrap()
            .to_owned();
        let signature = signer
            .clone()
            .with_signed_at(signed_at)
            .signature_for(unsigned.to_value().as_object().unwrap())
            .expect("a valid unsigned record");
        built.insert(
            name,
            unsigned
                .with_signature_object(&signature)
                .expect("a valid signature"),
        );
    }
    let terminal = built
        .get(inputs.get("terminal").and_then(Value::as_str).unwrap())
        .unwrap()
        .to_value();
    let mut store = MemoryRecordStore::new();
    for record in built.values() {
        store.put(&record.to_value()).expect("a valid record");
    }
    let keys = parse_strict(keys_text).expect("a valid key file");
    let bundle = collect(
        terminal.as_object().unwrap(),
        &store,
        inputs.get("subject_name").and_then(Value::as_str).unwrap(),
        Some(&keys),
    )
    .expect("the interop bundle collects");
    let mut response = Map::new();
    response.insert(
        "bundle_b64",
        Value::from(b64_encode(
            &canonicalize(&bundle).expect("a canonical bundle"),
        )),
    );
    response
}

/// Verify each case and return the JCS text of each report.
fn verify(keys_text: &str, cases: &[Value]) -> Map {
    let keys = keys_text.as_bytes();
    let reports: Vec<Value> = cases
        .iter()
        .map(|item| {
            let bundle = b64_decode(item.get("bundle_b64").and_then(Value::as_str).unwrap());
            let artifact = item
                .get("artifact_b64")
                .and_then(Value::as_str)
                .map(b64_decode);
            let report = verify_bundle(
                &bundle,
                Trust::KeyFile(keys),
                artifact.as_deref(),
                &Limits::default(),
            );
            Value::from(report.to_canonical_json())
        })
        .collect();
    let mut response = Map::new();
    response.insert("reports", Value::Array(reports));
    response
}

fn main() {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).expect("stdin");
    let request = parse_strict(&input).expect("a valid request");
    let map = request.as_object().expect("a request object");
    let response = match map.get("op").and_then(Value::as_str).unwrap() {
        "build" => build(
            map.get("inputs").and_then(Value::as_object).unwrap(),
            map.get("keys").and_then(Value::as_str).unwrap(),
        ),
        "verify" => verify(
            map.get("keys").and_then(Value::as_str).unwrap(),
            map.get("cases").and_then(Value::as_array).unwrap(),
        ),
        "info" => match hornet_cpl::build_info().to_value() {
            Value::Object(info) => info,
            _ => unreachable!("build information is an object"),
        },
        op => panic!("unknown op: {op}"),
    };
    let text = canonicalize(&Value::Object(response)).expect("a canonical response");
    use std::io::Write as _;
    std::io::stdout().write_all(&text).expect("stdout");
}
