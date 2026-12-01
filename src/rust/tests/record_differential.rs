//! Differential fuzzing of the record validator and the emitter against the
//! Python reference SDK (`python3` with `PYTHONPATH=src/python`).
//!
//! - Record documents: mutations of every positive `record/` vector
//!   (CPL Examples A and B among them): members deleted, replaced, renamed
//!   and added with vocabulary, timestamp, hash, id and key-id candidates;
//!   hashes recomputed and records re-signed (with the pinned key, an
//!   unpinned key or a corrupted value) so that later steps are reached;
//!   text-level edits (duplicate names, lone surrogates, depth around the
//!   limit, out-of-range and non-finite numbers, byte edits); random bytes.
//!   Each goes to `validate_record_bytes` with a random key file, content
//!   and `require_signature`, and the two PEL 5.3 reports must have
//!   identical canonical bytes. For every document that parses, the full
//!   list of record-model findings (`check_record_model`: codes, paths,
//!   severities, in order) must be identical too, and so must
//!   `CPLRecord::from_json` (the canonical bytes of the parsed record, or
//!   the error code and path).
//! - Emit inputs: valid and invalid `CPLEmitter.emit` arguments; both SDKs
//!   must emit records with identical canonical bytes or fail with the same
//!   code and path.
//!
//! `HCPL_FUZZ_RECORDS` (default 3500), `HCPL_FUZZ_EMITS` (default 300) and
//! `HCPL_FUZZ_SEED` change the run. Skipped when Python is unavailable,
//! unless `HCPL_REQUIRE_PYTHON=1`.

mod common;

use std::collections::BTreeMap;

use common::{
    byte_string, corpus, load_json, require_python, rfc8032_seed, run_python_lines, Rng,
    EXAMPLE_KEY_FILE,
};
use hornet_cpl::emitter::{CPLEmitter, Ed25519Signer, EmitRequest};
use hornet_cpl::pel::{self, canonicalize, parse_strict};
use hornet_cpl::record::{CPLRecord, InputRef, ProviderRef};
use hornet_cpl::signing::sign_record;
use hornet_cpl::types::{ExecutionEnvironment, RefType};
use hornet_cpl::validator::{check_record_model, validate_record_bytes, Severity, Trust};
use hornet_cpl::{Map, Value};

const VALIDATE_HELPER: &str = r#"
import sys
from hornet_cpl import pel
from hornet_cpl.record import CPLRecord
from hornet_cpl.signing import PELError
from hornet_cpl.types import CPLRecordError
from hornet_cpl.validator import check_record_model, parse_strict, validate_record_bytes
out = []
for line in sys.stdin:
    data, keys, content, require = line.rstrip("\n").split(" ")
    report = validate_record_bytes(
        bytes.fromhex(data),
        None if keys == "-" else bytes.fromhex(keys),
        None if content == "-" else bytes.fromhex(content),
        require == "1",
    )
    try:
        value = parse_strict(bytes.fromhex(data))
        findings = [[f.code, f.path, f.severity] for f in check_record_model(value)]
        findings = pel.canonicalize(findings).hex()
    except PELError:
        findings = "-"
    try:
        parsed = CPLRecord.from_json(bytes.fromhex(data))
        model = "ok:" + pel.canonicalize(parsed.to_dict()).hex()
    except CPLRecordError as exc:
        model = "err:" + exc.code + ":" + exc.path.encode("utf-8").hex()
    out.append(pel.canonicalize(report.to_dict()).hex() + " " + findings + " " + model)
sys.stdout.write("\n".join(out) + "\n")
"#;

const EMIT_HELPER: &str = r#"
import json, sys
from hornet_cpl import pel
from hornet_cpl.emitter import CPLEmitter
from hornet_cpl.record import CPLRecord
from hornet_cpl.signing import Signer
from hornet_cpl.types import CPLRecordError, InputRef, ProviderRef

class FixedSigner:
    def __init__(self, seed, signer_id, at):
        self.signer = Signer(seed, signer_id)
        self.at = at
    def signature_for(self, record):
        return self.signer.signature_for(record, signed_at=self.at)

def opt(spec, key, f=lambda v: v):
    v = spec.get(key)
    return None if v is None else f(v)

out = []
for line in sys.stdin:
    spec = json.loads(bytes.fromhex(line.strip()).decode("utf-8"))
    try:
        parents = None
        if spec.get("parent") is not None:
            parents = [CPLRecord.from_json(spec["parent"].encode("utf-8"))]
        signer = None
        if spec.get("sign") is not None:
            s = spec["sign"]
            signer = FixedSigner(s["seed"], s["signer_id"], s["signed_at"])
        record = CPLEmitter().emit(
            producer_type=spec["producer_type"],
            producer_id=spec["producer_id"],
            operation=spec["operation"],
            content=bytes.fromhex(spec["content"]),
            producer_version=spec.get("producer_version") or "unknown",
            execution_environment=spec.get("execution_environment"),
            parameters=spec.get("parameters"),
            description=spec.get("description"),
            input_refs=opt(spec, "input_refs", lambda v: [InputRef(t, i, h) for t, i, h in v]),
            parent_records=parents,
            models_used=spec.get("models_used"),
            tools_invoked=spec.get("tools_invoked"),
            memory_sources=spec.get("memory_sources"),
            datasets=spec.get("datasets"),
            planning_docs=spec.get("planning_docs"),
            system_prompt=spec.get("system_prompt"),
            input_prompt=spec.get("input_prompt"),
            prompt_hash_key=opt(spec, "prompt_hash_key", bytes.fromhex),
            hash_key_id=spec.get("hash_key_id"),
            provider_refs=opt(spec, "provider_refs", lambda v: [ProviderRef(p, r) for p, r in v]),
            extensions=spec.get("extensions"),
            record_id=spec.get("record_id"),
            timestamp_utc=spec.get("timestamp_utc"),
            signer=signer,
        )
        result = "ok " + pel.canonicalize(record.to_dict()).hex()
    except CPLRecordError as exc:
        result = "err " + exc.code + " " + exc.path.encode("utf-8").hex()
    except ValueError:
        result = "err invalid_argument "
    out.append(result)
sys.stdout.write("\n".join(out) + "\n")
"#;

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

fn seed_rng() -> Rng {
    let seed: u64 = std::env::var("HCPL_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x7ec0_4d5e_ed00_2a02);
    Rng(seed | 1)
}

fn opt_hex(bytes: &Option<Vec<u8>>) -> String {
    bytes.as_ref().map_or("-".to_owned(), |b| pel::hex(b))
}

// ---------------------------------------------------------------------------
// Pools
// ---------------------------------------------------------------------------

const STRINGS: &[&str] = &[
    "local_llm",
    "external_llm",
    "tool",
    "human",
    "x-acme-bot",
    "X-acme-bot",
    "x-acme",
    "x-acme--bot",
    "generate",
    "decide",
    "x-acme-op",
    "cpl_record",
    "user_input",
    "attestation",
    "x-acme-ref",
    "local",
    "remote",
    "hybrid",
    "x-acme-env",
    "",
    "ed25519",
    "Ed25519",
    "sha256",
    "hmac-sha256",
    "md5",
    "2026-01-19T10:30:00.000Z",
    "2024-02-29T00:00:00.000Z",
    "2026-02-29T00:00:00.000Z",
    "2026-01-19T10:30:60.000Z",
    "2026-01-19T24:00:00.000Z",
    "0000-01-01T00:00:00.000Z",
    "9999-12-31T23:59:59.999Z",
    "2026-13-01T00:00:00.000Z",
    "2026-01-19T10:30:00Z",
    "2026-01-19T10:30:00.000+00:00",
    "2026-01-19t10:30:00.000z",
    pel::EMPTY_HASH,
    "SHA256:E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
    "sha256:E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
    "hmac-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "sha256:abc",
    "cpl:550e8400-e29b-41d4-a716-446655440000",
    "cpl:550e8400-e29b-41d4-c716-446655440000",
    "cpl:550E8400-E29B-41D4-A716-446655440000",
    "550e8400-e29b-41d4-a716-446655440000",
    "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk",
    "ed25519:unknown",
    "example-signer",
    "second-signer",
    "hk-1",
    "bad key id",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
    "\u{1f600} emoji",
    "\u{e000}",
    "a/b~c",
    "request:abc123",
    "q4_k_m",
];

const NAMES: &[&str] = &[
    "cpl_version",
    "record_id",
    "timestamp_utc",
    "origin",
    "input_refs",
    "transformation",
    "integrity",
    "context",
    "extensions",
    "producer_type",
    "producer_id",
    "producer_version",
    "execution_environment",
    "ref_type",
    "ref_id",
    "hash",
    "operation",
    "parameters",
    "parameters_hash",
    "system_prompt_hash",
    "input_hash",
    "hash_alg",
    "hash_key_id",
    "description",
    "temperature",
    "top_p",
    "top_k",
    "max_tokens",
    "seed",
    "stop_sequences",
    "provider_specific",
    "models_used",
    "provider_refs",
    "provider",
    "request_id",
    "content_hash",
    "record_hash",
    "signature",
    "algorithm",
    "key_id",
    "signer_id",
    "signed_at",
    "value",
    "timestamp_token",
    "certificate_chain",
    "parent_hashes",
    "source",
    "recorded_at",
    "x",
    "10",
    "9",
    "007",
    "7",
    "0",
    "",
    "~",
    "/",
    "a~1b",
    "\u{e000}",
    "\u{1f600}",
    "\u{ffff}",
    "Z",
    "x-acme-note",
    "x-acme-other",
    "x-hcpl-retroactive",
    "X-bad",
    "x-bad",
];

fn random_value(rng: &mut Rng, depth: usize) -> Value {
    let kinds = if depth >= 3 { 7 } else { 9 };
    match rng.below(kinds) {
        0 => rng
            .pick(&[Value::Null, Value::Bool(true), Value::Bool(false)])
            .clone(),
        1 => Value::Int(*rng.pick(&[
            0,
            1,
            -1,
            2,
            3,
            256,
            512,
            -5,
            42,
            pel::MAX_SAFE_INTEGER,
            -pel::MAX_SAFE_INTEGER,
        ])),
        2 => Value::Float(*rng.pick(&[
            0.0, -0.0, 0.5, 0.7, 1.0, 2.0, 2.5, 3.0, 3.5, -0.1, 1e21, 1e-7, 0.2, 1.5,
        ])),
        3..=6 => Value::from(*rng.pick(STRINGS)),
        7 => Value::Array(
            (0..rng.below(4))
                .map(|_| random_value(rng, depth + 1))
                .collect(),
        ),
        _ => {
            let mut m = Map::new();
            for _ in 0..rng.below(4) {
                let name = *rng.pick(NAMES);
                let v = random_value(rng, depth + 1);
                m.insert(name, v);
            }
            Value::Object(m)
        }
    }
}

// ---------------------------------------------------------------------------
// Value-level mutation
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Seg {
    Key(String),
    Index(usize),
}

fn collect_paths(value: &Value, prefix: &mut Vec<Seg>, out: &mut Vec<Vec<Seg>>) {
    out.push(prefix.clone());
    match value {
        Value::Object(m) => {
            for (k, v) in m.iter() {
                prefix.push(Seg::Key(k.clone()));
                collect_paths(v, prefix, out);
                prefix.pop();
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                prefix.push(Seg::Index(i));
                collect_paths(v, prefix, out);
                prefix.pop();
            }
        }
        _ => {}
    }
}

fn node_mut<'a>(value: &'a mut Value, path: &[Seg]) -> Option<&'a mut Value> {
    let mut cur = value;
    for seg in path {
        cur = match (seg, cur) {
            (Seg::Key(k), Value::Object(m)) => m.get_mut(k)?,
            (Seg::Index(i), Value::Array(a)) => a.get_mut(*i)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn mutate(rng: &mut Rng, record: &mut Value) {
    let mut paths = Vec::new();
    collect_paths(record, &mut Vec::new(), &mut paths);
    let path = rng.pick(&paths).clone();
    let (parent_path, last) = match path.split_last() {
        Some((last, parent)) => (parent.to_vec(), Some(last.clone())),
        None => (Vec::new(), None),
    };
    match rng.below(10) {
        // Delete the node.
        0 | 1 => {
            if let (Some(parent), Some(last)) = (node_mut(record, &parent_path), last) {
                match (parent, last) {
                    (Value::Object(m), Seg::Key(k)) => {
                        m.remove(&k);
                    }
                    (Value::Array(a), Seg::Index(i)) => {
                        a.remove(i);
                    }
                    _ => {}
                }
            }
        }
        // Replace it.
        2..=5 => {
            let v = random_value(rng, 1);
            if let Some(node) = node_mut(record, &path) {
                *node = v;
            }
        }
        // Rename a member.
        6 => {
            let name = rng.pick(NAMES).to_string();
            if let (Some(Value::Object(m)), Some(Seg::Key(k))) =
                (node_mut(record, &parent_path), last)
            {
                if let Some(v) = m.remove(&k) {
                    m.insert(name, v);
                }
            }
        }
        // Add a member to an object, or an element to an array.
        7 | 8 => {
            let name = rng.pick(NAMES).to_string();
            let v = random_value(rng, 1);
            match node_mut(record, &path) {
                Some(Value::Object(m)) => {
                    m.insert(name, v);
                }
                Some(Value::Array(a)) => {
                    // Often a copy of an existing element (duplicate refs).
                    let item = if !a.is_empty() && rng.chance(60) {
                        a[rng.below(a.len())].clone()
                    } else {
                        v
                    };
                    a.push(item);
                }
                _ => {}
            }
        }
        // Swap two array elements, or reorder object members.
        _ => {
            if let Some(Value::Array(a)) = node_mut(record, &path) {
                if a.len() >= 2 {
                    let (i, j) = (rng.below(a.len()), rng.below(a.len()));
                    a.swap(i, j);
                }
            } else if let Some(Value::Object(m)) = node_mut(record, &path) {
                let mut entries: Vec<(String, Value)> =
                    m.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                entries.reverse();
                *m = entries.into_iter().collect();
            }
        }
    }
}

/// Recompute `parameters_hash` (when possible).
fn fix_parameters_hash(record: &mut Value) {
    if let Some(Value::Object(t)) = record
        .as_object_mut()
        .and_then(|r| r.get_mut("transformation"))
    {
        let params = match t.get("parameters") {
            None => None,
            Some(Value::Object(p)) => Some(p.clone()),
            Some(_) => return,
        };
        if let Ok(h) = pel::parameters_hash(params.as_ref()) {
            t.insert("parameters_hash", Value::String(h));
        }
    }
}

fn fix_record_hash(record: &mut Value) {
    let Some(map) = record.as_object() else {
        return;
    };
    let Ok(h) = pel::record_hash(map) else {
        return;
    };
    if let Some(Value::Object(integrity)) =
        record.as_object_mut().and_then(|r| r.get_mut("integrity"))
    {
        integrity.insert("record_hash", Value::String(h));
    }
}

// ---------------------------------------------------------------------------
// Record documents
// ---------------------------------------------------------------------------

struct Seed {
    value: Value,
    keys: Option<Vec<u8>>,
    content: Option<Vec<u8>>,
}

fn seeds() -> (Vec<Seed>, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut seeds = Vec::new();
    let mut key_files: Vec<Vec<u8>> = vec![EXAMPLE_KEY_FILE.as_bytes().to_vec(), b"[]".to_vec()];
    let mut contents: Vec<Vec<u8>> = vec![Vec::new(), b"hello".to_vec()];
    for polarity in ["positive", "negative"] {
        let dir = corpus().join("record").join(polarity);
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        for path in files {
            let v = load_json(&path);
            let keys = byte_string(v.get("keys").unwrap());
            let content = byte_string(v.get("content").unwrap());
            if let Some(k) = &keys {
                if !key_files.contains(k) && hornet_cpl::trust::load_key_file(k).is_ok() {
                    key_files.push(k.clone());
                }
            }
            if let Some(c) = &content {
                if !contents.contains(c) {
                    contents.push(c.clone());
                }
            }
            if polarity == "positive" {
                let input = byte_string(v.get("input").unwrap()).unwrap();
                seeds.push(Seed {
                    value: parse_strict(&input).unwrap(),
                    keys,
                    content,
                });
            }
        }
    }
    (seeds, key_files, contents)
}

fn text_edit(rng: &mut Rng, text: &mut Vec<u8>) {
    match rng.below(9) {
        // A duplicate member name at the top level.
        0 => {
            if text.first() == Some(&b'{') {
                let options: [&[u8]; 4] = [
                    &br#""cpl_version":"0.2","#[..],
                    br#""record_id":"x","#,
                    br#""zz":1,"zz":2,"#,
                    br#""\u0061":1,"a":1,"#,
                ];
                let dup = *rng.pick(&options);
                text.splice(1..1, dup.iter().copied());
            }
        }
        // A lone surrogate (or a valid pair) inside the first string.
        1 => {
            if let Some(pos) = text.iter().position(|&b| b == b'"') {
                let options: [&[u8]; 5] = [
                    &br"\ud800"[..],
                    br"\udc00x",
                    br"\ud83d\ude00",
                    br"\ud83d",
                    br"\u00e9",
                ];
                let esc = *rng.pick(&options);
                text.splice(pos + 1..pos + 1, esc.iter().copied());
            }
        }
        // Numbers: out of range, non-finite, overflowing.
        2 => {
            let options: [&[u8]; 8] = [
                &b"9007199254740992"[..],
                b"-9007199254740992",
                b"1e400",
                b"NaN",
                b"-Infinity",
                b"123456789012345678901234567890",
                b"2.0",
                b"-0",
            ];
            let num = *rng.pick(&options);
            if text.first() == Some(&b'{') {
                let mut member = br#""zz":"#.to_vec();
                member.extend_from_slice(num);
                member.push(b',');
                text.splice(1..1, member);
            }
        }
        // Nesting around the limit (the record itself is depth 1).
        3 => {
            if text.first() == Some(&b'{') {
                let depth = 250 + rng.below(10);
                let (open, close) = if rng.chance(50) {
                    ("[", "]")
                } else {
                    ("{\"k\":", "}")
                };
                let inner = if open == "[" { "" } else { "0" };
                let member = format!(
                    "\"zz\":{}{}{},",
                    open.repeat(depth),
                    inner,
                    close.repeat(depth)
                );
                text.splice(1..1, member.into_bytes());
            }
        }
        // Byte edits from an ASCII alphabet.
        4..=6 => {
            const ALPHABET: &[u8] = b"{}[],:\"\\ 0123456789eE.+-tfnaulrsx";
            for _ in 0..=rng.below(2) {
                if text.is_empty() {
                    break;
                }
                let at = rng.below(text.len());
                match rng.below(4) {
                    0 => {
                        text.remove(at);
                    }
                    1 => text.insert(at, *rng.pick(ALPHABET)),
                    2 => text.truncate(at),
                    _ => text[at] = *rng.pick(ALPHABET),
                }
            }
        }
        // JSON whitespace around the document, a BOM, invalid UTF-8.
        7 => match rng.below(3) {
            0 => {
                text.splice(0..0, b" \n\t".iter().copied());
                text.extend_from_slice(b"\r\n ");
            }
            1 => {
                text.splice(0..0, [0xEF, 0xBB, 0xBF]);
            }
            _ => {
                let at = rng.below(text.len().max(1));
                text.insert(at.min(text.len()), 0xC3);
            }
        },
        // A top-level scalar or array.
        _ => {
            *text = rng
                .pick(&[&b"[]"[..], b"null", b"\"record\"", b"[{}]", b"1", b"{}"])
                .to_vec();
        }
    }
}

struct Case {
    input: Vec<u8>,
    keys: Option<Vec<u8>>,
    content: Option<Vec<u8>>,
    require: bool,
}

fn gen_record_case(
    rng: &mut Rng,
    seeds: &[Seed],
    key_files: &[Vec<u8>],
    contents: &[Vec<u8>],
    signing_seeds: &[(String, &str)],
) -> Case {
    let seed = rng.pick(seeds);
    let keys = match rng.below(20) {
        0..=11 => seed.keys.clone(),
        12..=16 => Some(rng.pick(key_files).clone()),
        17 | 18 => None,
        _ => Some(
            rng.pick(&[&b"{}"[..], b"[{}]", b"not json", b"[1]"])
                .to_vec(),
        ),
    };
    let content = match rng.below(6) {
        0..=2 => seed.content.clone(),
        3 => Some(rng.pick(contents).clone()),
        4 => Some(
            (0..rng.below(16))
                .map(|_| rng.next() as u8)
                .collect::<Vec<u8>>(),
        ),
        _ => None,
    };
    let require = rng.chance(30);
    if rng.chance(3) {
        let input = (0..rng.below(48)).map(|_| rng.next() as u8).collect();
        return Case {
            input,
            keys,
            content,
            require,
        };
    }
    let mut record = seed.value.clone();
    let mutations = if rng.chance(12) { 0 } else { 1 + rng.below(3) };
    for _ in 0..mutations {
        if rng.chance(90) {
            mutate(rng, &mut record);
        }
    }
    if rng.chance(60) {
        fix_parameters_hash(&mut record);
    }
    // Re-sign (the corruption is then covered by a valid signature) or
    // just recompute the record hash.
    let resign = rng.chance(45);
    if resign {
        if let Some(map) = record.as_object() {
            let (seed_b64, signer) = rng.pick(signing_seeds);
            let at = rng.pick(&[
                "2026-01-19T10:30:00.250Z",
                "2020-01-01T00:00:00.000Z",
                "2030-01-01T00:00:00.000Z",
            ]);
            if let Ok(signed) = sign_record(map, seed_b64, signer, Some(at)) {
                record = Value::Object(signed);
                if rng.chance(10) {
                    // Corrupt the signature value.
                    if let Some(Value::Object(sig)) = record
                        .as_object_mut()
                        .and_then(|r| r.get_mut("integrity"))
                        .and_then(|i| i.as_object_mut())
                        .and_then(|i| i.get_mut("signature"))
                    {
                        if let Some(Value::String(v)) = sig.get_mut("value") {
                            let flipped = if v.starts_with('A') { "B" } else { "A" };
                            v.replace_range(0..1, flipped);
                        }
                    }
                }
            }
        }
    } else if rng.chance(60) {
        fix_record_hash(&mut record);
    }
    let Ok(mut input) = canonicalize(&record) else {
        return gen_record_case(rng, seeds, key_files, contents, signing_seeds);
    };
    if rng.chance(15) {
        text_edit(rng, &mut input);
    }
    Case {
        input,
        keys,
        content,
        require,
    }
}

#[test]
fn record_reports_match_python() {
    if !require_python("import hornet_cpl.validator, cryptography") {
        return;
    }
    let cases_wanted = env_usize("HCPL_FUZZ_RECORDS", 3500);
    let mut rng = seed_rng();
    let (seeds, key_files, contents) = seeds();
    let signing_seeds = [
        (rfc8032_seed(0), "example-signer"),
        (rfc8032_seed(0), "someone-else"),
        (rfc8032_seed(1), "second-signer"),
        (rfc8032_seed(2), "third-signer"),
    ];
    let cases: Vec<Case> = (0..cases_wanted)
        .map(|_| gen_record_case(&mut rng, &seeds, &key_files, &contents, &signing_seeds))
        .collect();
    let lines: Vec<String> = cases
        .iter()
        .map(|c| {
            format!(
                "{} {} {} {}",
                pel::hex(&c.input),
                opt_hex(&c.keys),
                opt_hex(&c.content),
                u8::from(c.require)
            )
        })
        .collect();
    let python = run_python_lines(VALIDATE_HELPER, &lines);
    assert_eq!(python.len(), cases.len());

    let mut outcomes: BTreeMap<String, usize> = BTreeMap::new();
    let mut model_outcomes: BTreeMap<String, usize> = BTreeMap::new();
    let (mut signed, mut with_warnings) = (0usize, 0usize);
    let mut failures = Vec::new();
    for (case, py) in cases.iter().zip(&python) {
        let trust = case.keys.as_deref().map_or(Trust::None, Trust::KeyFile);
        let report =
            validate_record_bytes(&case.input, trust, case.content.as_deref(), case.require);
        let findings = match parse_strict(&case.input) {
            Ok(value) => {
                let list = check_record_model(&value)
                    .into_iter()
                    .map(|f| {
                        let severity = match f.severity {
                            Severity::Error => "error",
                            Severity::Warning => "warning",
                        };
                        Value::Array(vec![
                            Value::from(f.code.as_str()),
                            Value::String(f.path),
                            Value::from(severity),
                        ])
                    })
                    .collect();
                pel::hex(&canonicalize(&Value::Array(list)).unwrap())
            }
            Err(_) => "-".to_owned(),
        };
        let model = match CPLRecord::from_json(&case.input) {
            Ok(record) => format!(
                "ok:{}",
                pel::hex(record.to_canonical_json().unwrap().as_bytes())
            ),
            Err(e) => format!("err:{}:{}", e.code, pel::hex(e.path.as_bytes())),
        };
        *model_outcomes
            .entry(if model.starts_with("ok") {
                "ok".to_owned()
            } else {
                model.split(':').nth(1).unwrap_or_default().to_owned()
            })
            .or_default() += 1;
        let rs = format!(
            "{} {findings} {model}",
            pel::hex(report.to_canonical_json().as_bytes())
        );
        if &rs != py {
            failures.push(format!(
                "input {:?}\n  keys {:?} content {:?} require {}\n  rust:   {}\n  python: {}",
                String::from_utf8_lossy(&case.input),
                case.keys
                    .as_ref()
                    .map(|k| String::from_utf8_lossy(k).into_owned()),
                case.content.as_ref().map(|c| pel::hex(c)),
                case.require,
                rs,
                py,
            ));
            continue;
        }
        let key = report.error_code.map_or("valid", |c| c.as_str()).to_owned();
        *outcomes.entry(key).or_default() += 1;
        signed += usize::from(report.signed);
        with_warnings += usize::from(!report.warnings.is_empty());
    }
    eprintln!(
        "record differential: {} documents, {} identical reports ({signed} signed, \
         {with_warnings} with warnings), {} differing; outcomes {outcomes:?}; \
         CPLRecord::from_json outcomes {model_outcomes:?}",
        cases.len(),
        cases.len() - failures.len(),
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "{} disagreements (first 5):\n{}",
        failures.len(),
        failures[..failures.len().min(5)].join("\n")
    );
    assert!(cases.len() >= 3000 || cases_wanted < 3000);
    // The generator reaches the later steps too.
    for code in [
        "valid",
        "invalid_json",
        "unsupported_version",
        "missing_field",
        "unknown_field",
        "invalid_field",
        "invalid_timestamp",
        "duplicate_input_ref",
        "parameters_hash_mismatch",
        "record_hash_mismatch",
        "signature_invalid",
        "unknown_key",
    ] {
        if cases_wanted >= 3000 {
            assert!(outcomes.contains_key(code), "no {code} case generated");
        }
    }
}

// ---------------------------------------------------------------------------
// Emit inputs
// ---------------------------------------------------------------------------

fn ref_triple(t: &str, id: &str, h: &str) -> Value {
    Value::Array(vec![Value::from(t), Value::from(id), Value::from(h)])
}

fn gen_emit_spec(rng: &mut Rng, parent: &str) -> Value {
    let mut s = Map::new();
    let pick_str = |rng: &mut Rng, good: &[&str], bad: &[&str], bad_pct: usize| -> Value {
        if rng.chance(bad_pct) {
            Value::from(*rng.pick(bad))
        } else {
            Value::from(*rng.pick(good))
        }
    };
    s.insert(
        "producer_type",
        pick_str(
            rng,
            &["local_llm", "tool", "agent", "x-acme-bot"],
            &["robot", "X-acme-bot", "x-acme", ""],
            8,
        ),
    );
    s.insert(
        "producer_id",
        pick_str(rng, &["ollama:qwen3:30b", "tool:grep"], &[""], 5),
    );
    s.insert(
        "operation",
        pick_str(
            rng,
            &["generate", "summarize", "x-acme-op"],
            &["frobnicate", "Generate"],
            8,
        ),
    );
    let content: Vec<u8> = (0..rng.below(24)).map(|_| rng.next() as u8).collect();
    s.insert("content", Value::String(pel::hex(&content)));
    if rng.chance(50) {
        s.insert(
            "producer_version",
            Value::from(*rng.pick(&["q4_k_m", "1.0"])),
        );
    }
    if rng.chance(40) {
        s.insert(
            "execution_environment",
            pick_str(
                rng,
                &["local", "remote", "hybrid"],
                &["x-acme-env", "cloud"],
                25,
            ),
        );
    }
    if rng.chance(30) {
        let mut p = Map::new();
        p.insert("temperature", Value::Float(0.7));
        p.insert("max_tokens", Value::Int(256));
        s.insert("parameters", Value::Object(p));
    } else if rng.chance(40) {
        let mut p = Map::new();
        for _ in 0..rng.below(4) {
            let (name, value) = match rng.below(10) {
                0 => (
                    "temperature",
                    Value::Float(*rng.pick(&[0.7, 2.0, 2.5, 0.0])),
                ),
                1 => ("top_p", Value::Float(*rng.pick(&[0.9, 1.0, 1.5]))),
                2 => (
                    "top_k",
                    rng.pick(&[
                        Value::Int(40),
                        Value::Int(-1),
                        Value::Float(3.0),
                        Value::Float(3.5),
                    ])
                    .clone(),
                ),
                3 => (
                    "max_tokens",
                    rng.pick(&[Value::Int(256), Value::Int(0)]).clone(),
                ),
                4 => (
                    "seed",
                    rng.pick(&[Value::Int(7), Value::Float(1.5), Value::Bool(true)])
                        .clone(),
                ),
                5 => (
                    "stop_sequences",
                    rng.pick(&[
                        Value::Array(vec![Value::from("\n\n")]),
                        Value::Array(vec![Value::from("a"), Value::Int(1)]),
                        Value::Array(vec![]),
                        Value::from("stop"),
                    ])
                    .clone(),
                ),
                6 => (
                    "provider_specific",
                    rng.pick(&[
                        Value::Object(Map::from_iter([("k".to_owned(), Value::Int(1))])),
                        Value::Array(vec![]),
                    ])
                    .clone(),
                ),
                7 => ("unknown_param", Value::Int(1)),
                _ => ("temperature", Value::from("hot")),
            };
            p.insert(name, value);
        }
        s.insert("parameters", Value::Object(p));
    }
    if rng.chance(30) {
        s.insert("description", Value::from(*rng.pick(&["Draft", ""])));
    }
    if rng.chance(50) {
        let good = pel::content_hash(b"input");
        let mut refs = vec![ref_triple("user_input", "request:1", &good)];
        match rng.below(6) {
            0 => refs.push(ref_triple("user_input", "request:1", &good)),
            1 => refs.push(ref_triple("bogus", "request:2", &good)),
            2 => refs.push(ref_triple("document", "doc:1", "sha256:abc")),
            3 => refs.push(ref_triple(
                "cpl_record",
                "cpl:550e8400-e29b-41d4-a716-446655440000",
                &good,
            )),
            4 => refs.push(ref_triple("x-acme-ref", "", &good)),
            _ => {}
        }
        s.insert("input_refs", Value::Array(refs));
    }
    if rng.chance(15) {
        s.insert("parent", Value::from(parent));
    }
    for list in [
        "models_used",
        "tools_invoked",
        "memory_sources",
        "datasets",
        "planning_docs",
    ] {
        if rng.chance(15) {
            s.insert(
                list,
                Value::Array(vec![Value::from("m1"), Value::from("m2")]),
            );
        }
    }
    if rng.chance(25) {
        s.insert("system_prompt", Value::from("You are helpful."));
    }
    if rng.chance(25) {
        s.insert("input_prompt", Value::from("Summarize this."));
    }
    match rng.below(8) {
        0 => {
            s.insert("prompt_hash_key", Value::String(pel::hex(&[7u8; 32])));
            s.insert(
                "hash_key_id",
                Value::from(*rng.pick(&["hk-1", "bad key id"])),
            );
        }
        1 => {
            s.insert("prompt_hash_key", Value::String(pel::hex(&[7u8; 16])));
            s.insert("hash_key_id", Value::from("hk-1"));
        }
        2 => {
            s.insert("hash_key_id", Value::from("hk-1"));
        }
        _ => {}
    }
    if rng.chance(20) {
        let refs = rng
            .pick(&[
                vec![Value::Array(vec![
                    Value::from("openai"),
                    Value::from("req_1"),
                ])],
                vec![Value::Array(vec![Value::from(""), Value::from("req_1")])],
            ])
            .clone();
        s.insert("provider_refs", Value::Array(refs));
    }
    if rng.chance(25) {
        let ext = match rng.below(6) {
            0 => Map::new(),
            1 => Map::from_iter([("x-acme-note".to_owned(), Value::Int(1))]),
            2 => Map::from_iter([
                ("bad~name".to_owned(), Value::Int(1)),
                ("\u{e000}".to_owned(), Value::Int(1)),
                ("\u{1f600}".to_owned(), Value::Int(1)),
            ]),
            3 => Map::from_iter([(
                "x-hcpl-retroactive".to_owned(),
                Value::Object(Map::from_iter([
                    ("source".to_owned(), Value::from("log")),
                    (
                        "recorded_at".to_owned(),
                        Value::from("2026-01-20T00:00:00.000Z"),
                    ),
                ])),
            )]),
            4 => Map::from_iter([(
                "x-hcpl-retroactive".to_owned(),
                Value::Object(Map::from_iter([("source".to_owned(), Value::from(""))])),
            )]),
            _ => Map::from_iter([("a/b".to_owned(), Value::Null)]),
        };
        s.insert("extensions", Value::Object(ext));
    }
    s.insert(
        "record_id",
        pick_str(
            rng,
            &["cpl:00000000-0000-4000-8000-000000000001"],
            &["cpl:00000000-0000-1000-8000-000000000001", "x"],
            5,
        ),
    );
    s.insert(
        "timestamp_utc",
        pick_str(
            rng,
            &["2026-01-19T10:30:00.000Z"],
            &["2026-02-30T00:00:00.000Z", "2026-01-19T10:30:00Z"],
            5,
        ),
    );
    if rng.chance(30) {
        let mut sign = Map::new();
        sign.insert("seed", Value::String(rfc8032_seed(rng.below(2))));
        sign.insert("signer_id", Value::from("example-signer"));
        sign.insert("signed_at", Value::from("2026-01-19T10:30:00.250Z"));
        s.insert("sign", Value::Object(sign));
    }
    Value::Object(s)
}

fn strings(v: Option<&Value>) -> Option<Vec<String>> {
    v.and_then(Value::as_array).map(|a| {
        a.iter()
            .map(|i| i.as_str().unwrap_or_default().to_owned())
            .collect()
    })
}

fn rust_emit(spec: &Value) -> String {
    let s = |k: &str| spec.get(k).and_then(Value::as_str).map(str::to_owned);
    let parent: Vec<CPLRecord> = s("parent")
        .map(|t| vec![CPLRecord::from_json(t).unwrap()])
        .unwrap_or_default();
    let signer = spec.get("sign").map(|sig| {
        let g = |k: &str| sig.get(k).and_then(Value::as_str).unwrap();
        Ed25519Signer::new(g("seed"), g("signer_id"))
            .unwrap()
            .with_signed_at(g("signed_at"))
    });
    let mut request = EmitRequest::new(
        s("producer_type").unwrap(),
        s("producer_id").unwrap(),
        s("operation").unwrap(),
        common::unhex(&s("content").unwrap()),
    );
    request.producer_version = s("producer_version");
    request.execution_environment = s("execution_environment");
    request.parameters = spec.get("parameters").and_then(Value::as_object).cloned();
    request.description = s("description");
    if let Some(refs) = spec.get("input_refs").and_then(Value::as_array) {
        request.input_refs = refs
            .iter()
            .map(|r| {
                let t = |i: usize| r.as_array().unwrap()[i].as_str().unwrap().to_owned();
                InputRef::new(RefType::from(t(0).as_str()), t(1), t(2))
            })
            .collect();
    }
    request.parent_records = &parent;
    request.models_used = strings(spec.get("models_used"));
    request.tools_invoked = strings(spec.get("tools_invoked"));
    request.memory_sources = strings(spec.get("memory_sources"));
    request.datasets = strings(spec.get("datasets"));
    request.planning_docs = strings(spec.get("planning_docs"));
    request.system_prompt = s("system_prompt");
    request.input_prompt = s("input_prompt");
    request.prompt_hash_key = s("prompt_hash_key").map(|h| common::unhex(&h));
    request.hash_key_id = s("hash_key_id");
    request.provider_refs = spec
        .get("provider_refs")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|p| {
                    let t = |i: usize| p.as_array().unwrap()[i].as_str().unwrap().to_owned();
                    ProviderRef::new(t(0), t(1))
                })
                .collect()
        });
    request.extensions = spec.get("extensions").and_then(Value::as_object).cloned();
    request.record_id = s("record_id");
    request.timestamp_utc = s("timestamp_utc");
    request.signer = signer.as_ref().map(|s| s as _);
    match CPLEmitter::new(ExecutionEnvironment::Local).emit(request) {
        Ok(record) => format!(
            "ok {}",
            pel::hex(record.to_canonical_json().unwrap().as_bytes())
        ),
        Err(e) => format!("err {} {}", e.code, pel::hex(e.path.as_bytes())),
    }
}

#[test]
fn emitted_records_match_python() {
    if !require_python("import hornet_cpl.emitter, cryptography") {
        return;
    }
    let wanted = env_usize("HCPL_FUZZ_EMITS", 300);
    let mut rng = seed_rng();
    let example_a = byte_string(
        common::vector("record", "positive", "record-valid-example-a")
            .get("input")
            .unwrap(),
    )
    .unwrap();
    let parent = String::from_utf8(example_a).unwrap();
    // Specs travel as canonical JSON; both sides read the same text.
    let specs: Vec<Value> = (0..wanted)
        .map(|_| {
            let spec = gen_emit_spec(&mut rng, &parent);
            parse_strict(canonicalize(&spec).unwrap()).unwrap()
        })
        .collect();
    let lines: Vec<String> = specs
        .iter()
        .map(|s| pel::hex(&canonicalize(s).unwrap()))
        .collect();
    let python = run_python_lines(EMIT_HELPER, &lines);
    assert_eq!(python.len(), specs.len());
    let (mut ok, mut failed) = (0usize, BTreeMap::<String, usize>::new());
    let mut failures = Vec::new();
    for (spec, py) in specs.iter().zip(&python) {
        let rs = rust_emit(spec);
        if &rs != py {
            failures.push(format!(
                "spec {}\n  rust:   {rs}\n  python: {py}",
                String::from_utf8_lossy(&canonicalize(spec).unwrap())
            ));
            continue;
        }
        if rs.starts_with("ok") {
            ok += 1;
        } else {
            *failed
                .entry(rs.split(' ').nth(1).unwrap().to_owned())
                .or_default() += 1;
        }
    }
    eprintln!(
        "emit differential: {} inputs, {ok} identical records, {} identical errors {failed:?}, {} differing",
        specs.len(),
        failed.values().sum::<usize>(),
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "{} disagreements (first 5):\n{}",
        failures.len(),
        failures[..failures.len().min(5)].join("\n")
    );
    if wanted >= 50 {
        assert!(ok >= 20 && !failed.is_empty(), "{ok} {failed:?}");
    }
}
