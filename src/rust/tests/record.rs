//! The record model, the emitter and the validator: CPL Examples A and B,
//! the structural parse (codes and paths), record creation, the emitter,
//! the record-model findings and their order, the trust inputs, and the
//! fail-closed rule (structural corruptions covered by a valid signature).

mod common;

use common::{byte_string, rfc8032_seed, vector, EXAMPLE_KEY_FILE};
use hornet_cpl::emitter::{CPLEmitter, Ed25519Signer, EmitRequest, RecordSigner};
use hornet_cpl::pel::{self, canonicalize, parse_strict};
use hornet_cpl::record::{
    CPLRecord, CreateOptions, InputRef, Origin, Parameters, ProviderRef, Transformation,
};
use hornet_cpl::signing::sign_record;
use hornet_cpl::trust::{load_key_file, KeyResolver, PinnedKey, TrustStore};
use hornet_cpl::types::{ExecutionEnvironment, Operation, ProducerType, RefType};
use hornet_cpl::validator::{
    check_record_model, validate_record, validate_record_bytes, CPLValidator, Severity, Trust,
};
use hornet_cpl::{ErrorCode, Map, Value};

/// A boxed edit of a record value.
type Edit = Box<dyn Fn(&mut Value)>;

fn input_of(polarity: &str, id: &str) -> Vec<u8> {
    byte_string(vector("record", polarity, id).get("input").unwrap()).unwrap()
}

fn example(id: &str) -> Vec<u8> {
    input_of("positive", id)
}

fn obj(value: &mut Value) -> &mut Map {
    value.as_object_mut().unwrap()
}

fn at<'a>(value: &'a mut Value, path: &[&str]) -> &'a mut Map {
    let mut cur = value;
    for key in path {
        cur = obj(cur).get_mut(key).unwrap();
    }
    obj(cur)
}

fn from_json_err(text: &str) -> (ErrorCode, String) {
    let e = CPLRecord::from_json(text).unwrap_err();
    (e.code, e.path)
}

// ---------------------------------------------------------------------------
// Examples A and B
// ---------------------------------------------------------------------------

#[test]
fn examples_round_trip_byte_exact() {
    for id in [
        "record-valid-example-a",
        "record-valid-example-b",
        "record-valid-example-b-reordered",
        "record-valid-retroactive",
        "record-valid-hmac-prompt-hashes",
        "record-valid-context-full",
        "record-valid-timestamp-token-200",
        "record-valid-unknown-extensions-warn",
        "record-valid-escaped-member-name",
        "record-valid-non-ascii",
    ] {
        let text = example(id);
        let expected = canonicalize(&parse_strict(&text).unwrap()).unwrap();
        let record = CPLRecord::from_json(&text).unwrap();
        assert_eq!(
            record.to_canonical_json().unwrap().as_bytes(),
            &expected[..],
            "{id}"
        );
        // And again through the value.
        let again = CPLRecord::from_value(&record.to_value()).unwrap();
        assert_eq!(again, record, "{id}");
        assert!(record.verify_record_hash(), "{id}");
    }
    let a = CPLRecord::from_json(example("record-valid-example-a")).unwrap();
    assert_eq!(
        a.coordinate(),
        (
            "0.2",
            "cpl:550e8400-e29b-41d4-a716-446655440000",
            "sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b"
        )
    );
    assert_eq!(a.origin.producer_type, ProducerType::LocalLlm);
    assert_eq!(a.transformation.operation, Operation::Generate);
    assert_eq!(a.input_refs[0].ref_type, RefType::UserInput);
    let sig = a.integrity.signature.as_ref().unwrap();
    assert_eq!(sig.signer_id, "example-signer");
    let content = byte_string(
        vector("record", "positive", "record-valid-example-a-content")
            .get("content")
            .unwrap(),
    )
    .unwrap();
    assert!(a.verify_integrity(&content));
    assert!(!a.verify_integrity(b"other"));
}

#[test]
fn unknown_members_are_preserved_at_every_level() {
    let mut v = parse_strict(example("record-valid-example-a")).unwrap();
    obj(&mut v).insert("zz_top", Value::Int(1));
    at(&mut v, &["origin"]).insert("o", Value::Null);
    at(&mut v, &["transformation"]).insert("t", Value::Bool(true));
    at(&mut v, &["context"]).insert("c", Value::from("x"));
    at(&mut v, &["integrity"]).insert("i", Value::Array(vec![]));
    at(&mut v, &["integrity", "signature"]).insert("certificate_chain", Value::Array(vec![]));
    if let Some(Value::Array(items)) = obj(&mut v).get_mut("input_refs") {
        obj(&mut items[0]).insert("note", Value::from("kept"));
    }
    let record = CPLRecord::from_value(&v).unwrap();
    assert_eq!(record.unknown_fields.get("zz_top"), Some(&Value::Int(1)));
    assert_eq!(
        record.to_canonical_json().unwrap().into_bytes(),
        canonicalize(&v).unwrap()
    );
}

// ---------------------------------------------------------------------------
// The structural parse: codes and paths (CPL 6.1 / Python from_dict)
// ---------------------------------------------------------------------------

#[test]
fn structural_parse_codes_and_paths() {
    let a = String::from_utf8(example("record-valid-example-a")).unwrap();
    let base = parse_strict(&a).unwrap();
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut v = base.clone();
        f(&mut v);
        let e = CPLRecord::from_value(&v).unwrap_err();
        (e.code.as_str().to_owned(), e.path)
    };
    use ErrorCode::*;
    let cases: Vec<(Edit, ErrorCode, &str)> = vec![
        (Box::new(|v| *v = Value::Array(vec![])), InvalidField, ""),
        (
            Box::new(|v| {
                obj(v).insert("cpl_version", Value::from("0.1"));
            }),
            UnsupportedVersion,
            "/cpl_version",
        ),
        (
            Box::new(|v| {
                obj(v).remove("record_id");
            }),
            MissingField,
            "/record_id",
        ),
        (
            Box::new(|v| {
                obj(v).insert("record_id", Value::from("cpl:X"));
            }),
            InvalidField,
            "/record_id",
        ),
        (
            Box::new(|v| {
                obj(v).insert("timestamp_utc", Value::from("2026-02-30T00:00:00.000Z"));
            }),
            InvalidTimestamp,
            "/timestamp_utc",
        ),
        (
            Box::new(|v| {
                at(v, &["origin"]).insert("producer_type", Value::from("robot"));
            }),
            InvalidField,
            "/origin/producer_type",
        ),
        (
            Box::new(|v| {
                at(v, &["origin"]).insert("execution_environment", Value::from("x-acme-env"));
            }),
            InvalidField,
            "/origin/execution_environment",
        ),
        (
            Box::new(|v| {
                let refs = obj(v).get_mut("input_refs").unwrap();
                if let Value::Array(items) = refs {
                    let first = items[0].clone();
                    items.push(Value::Null);
                    items.push(first);
                }
            }),
            InvalidField,
            "/input_refs/1",
        ),
        (
            Box::new(|v| {
                if let Some(Value::Array(items)) = obj(v).get_mut("input_refs") {
                    let first = items[0].clone();
                    let mut other = first.clone();
                    obj(&mut other).insert("ref_id", Value::from("other"));
                    items.push(other);
                    items.push(first);
                }
            }),
            DuplicateInputRef,
            "/input_refs/2",
        ),
        (
            Box::new(|v| {
                at(v, &["transformation"]).insert("hash_alg", Value::from("md5"));
            }),
            InvalidField,
            "/transformation/hash_alg",
        ),
        (
            Box::new(|v| {
                at(v, &["integrity", "signature"])
                    .insert("signed_at", Value::from("2026-01-19T10:30:60.000Z"));
            }),
            InvalidTimestamp,
            "/integrity/signature/signed_at",
        ),
        (
            Box::new(|v| {
                at(v, &["integrity", "signature"]).insert("timestamp_token", Value::from("AAAA"));
            }),
            InvalidField,
            "/integrity/signature/timestamp_token",
        ),
        (
            Box::new(|v| {
                at(v, &["context"]).insert("models_used", Value::Array(vec![Value::Int(1)]));
            }),
            InvalidField,
            "/context/models_used",
        ),
        (
            Box::new(|v| {
                obj(v).insert("extensions", Value::Object(Map::new()));
            }),
            InvalidField,
            "/extensions",
        ),
        (
            Box::new(|v| {
                let ext: Map = [
                    ("\u{e000}".to_owned(), Value::Null),
                    ("a/b".to_owned(), Value::Null),
                    ("\u{1f600}".to_owned(), Value::Null),
                    ("x-acme-ok".to_owned(), Value::Null),
                ]
                .into_iter()
                .collect();
                obj(v).insert("extensions", Value::Object(ext));
            }),
            InvalidField,
            "/extensions/a~1b",
        ),
        (
            Box::new(|v| {
                let ext: Map = [
                    ("\u{e000}".to_owned(), Value::Null),
                    ("\u{1f600}".to_owned(), Value::Null),
                ]
                .into_iter()
                .collect();
                obj(v).insert("extensions", Value::Object(ext));
            }),
            InvalidField,
            "/extensions/\u{1f600}",
        ),
    ];
    for (f, code, path) in cases {
        assert_eq!(edit(&*f), (code.as_str().to_owned(), path.to_owned()));
    }
    // Parse codes come from the strict parser, at "".
    assert_eq!(
        from_json_err("{\"a\":1,\"a\":2}"),
        (DuplicateKey, String::new())
    );
    assert_eq!(from_json_err("[1"), (InvalidJson, String::new()));
    assert_eq!(from_json_err("\"\\ud800\""), (LoneSurrogate, String::new()));
}

// ---------------------------------------------------------------------------
// Creation and the emitter
// ---------------------------------------------------------------------------

fn origin() -> Origin {
    Origin::new(
        ProducerType::LocalLlm,
        "ollama:qwen3:30b",
        "q4_k_m",
        ExecutionEnvironment::Local,
    )
}

#[test]
fn create_reproduces_example_a_unsigned() {
    let a = CPLRecord::from_json(example("record-valid-example-a")).unwrap();
    let params = Parameters {
        temperature: Some(0.7),
        max_tokens: Some(256),
        ..Parameters::default()
    }
    .to_map();
    let mut t = Transformation::new(
        Operation::Generate,
        pel::parameters_hash(Some(&params)).unwrap(),
    );
    t.parameters = Some(params);
    let content = byte_string(
        vector("record", "positive", "record-valid-example-a-content")
            .get("content")
            .unwrap(),
    )
    .unwrap();
    let record = CPLRecord::create(
        origin(),
        t,
        &content,
        CreateOptions {
            input_refs: a.input_refs.clone(),
            context: a.context.clone(),
            record_id: Some(a.record_id.clone()),
            timestamp_utc: Some(a.timestamp_utc.clone()),
            validate: true,
            ..CreateOptions::default()
        },
    )
    .unwrap();
    assert_eq!(record.integrity.record_hash, a.integrity.record_hash);
    assert_eq!(record.integrity.content_hash, a.integrity.content_hash);
    // Signing it with the TEST 1 key at the example time gives Example A.
    let signer = Ed25519Signer::new(&rfc8032_seed(0), "example-signer")
        .unwrap()
        .with_signed_at("2026-01-19T10:30:00.250Z");
    let map = record.to_value().as_object().unwrap().clone();
    let signed = record
        .with_signature_object(&signer.signature_for(&map).unwrap())
        .unwrap();
    assert_eq!(signed, a);
}

#[test]
fn create_defaults_and_errors() {
    let t = || Transformation::new(Operation::Generate, pel::EMPTY_HASH);
    let r = CPLRecord::create(origin(), t(), b"", CreateOptions::default()).unwrap();
    assert!(r.record_id.starts_with("cpl:"));
    assert_eq!(r.timestamp_utc.len(), 24);
    assert_eq!(r.integrity.content_hash, pel::EMPTY_HASH);
    assert!(r.verify_record_hash());

    let err = |options: CreateOptions<'_>| {
        let e = CPLRecord::create(origin(), t(), b"x", options).unwrap_err();
        (e.code, e.path)
    };
    assert_eq!(
        err(CreateOptions {
            record_id: Some("cpl:bad".into()),
            ..Default::default()
        }),
        (ErrorCode::InvalidField, "/record_id".into())
    );
    assert_eq!(
        err(CreateOptions {
            timestamp_utc: Some("2026-01-19T10:30:00Z".into()),
            ..Default::default()
        }),
        (ErrorCode::InvalidTimestamp, "/timestamp_utc".into())
    );
    assert_eq!(
        err(CreateOptions {
            extensions: Some(Map::new()),
            ..Default::default()
        }),
        (ErrorCode::InvalidField, "/extensions".into())
    );
    // A parent reference and the same pair given again: the duplicate is
    // at its index after the parent references.
    let parent = CPLRecord::from_json(example("record-valid-example-a")).unwrap();
    let parents = [parent.clone()];
    assert_eq!(
        err(CreateOptions {
            parent_records: &parents,
            input_refs: vec![
                InputRef::for_content(RefType::Document, "d", b"doc"),
                InputRef::for_record(&parent),
            ],
            ..Default::default()
        }),
        (ErrorCode::DuplicateInputRef, "/input_refs/2".into())
    );
    // Without validation unknown members are kept and hashed; with it they
    // fail before hashing.
    let mut t2 = t();
    t2.unknown_fields.insert("extra", Value::Int(1));
    let kept = CPLRecord::create(origin(), t2.clone(), b"", CreateOptions::default()).unwrap();
    assert!(kept.verify_record_hash());
    let e = CPLRecord::create(
        origin(),
        t2,
        b"",
        CreateOptions {
            validate: true,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (ErrorCode::UnknownField, "/transformation/extra")
    );
}

#[test]
fn emitter_builds_validates_and_signs() {
    let signer = Ed25519Signer::new(&rfc8032_seed(0), "example-signer")
        .unwrap()
        .with_signed_at("2026-01-19T10:30:00.250Z");
    let mut emitter = CPLEmitter::new(ExecutionEnvironment::Remote);
    let parent = CPLRecord::from_json(example("record-valid-example-a")).unwrap();
    let parents = [parent];
    let mut request = EmitRequest::new(ProducerType::Tool, "tool:grep", "x-acme-op", "out");
    request.parameters = Some(
        Parameters {
            top_k: Some(4),
            stop_sequences: vec!["\n".into()],
            ..Default::default()
        }
        .to_map(),
    );
    request.parent_records = &parents;
    request.system_prompt = Some("sys".into());
    request.prompt_hash_key = Some(vec![9u8; 32]);
    request.hash_key_id = Some("hk-1".into());
    request.provider_refs = Some(vec![ProviderRef::new("openai", "req_1")]);
    request.signer = Some(&signer);
    let record = emitter.emit(request).unwrap();
    assert_eq!(
        record.origin.execution_environment,
        ExecutionEnvironment::Remote
    );
    assert_eq!(record.origin.producer_version, "unknown");
    assert_eq!(record.input_refs[0].ref_type, RefType::CplRecord);
    assert!(record
        .transformation
        .system_prompt_hash
        .as_deref()
        .unwrap()
        .starts_with("hmac-sha256:"));
    assert_eq!(emitter.records().len(), 1);
    let text = record.to_canonical_json().unwrap();
    let report = validate_record_bytes(
        text.as_bytes(),
        Trust::KeyFile(EXAMPLE_KEY_FILE.as_bytes()),
        Some(b"out"),
        true,
    );
    assert!(report.valid && report.signed, "{report:?}");
    emitter.clear();
    assert!(emitter.records().is_empty());

    let fails = |f: &dyn Fn(&mut EmitRequest<'_>)| {
        let mut r = EmitRequest::new("local_llm", "p", "generate", "c");
        f(&mut r);
        let e = CPLEmitter::default().emit(r).unwrap_err();
        (e.code, e.path)
    };
    assert_eq!(
        fails(&|r| r.producer_type = "robot".into()),
        (ErrorCode::InvalidField, "/origin/producer_type".into())
    );
    assert_eq!(
        fails(&|r| r.operation = "Generate".into()),
        (ErrorCode::InvalidField, "/transformation/operation".into())
    );
    assert_eq!(
        fails(&|r| r.execution_environment = Some("x-acme-env".into())),
        (
            ErrorCode::InvalidField,
            "/origin/execution_environment".into()
        )
    );
    assert_eq!(
        fails(&|r| r.hash_key_id = Some("hk".into())),
        (ErrorCode::InvalidArgument, String::new())
    );
    assert_eq!(
        fails(&|r| {
            r.prompt_hash_key = Some(vec![1; 8]);
            r.hash_key_id = Some("hk".into());
            r.input_prompt = Some("p".into());
        }),
        (ErrorCode::InvalidArgument, String::new())
    );
    assert_eq!(
        fails(&|r| r.producer_id = String::new()),
        (ErrorCode::InvalidField, "/origin/producer_id".into())
    );
    assert_eq!(
        fails(&|r| {
            let mut p = Map::new();
            p.insert("k", Value::Int(1));
            p.insert("temperature", Value::Float(9.0));
            r.parameters = Some(p);
        }),
        (
            ErrorCode::UnknownField,
            "/transformation/parameters/k".into()
        )
    );
    assert_eq!(
        fails(&|r| {
            let mut p = Map::new();
            p.insert(
                "stop_sequences",
                Value::Array(vec![Value::Null, Value::Int(1)]),
            );
            r.parameters = Some(p);
        }),
        (
            ErrorCode::InvalidField,
            "/transformation/parameters/stop_sequences/0".into()
        )
    );
    assert_eq!(
        fails(&|r| r.provider_refs = Some(vec![ProviderRef::new("", "x")])),
        (
            ErrorCode::InvalidField,
            "/context/provider_refs/0/provider".into()
        )
    );
    assert_eq!(
        fails(&|r| r.input_refs = vec![InputRef::new(RefType::from("bogus"), "i", pel::EMPTY_HASH)]),
        (ErrorCode::InvalidField, "/input_refs/0/ref_type".into())
    );
}

// ---------------------------------------------------------------------------
// Record-model findings
// ---------------------------------------------------------------------------

#[test]
fn findings_are_ordered_by_code_then_document_order() {
    let text = r#"{
      "cpl_version": "0.3",
      "record_id": "x",
      "timestamp_utc": "2026-02-30T00:00:00.000Z",
      "origin": {"producer_type": "robot", "producer_id": "", "zz": 1, "007": 1, "7": 2},
      "input_refs": [
        {"ref_type": "document", "ref_id": "a", "hash": "sha256:x"},
        {"ref_type": "document", "ref_id": "a"}
      ],
      "transformation": {"operation": "generate", "parameters": {"stop_sequences": [1, "a", 2]},
                         "hash_alg": "hmac-sha256", "input_hash": "sha256:abc"},
      "integrity": {"content_hash": "x", "record_hash": "y"},
      "extensions": {"x-acme-b": 1, "x-acme-a": 2, "Bad": 3}
    }"#;
    let findings = check_record_model(&parse_strict(text).unwrap());
    let got: Vec<(String, String, Severity)> = findings
        .into_iter()
        .map(|f| (f.code.as_str().to_owned(), f.path, f.severity))
        .collect();
    let e = |c: &str, p: &str| (c.to_owned(), p.to_owned(), Severity::Error);
    let w = |p: &str| {
        (
            "unknown_extension".to_owned(),
            p.to_owned(),
            Severity::Warning,
        )
    };
    assert_eq!(
        got,
        vec![
            e("unsupported_version", "/cpl_version"),
            e("missing_field", "/input_refs/1/hash"),
            e("missing_field", "/origin/execution_environment"),
            e("missing_field", "/origin/producer_version"),
            e("missing_field", "/transformation/parameters_hash"),
            e("unknown_field", "/origin/007"),
            e("unknown_field", "/origin/7"),
            e("unknown_field", "/origin/zz"),
            e("invalid_field", "/extensions/Bad"),
            e("invalid_field", "/input_refs/0/hash"),
            e("invalid_field", "/integrity/content_hash"),
            e("invalid_field", "/integrity/record_hash"),
            e("invalid_field", "/origin/producer_id"),
            e("invalid_field", "/origin/producer_type"),
            e("invalid_field", "/record_id"),
            e("invalid_field", "/transformation/hash_key_id"),
            e("invalid_field", "/transformation/input_hash"),
            e("invalid_field", "/transformation/input_hash"),
            e(
                "invalid_field",
                "/transformation/parameters/stop_sequences/0"
            ),
            e(
                "invalid_field",
                "/transformation/parameters/stop_sequences/2"
            ),
            e("invalid_timestamp", "/timestamp_utc"),
            e("duplicate_input_ref", "/input_refs/1"),
            w("/extensions/x-acme-a"),
            w("/extensions/x-acme-b"),
        ]
    );
    let report = validate_record_bytes(text.as_bytes(), Trust::None, None, false);
    assert_eq!(report.error_code, Some(ErrorCode::UnsupportedVersion));
    assert_eq!(report.warnings.len(), 2);
    assert_eq!(check_record_model(&Value::Null).len(), 1);
}

// ---------------------------------------------------------------------------
// Trust inputs and the validator object
// ---------------------------------------------------------------------------

struct OneKey(String);

impl KeyResolver for OneKey {
    fn resolve(&self, key_id: &str, _at: Option<&str>) -> Option<String> {
        (key_id == "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk").then(|| self.0.clone())
    }
}

#[test]
fn trust_inputs() {
    let a = example("record-valid-example-a");
    let store = load_key_file(EXAMPLE_KEY_FILE).unwrap();
    let key = store.iter().next().unwrap().clone();
    let resolver = OneKey(key.public_key.clone());
    let mut rebound = TrustStore::new();
    rebound
        .add(PinnedKey {
            signer_id: Some("someone-else".into()),
            ..PinnedKey::new(key.key_id.clone(), key.public_key.clone())
        })
        .unwrap();
    let run = |trust: Trust<'_>| validate_record_bytes(&a, trust, None, false);
    for trust in [
        Trust::KeyFile(EXAMPLE_KEY_FILE.as_bytes()),
        Trust::Store(&store),
        Trust::Lookup(&store),
        Trust::Resolver(&resolver),
    ] {
        let r = run(trust);
        assert!(r.valid && r.signed, "{r:?}");
    }
    assert_eq!(run(Trust::None).error_code, Some(ErrorCode::UnknownKey));
    assert_eq!(
        run(Trust::Store(&rebound)).error_code,
        Some(ErrorCode::SignerMismatch)
    );
    let bad = run(Trust::KeyFile(b"{}"));
    assert_eq!(bad.error_code, Some(ErrorCode::InvalidKeyFile));
    assert_eq!(bad.error_path, None);
    assert_eq!(
        bad.to_canonical_json(),
        r#"{"error_code":"invalid_key_file","error_path":null,"key_id":null,"record_hash":null,"signed":false,"valid":false,"warnings":[]}"#
    );

    let validator = CPLValidator::new(Trust::Store(&store), true);
    assert!(validator.validate(&a, None).valid);
    let value = parse_strict(&a).unwrap();
    assert!(validator.validate_value(&value, None).signed);
    let unsigned = example("record-valid-unsigned-no-trust");
    assert_eq!(
        validator.validate(&unsigned, None).error_code,
        Some(ErrorCode::SignatureMissing)
    );
    // validate_record applies the value-level rules to a built value.
    let deep = (0..300).fold(Value::Null, |v, _| Value::Array(vec![v]));
    assert_eq!(
        validate_record(&deep, Trust::None, None, false).error_code,
        Some(ErrorCode::LimitExceeded)
    );
    let nan = Value::Object(Map::from_iter([("x".to_owned(), Value::Float(f64::NAN))]));
    assert_eq!(
        validate_record(&nan, Trust::None, None, false).error_code,
        Some(ErrorCode::NumberNotFinite)
    );
}

// ---------------------------------------------------------------------------
// Fail closed: structural corruptions covered by a valid signature
// ---------------------------------------------------------------------------

fn set(path: &'static [&'static str], key: &'static str, value: Value) -> impl Fn(&mut Value) {
    move |v: &mut Value| {
        at(v, path).insert(key, value.clone());
    }
}

#[test]
fn fail_closed_on_resigned_structural_corruptions() {
    let base = parse_strict(example("record-valid-example-a")).unwrap();
    let corruptions: Vec<(&str, Edit)> = vec![
        (
            "unknown top-level member",
            Box::new(set(&[], "parent_hashes", Value::Array(vec![]))),
        ),
        (
            "unknown origin member",
            Box::new(set(&["origin"], "model", Value::from("m"))),
        ),
        (
            "unknown transformation member",
            Box::new(set(&["transformation"], "prompt", Value::from("p"))),
        ),
        (
            "unknown parameter",
            Box::new(set(&["transformation", "parameters"], "k", Value::Int(1))),
        ),
        (
            "unknown context member",
            Box::new(set(&["context"], "notes", Value::Null)),
        ),
        (
            "unknown integrity member",
            Box::new(set(
                &["integrity"],
                "certificate_chain",
                Value::Array(vec![]),
            )),
        ),
        (
            "cpl_version 0.3",
            Box::new(set(&[], "cpl_version", Value::from("0.3"))),
        ),
        (
            "cpl_version number",
            Box::new(set(&[], "cpl_version", Value::Float(0.2))),
        ),
        (
            "record_id uppercase",
            Box::new(set(
                &[],
                "record_id",
                Value::from("cpl:550E8400-E29B-41D4-A716-446655440000"),
            )),
        ),
        (
            "record_id v1",
            Box::new(set(
                &[],
                "record_id",
                Value::from("cpl:550e8400-e29b-11d4-a716-446655440000"),
            )),
        ),
        (
            "timestamp feb 30",
            Box::new(set(
                &[],
                "timestamp_utc",
                Value::from("2026-02-30T10:30:00.000Z"),
            )),
        ),
        (
            "timestamp number",
            Box::new(set(&[], "timestamp_utc", Value::Int(0))),
        ),
        (
            "producer_type unknown",
            Box::new(set(&["origin"], "producer_type", Value::from("robot"))),
        ),
        (
            "producer_type bad extension",
            Box::new(set(&["origin"], "producer_type", Value::from("x-acme"))),
        ),
        (
            "environment extension",
            Box::new(set(
                &["origin"],
                "execution_environment",
                Value::from("x-acme-env"),
            )),
        ),
        (
            "producer_id empty",
            Box::new(set(&["origin"], "producer_id", Value::from(""))),
        ),
        (
            "producer_version number",
            Box::new(set(&["origin"], "producer_version", Value::Int(1))),
        ),
        (
            "operation unknown",
            Box::new(set(
                &["transformation"],
                "operation",
                Value::from("frobnicate"),
            )),
        ),
        (
            "temperature 2.5",
            Box::new(set(
                &["transformation", "parameters"],
                "temperature",
                Value::Float(2.5),
            )),
        ),
        (
            "temperature bool",
            Box::new(set(
                &["transformation", "parameters"],
                "temperature",
                Value::Bool(true),
            )),
        ),
        (
            "top_k negative",
            Box::new(set(
                &["transformation", "parameters"],
                "top_k",
                Value::Int(-1),
            )),
        ),
        (
            "max_tokens zero",
            Box::new(set(
                &["transformation", "parameters"],
                "max_tokens",
                Value::Int(0),
            )),
        ),
        (
            "seed fraction",
            Box::new(set(
                &["transformation", "parameters"],
                "seed",
                Value::Float(1.5),
            )),
        ),
        (
            "stop_sequences element",
            Box::new(set(
                &["transformation", "parameters"],
                "stop_sequences",
                Value::Array(vec![Value::Int(1)]),
            )),
        ),
        (
            "provider_specific array",
            Box::new(set(
                &["transformation", "parameters"],
                "provider_specific",
                Value::Array(vec![]),
            )),
        ),
        (
            "hash_alg md5",
            Box::new(set(&["transformation"], "hash_alg", Value::from("md5"))),
        ),
        (
            "hash_key_id in sha256 mode",
            Box::new(set(&["transformation"], "hash_key_id", Value::from("hk-1"))),
        ),
        (
            "hmac without hash_key_id",
            Box::new(set(
                &["transformation"],
                "hash_alg",
                Value::from("hmac-sha256"),
            )),
        ),
        (
            "input_hash uppercase",
            Box::new(set(
                &["transformation"],
                "input_hash",
                Value::from(pel::EMPTY_HASH.to_uppercase()),
            )),
        ),
        (
            "system_prompt_hash hmac in sha256 mode",
            Box::new(set(
                &["transformation"],
                "system_prompt_hash",
                Value::from(pel::EMPTY_HASH.replace("sha256:", "hmac-sha256:")),
            )),
        ),
        (
            "description number",
            Box::new(set(&["transformation"], "description", Value::Int(5))),
        ),
        (
            "models_used element",
            Box::new(set(
                &["context"],
                "models_used",
                Value::Array(vec![Value::Int(1)]),
            )),
        ),
        (
            "provider_refs empty entry",
            Box::new(set(
                &["context"],
                "provider_refs",
                Value::Array(vec![Value::Object(Map::new())]),
            )),
        ),
        (
            "context string",
            Box::new(set(&[], "context", Value::from("x"))),
        ),
        (
            "extensions empty",
            Box::new(set(&[], "extensions", Value::Object(Map::new()))),
        ),
        (
            "extension name",
            Box::new(set(
                &[],
                "extensions",
                Value::Object(Map::from_iter([("acme".to_owned(), Value::Null)])),
            )),
        ),
        (
            "retroactive without recorded_at",
            Box::new(set(
                &[],
                "extensions",
                Value::Object(Map::from_iter([(
                    "x-hcpl-retroactive".to_owned(),
                    Value::Object(Map::from_iter([("source".to_owned(), Value::from("log"))])),
                )])),
            )),
        ),
        (
            "input ref hash",
            Box::new(|v: &mut Value| {
                if let Some(Value::Array(items)) = obj(v).get_mut("input_refs") {
                    obj(&mut items[0]).insert("hash", Value::from("sha256:abc"));
                }
            }),
        ),
        (
            "duplicate input ref",
            Box::new(|v: &mut Value| {
                if let Some(Value::Array(items)) = obj(v).get_mut("input_refs") {
                    let first = items[0].clone();
                    items.push(first);
                }
            }),
        ),
        (
            "input ref type",
            Box::new(|v: &mut Value| {
                if let Some(Value::Array(items)) = obj(v).get_mut("input_refs") {
                    obj(&mut items[0]).insert("ref_type", Value::from("webpage"));
                }
            }),
        ),
        (
            "input_refs missing",
            Box::new(|v: &mut Value| {
                obj(v).remove("input_refs");
            }),
        ),
        (
            "origin missing member",
            Box::new(|v: &mut Value| {
                at(v, &["origin"]).remove("producer_version");
            }),
        ),
    ];
    assert!(corruptions.len() >= 40, "{}", corruptions.len());
    let seed = rfc8032_seed(0);
    let keys = EXAMPLE_KEY_FILE.as_bytes();
    for (name, corrupt) in &corruptions {
        let mut v = base.clone();
        corrupt(&mut v);
        // Keep parameters_hash consistent where possible, then re-sign: the
        // signature (and record_hash) cover the corrupted record.
        if let Some(Value::Object(t)) = obj(&mut v).get_mut("transformation") {
            if let Some(Value::Object(p)) = t.get("parameters") {
                let hash = pel::parameters_hash(Some(p)).unwrap();
                t.insert("parameters_hash", Value::String(hash));
            }
        }
        let signed = sign_record(
            v.as_object().unwrap(),
            &seed,
            "example-signer",
            Some("2026-01-19T10:30:00.250Z"),
        )
        .unwrap();
        let signed = Value::Object(signed);
        // The signature itself is valid (steps 6 to 13 alone accept it).
        let store = load_key_file(keys).unwrap();
        let sig_only = hornet_cpl::signing::verify_signature(&signed, Some(&store), true);
        assert!(sig_only.valid && sig_only.signed, "{name}: {sig_only:?}");
        // The validator fails closed at the record-model step.
        let text = canonicalize(&signed).unwrap();
        let report = validate_record_bytes(&text, Trust::KeyFile(keys), None, true);
        assert!(!report.valid, "{name}: accepted");
        assert!(!report.signed, "{name}");
        assert!(
            ErrorCode::RECORD_MODEL_CODES.contains(&report.error_code.unwrap()),
            "{name}: {:?}",
            report.error_code
        );
        assert_eq!(
            report.record_hash.as_deref(),
            signed
                .get("integrity")
                .unwrap()
                .get("record_hash")
                .unwrap()
                .as_str(),
            "{name}"
        );
        // And the same through the parsed value and the emitter's check.
        assert!(!validate_record(&signed, Trust::KeyFile(keys), None, true).valid);
        assert!(!check_record_model(&signed).is_empty());
    }
}
