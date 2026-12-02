//! The registered extensions of CPL v0.2 (`hornet_cpl::extensions`, CPL 3.9,
//! 3.11 to 3.13) and the validator rules for them. The conformance vectors
//! pin the verification results; these tests cover the builders, the
//! accessors, the emitter path and the rule edge cases.

use hornet_cpl::chain::{
    collect, verify_bundle_value, verify_bundle_value_with, AcceptedProfiles, MemoryRecordStore,
};
use hornet_cpl::emitter::{CPLEmitter, EmitRequest, RecordSigner};
use hornet_cpl::error::PelError;
use hornet_cpl::extensions::{
    self, ContentProfile, LifecycleOperation, Relation, ResourceRefType, SigningProfile, ITERATION,
    PROFILE, RELATIONS, RETROACTIVE, TRANSITION,
};
use hornet_cpl::pel;
use hornet_cpl::record::InputRef;
use hornet_cpl::types::RefType;
use hornet_cpl::validator::{validate_record, Trust, REGISTERED_EXTENSIONS};
use hornet_cpl::{ErrorCode, Map, Value};

const LEASE: &str = "lease:7f3a";

fn extensions_of(value: Value) -> Map {
    let mut ext = Map::new();
    ext.insert(TRANSITION, value);
    ext
}

fn grant_request(value: &Value, refs: Vec<InputRef>) -> EmitRequest<'static> {
    let content =
        extensions::transition_content(LifecycleOperation::Grant.as_str(), value, &[]).unwrap();
    let mut request = EmitRequest::new(
        "orchestrator",
        "lease-broker",
        LifecycleOperation::Grant.as_str(),
        content,
    );
    request.input_refs = refs;
    request.extensions = Some(extensions_of(value.clone()));
    request
}

fn lease_grant() -> Value {
    extensions::transition(
        ResourceRefType::Lease.as_str(),
        LEASE,
        None,
        Some("granted"),
        Some(1),
    )
}

#[test]
fn lifecycle_operations_are_registered_extension_values() {
    assert_eq!(LifecycleOperation::ALL.len(), 15);
    for op in LifecycleOperation::ALL {
        assert!(op.as_str().starts_with("x-hcpl-"));
    }
    assert_eq!(LifecycleOperation::Grant.as_str(), "x-hcpl-grant");
    assert_eq!(LifecycleOperation::Transition.as_str(), "x-hcpl-transition");
}

#[test]
fn resource_ref_types() {
    let values: Vec<&str> = ResourceRefType::ALL.iter().map(|t| t.as_str()).collect();
    assert_eq!(
        values,
        [
            "x-hcpl-lease",
            "x-hcpl-capability",
            "x-hcpl-lane",
            "x-hcpl-storage-object",
            "x-hcpl-unresolved-record"
        ]
    );
}

#[test]
fn registered_names() {
    assert!(REGISTERED_EXTENSIONS.contains(&TRANSITION));
    assert!(REGISTERED_EXTENSIONS.contains(&RETROACTIVE));
    assert!(REGISTERED_EXTENSIONS.contains(&"x-hcpl-release-source"));
    assert_eq!(REGISTERED_EXTENSIONS.len(), 6);
}

#[test]
fn subject_ref_is_an_identity_binding() {
    let reference = extensions::subject_ref("x-hcpl-lane", "lane:vllm-8010");
    assert_eq!(
        reference,
        InputRef::new(
            RefType::from("x-hcpl-lane"),
            "lane:vllm-8010",
            pel::content_hash(b"lane:vllm-8010")
        )
    );
}

#[test]
fn unresolved_record_ref() {
    let id = "cpl:00000001-0000-4000-8000-000000000001";
    let reference = extensions::unresolved_record_ref(id);
    assert_eq!(reference.ref_type.as_str(), "x-hcpl-unresolved-record");
    assert_eq!(reference.hash, pel::content_hash(id.as_bytes()));
}

#[test]
fn transition_omits_absent_sequence() {
    let value = extensions::transition("x-hcpl-lease", LEASE, Some("granted"), None, None);
    let text = String::from_utf8(pel::canonicalize(&value).unwrap()).unwrap();
    assert_eq!(
        text,
        r#"{"from":"granted","subject_id":"lease:7f3a","subject_type":"x-hcpl-lease","to":null}"#
    );
    assert!(value.get("sequence").is_none());
}

#[test]
fn transition_document_and_content() {
    let value = extensions::transition("x-hcpl-lease", LEASE, None, Some("granted"), Some(3));
    let members = [("actor", Value::from("broker"))];
    let doc = extensions::transition_document("x-hcpl-grant", &value, &members).unwrap();
    assert_eq!(
        String::from_utf8(pel::canonicalize(&doc).unwrap()).unwrap(),
        r#"{"actor":"broker","from":null,"operation":"x-hcpl-grant","subject_id":"lease:7f3a","subject_type":"x-hcpl-lease","to":"granted"}"#
    );
    assert!(doc.get("sequence").is_none());
    assert_eq!(
        extensions::transition_content("x-hcpl-grant", &value, &members).unwrap(),
        pel::canonicalize(&doc).unwrap()
    );
}

#[test]
fn transition_document_refuses_to_replace_members() {
    let value = extensions::transition("x-hcpl-lease", LEASE, None, Some("granted"), None);
    for name in ["operation", "subject_type", "subject_id", "from", "to"] {
        let err = extensions::transition_document(
            "x-hcpl-grant",
            &value,
            &[(name, Value::from("other"))],
        )
        .unwrap_err();
        assert!(err.message.contains(name), "{name}");
    }
}

#[test]
fn emitted_transition_verifies_with_its_content() {
    let value = lease_grant();
    let refs = vec![extensions::subject_ref("x-hcpl-lease", LEASE)];
    let record = CPLEmitter::default()
        .emit(grant_request(&value, refs))
        .unwrap();
    let record = record.to_value();
    let found = extensions::transition_of(&record).unwrap();
    assert_eq!(found.get("to").and_then(Value::as_str), Some("granted"));
    let content =
        extensions::transition_content(LifecycleOperation::Grant.as_str(), found, &[]).unwrap();
    let report = validate_record(&record, Trust::None, Some(&content), false);
    assert!(report.valid, "{:?}", report.error_code);
    assert!(report.warnings.is_empty());
}

#[test]
fn emitting_without_the_subject_reference_fails() {
    let err = CPLEmitter::default()
        .emit(grant_request(&lease_grant(), Vec::new()))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidField);
    assert_eq!(err.path, "/extensions/x-hcpl-transition/subject_id");
}

#[test]
fn transition_member_rules() {
    let refs = || vec![extensions::subject_ref("x-hcpl-lease", LEASE)];
    let emit = |edit: &dyn Fn(&mut Map) -> Option<Value>| {
        let mut value = lease_grant();
        edit(value.as_object_mut().unwrap());
        CPLEmitter::default()
            .emit(grant_request(&value, refs()))
            .map(|_| ())
            .map_err(|e| (e.code, e.path))
    };
    let bad = |path: &str| Err((ErrorCode::InvalidField, format!("{TRANS}/{path}")));
    const TRANS: &str = "/extensions/x-hcpl-transition";
    assert_eq!(emit(&|_| None), Ok(()));
    // An integral float is an integer; zero and fractions are not.
    assert_eq!(emit(&|m| m.insert("sequence", Value::Float(2.0))), Ok(()));
    assert_eq!(
        emit(&|m| m.insert("sequence", Value::Int(0))),
        bad("sequence")
    );
    assert_eq!(
        emit(&|m| m.insert("sequence", Value::Float(1.5))),
        bad("sequence")
    );
    assert_eq!(emit(&|m| m.insert("from", Value::from(""))), bad("from"));
    assert_eq!(emit(&|m| m.insert("to", Value::Int(1))), bad("to"));
    assert_eq!(
        emit(&|m| m.insert("subject_type", Value::from("robot"))),
        bad("subject_type")
    );
    assert_eq!(
        emit(&|m| m.insert("subject_id", Value::from(""))),
        bad("subject_id")
    );
    assert_eq!(
        emit(&|m| m.insert("extra", Value::Null)),
        Err((ErrorCode::UnknownField, format!("{TRANS}/extra")))
    );
}

#[test]
fn transition_of_absent_or_malformed() {
    let mut ext = Map::new();
    ext.insert("x-acme-a", Value::Int(1));
    let mut record = Map::new();
    record.insert("extensions", Value::Object(ext));
    assert!(extensions::transition_of(&Value::Object(record)).is_none());

    let mut ext = Map::new();
    ext.insert(TRANSITION, Value::Array(Vec::new()));
    let mut record = Map::new();
    record.insert("extensions", Value::Object(ext));
    assert!(extensions::transition_of(&Value::Object(record)).is_none());
    assert!(extensions::transition_of(&Value::Array(Vec::new())).is_none());
}

#[test]
fn old_style_private_extension_values_still_validate() {
    let mut request = EmitRequest::new("orchestrator", "svc", "x-acme-grant", "{}");
    request.input_refs = vec![InputRef::for_content(
        RefType::from("x-acme-lease"),
        LEASE,
        LEASE.as_bytes(),
    )];
    let record = CPLEmitter::default().emit(request).unwrap().to_value();
    assert!(validate_record(&record, Trust::None, None, false).valid);
}

fn plain(operation: &str, producer: &str) -> EmitRequest<'static> {
    EmitRequest::new("agent", producer, operation, operation)
}

#[test]
fn relation_vocabulary_and_names() {
    let values: Vec<&str> = Relation::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(values, ["derived_from", "triggered_by", "supersedes"]);
    assert!(REGISTERED_EXTENSIONS.contains(&RELATIONS));
    assert!(REGISTERED_EXTENSIONS.contains(&ITERATION));
}

#[test]
fn parents_distinguish_consumed_trigger_and_superseded() {
    let mut emitter = CPLEmitter::default();
    let plan = emitter.emit(plain("plan", "planner")).unwrap();
    let mut request = plain("generate", "worker");
    request.parent_records = std::slice::from_ref(&plan);
    let mut ext = Map::new();
    ext.insert(ITERATION, extensions::iteration("loop", 1));
    request.extensions = Some(ext);
    let first = emitter.emit(request).unwrap();
    let mut request = plain("review", "reviewer");
    request.parent_records = std::slice::from_ref(&first);
    let review = emitter.emit(request).unwrap();

    let all = [plan.clone(), first.clone(), review.clone()];
    let mut request = plain("generate", "worker");
    request.parent_records = &all;
    let mut ext = Map::new();
    ext.insert(ITERATION, extensions::iteration("loop", 2));
    ext.insert(
        RELATIONS,
        extensions::relations(&[
            (&first.record_id, Relation::Supersedes.as_str()),
            (&review.record_id, "triggered_by"),
        ])
        .unwrap(),
    );
    request.extensions = Some(ext);
    let second = emitter.emit(request).unwrap().to_value();
    assert_eq!(
        extensions::parents(&second),
        vec![
            (plan.record_id.clone(), "derived_from".to_owned()),
            (first.record_id.clone(), "supersedes".to_owned()),
            (review.record_id.clone(), "triggered_by".to_owned()),
        ]
    );
    let iter = extensions::iteration_of(&second).unwrap();
    assert_eq!(iter.get("iteration").and_then(Value::as_i64), Some(2));
    assert!(validate_record(&second, Trust::None, None, false).valid);
}

#[test]
fn parents_ignore_non_record_inputs() {
    let text = format!(
        r#"{{"input_refs":[{{"ref_type":"user_input","ref_id":"u","hash":"{h}"}},{{"ref_type":"cpl_record","ref_id":"cpl:x","hash":"{h}"}}],"extensions":{{"x-hcpl-relations":{{"cpl:x":7}}}}}}"#,
        h = pel::content_hash(b"")
    );
    let record = pel::parse_strict(text.as_bytes()).unwrap();
    assert_eq!(
        extensions::parents(&record),
        vec![("cpl:x".to_owned(), String::new())]
    );
    let none = pel::parse_strict(br#"{"input_refs":null}"#).unwrap();
    assert!(extensions::parents(&none).is_empty());
    assert!(extensions::iteration_of(&none).is_none());
}

#[test]
fn relations_builder_refuses_empty() {
    let err = extensions::relations(&[]).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

#[test]
fn relation_to_a_non_parent_is_refused_on_emit() {
    let mut request = plain("generate", "worker");
    let mut ext = Map::new();
    ext.insert(
        RELATIONS,
        extensions::relations(&[("cpl:nope", "supersedes")]).unwrap(),
    );
    request.extensions = Some(ext);
    let err = CPLEmitter::default().emit(request).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidField);
    assert_eq!(err.path, "/extensions/x-hcpl-relations/cpl:nope");
}

#[test]
fn iteration_member_rules() {
    let emit = |value: Value| {
        let mut request = plain("generate", "worker");
        let mut ext = Map::new();
        ext.insert(ITERATION, value);
        request.extensions = Some(ext);
        CPLEmitter::default()
            .emit(request)
            .map(|_| ())
            .map_err(|e| (e.code, e.path))
    };
    let at = |p: &str| format!("/extensions/x-hcpl-iteration/{p}");
    assert_eq!(emit(extensions::iteration("loop", 1)), Ok(()));
    let mut v = extensions::iteration("loop", 1);
    v.as_object_mut()
        .unwrap()
        .insert("iteration", Value::Float(2.0));
    assert_eq!(emit(v), Ok(()));
    assert_eq!(
        emit(extensions::iteration("loop", 0)),
        Err((ErrorCode::InvalidField, at("iteration")))
    );
    assert_eq!(
        emit(extensions::iteration("", 1)),
        Err((ErrorCode::InvalidField, at("loop_id")))
    );
    let mut v = extensions::iteration("loop", 1);
    v.as_object_mut().unwrap().insert("extra", Value::Null);
    assert_eq!(emit(v), Err((ErrorCode::UnknownField, at("extra"))));
    let mut v = Map::new();
    v.insert("loop_id", Value::from("loop"));
    assert_eq!(
        emit(Value::Object(v)),
        Err((ErrorCode::MissingField, at("iteration")))
    );
}

fn chained_only() -> Map {
    let mut ext = Map::new();
    ext.insert(
        PROFILE,
        extensions::profile(Some(SigningProfile::ChainedOnly.as_str()), None, None).unwrap(),
    );
    ext
}

#[test]
fn profile_builder_and_accessors() {
    let value = extensions::profile(
        Some(SigningProfile::ChainedOnly.as_str()),
        Some(ContentProfile::DigestOnly.as_str()),
        Some("policy"),
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(pel::canonicalize(&value).unwrap()).unwrap(),
        r#"{"content":"digest-only","content_reason":"policy","signing":"chained-only"}"#
    );
    let mut ext = Map::new();
    ext.insert(PROFILE, value.clone());
    let mut record = Map::new();
    record.insert("extensions", Value::Object(ext));
    let record = Value::Object(record);
    assert_eq!(extensions::profile_of(&record), Some(&value));
    assert!(extensions::content_withheld(&record));
    assert!(!extensions::content_withheld(&Value::Object(Map::new())));
    assert_eq!(
        extensions::profile(None, None, None).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(SigningProfile::ALL.len(), 2);
    assert_eq!(ContentProfile::ALL.len(), 2);
    assert!(REGISTERED_EXTENSIONS.contains(&PROFILE));
}

#[test]
fn chained_only_record_verifies_unsigned() {
    let mut request = plain("x-hcpl-grant", "lease-broker");
    request.extensions = Some(chained_only());
    let record = CPLEmitter::default().emit(request).unwrap().to_value();
    let report = validate_record(&record, Trust::None, None, false);
    assert!(report.valid && !report.signed);
    let refused = validate_record(&record, Trust::None, None, true);
    assert_eq!(refused.error_code, Some(ErrorCode::ProfileNotAccepted));
    assert_eq!(
        refused.error_path.as_deref(),
        Some("/extensions/x-hcpl-profile/signing")
    );
}

struct NeverSigner;

impl RecordSigner for NeverSigner {
    fn signature_for(&self, _record: &Map) -> Result<Map, PelError> {
        panic!("must not be called")
    }
}

#[test]
fn emitter_refuses_to_sign_a_chained_only_record() {
    let mut request = plain("generate", "t");
    request.extensions = Some(chained_only());
    request.signer = Some(&NeverSigner);
    let err = CPLEmitter::default().emit(request).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidField);
    assert_eq!(err.path, "/extensions/x-hcpl-profile/signing");
}

fn chained_bundle() -> Value {
    let mut emitter = CPLEmitter::default();
    let mut request = plain("generate", "t");
    request.extensions = Some(chained_only());
    let root = emitter.emit(request).unwrap();
    let mut request = plain("compose", "t");
    request.parent_records = std::slice::from_ref(&root);
    request.extensions = Some(chained_only());
    let tip = emitter.emit(request).unwrap();
    let mut store = MemoryRecordStore::new();
    store.put(&root.to_value()).unwrap();
    store.put(&tip.to_value()).unwrap();
    let subject = tip.to_value().as_object().unwrap().clone();
    collect(&subject, &store, "tip.txt", None).unwrap()
}

#[test]
fn default_verifier_refuses_by_name() {
    let report = verify_bundle_value(
        &chained_bundle(),
        Trust::None,
        None,
        &hornet_cpl::Limits::default(),
    );
    assert_eq!(report.error_code, Some(ErrorCode::ProfileNotAccepted));
    assert_eq!(
        report.error_path.as_deref(),
        Some("/records/0/extensions/x-hcpl-profile/signing")
    );
}

#[test]
fn accepting_verifier_reports_unsigned_records() {
    let accepted = AcceptedProfiles::from_names(&["chained-only"]).unwrap();
    let report = verify_bundle_value_with(
        &chained_bundle(),
        Trust::None,
        None,
        &hornet_cpl::Limits::default(),
        &accepted,
    );
    assert!(report.valid, "{:?}", report.error_code);
    assert!(report.records.iter().all(|e| !e.result.signed));
}

#[test]
fn unknown_accepted_profile_is_a_caller_error() {
    assert!(AcceptedProfiles::from_names(&["unsigned"]).is_err());
    assert!(AcceptedProfiles::from_names(&["signed"]).is_ok());
}
