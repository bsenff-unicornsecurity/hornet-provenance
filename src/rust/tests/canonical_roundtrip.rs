//! Canonical output is always accepted input (PEL 2.2 rule 4, 2.3, 2.4).
//!
//! JCS writes every double of magnitude above 2^53-1 and below 1e21 as an
//! integer literal, and rule 4 rejects such a literal. So rule 4 applies to
//! the parsed value: `1e16` or `9007199254740992.0` is `integer_out_of_range`
//! at parse time, at the value level and in the canonicalizer, and no SDK can
//! emit a record whose own JCS bytes fail verification (PEL 2.3).

use hornet_cpl::emitter::{CPLEmitter, EmitRequest};
use hornet_cpl::pel::{canonicalize, check_value, parse_strict, MaxDepth};
use hornet_cpl::types::ExecutionEnvironment;
use hornet_cpl::validator::{validate_record, validate_record_bytes, Trust};
use hornet_cpl::{CPLRecordError, ErrorCode, Map, Value};

/// Integral doubles whose canonical form is an out-of-range integer literal.
const OUT_OF_RANGE: &[&str] = &[
    "[9007199254740992.0,1e16]",
    "{\"n\":1e16}",
    "[-1e20]",
    "[1.5e16]",
    "[9.999999999999999e20]",
    "[9007199254740991.5]",
];

/// Accepted documents at the edges of the range.
const IN_RANGE: &[&str] = &[
    "[9007199254740991.0]",
    "[-9007199254740991e0]",
    "[1e21]",
    "[4503599627370495.5]",
    "[0.5]",
];

fn emit(n: Value) -> Result<Value, CPLRecordError> {
    let mut provider_specific = Map::new();
    provider_specific.insert("n", n);
    let mut parameters = Map::new();
    parameters.insert("provider_specific", Value::Object(provider_specific));
    let mut request = EmitRequest::new("local_llm", "m", "generate", b"out".to_vec());
    request.parameters = Some(parameters);
    CPLEmitter::new(ExecutionEnvironment::Local)
        .emit(request)
        .map(|record| record.to_value())
}

#[test]
fn canonical_output_reparses() {
    for text in IN_RANGE {
        let canonical = canonicalize(&parse_strict(text).unwrap()).unwrap();
        assert_eq!(
            canonicalize(&parse_strict(&canonical).unwrap()).unwrap(),
            canonical
        );
    }
}

#[test]
fn integral_double_out_of_range_is_rejected() {
    for text in OUT_OF_RANGE {
        let err = parse_strict(text).unwrap_err();
        assert_eq!(err.code, ErrorCode::IntegerOutOfRange, "{text}");
    }
}

#[test]
fn value_level_rules_match_text() {
    for value in [1e16, -1e20, 9007199254740992.0, 9.999999999999999e20] {
        let mut map = Map::new();
        map.insert("n", Value::Float(value));
        let value = Value::Object(map);
        assert_eq!(
            check_value(&value, MaxDepth::DEFAULT),
            Some(ErrorCode::IntegerOutOfRange)
        );
        assert_eq!(
            canonicalize(&value).unwrap_err().code,
            ErrorCode::IntegerOutOfRange
        );
    }
}

#[test]
fn emitted_record_verifies_from_its_jcs() {
    let record = emit(Value::Float(9007199254740991.0)).unwrap();
    let report = validate_record_bytes(&canonicalize(&record).unwrap(), Trust::None, None, false);
    assert!(report.valid, "{}", report.to_canonical_json());
}

#[test]
fn emitter_refuses_integral_double_out_of_range() {
    let err = emit(Value::Float(1e16)).unwrap_err();
    assert_eq!(err.code, ErrorCode::IntegerOutOfRange);
}

#[test]
fn value_and_text_validation_agree() {
    let mut record = emit(Value::Int(1)).unwrap();
    let text = String::from_utf8(canonicalize(&record).unwrap())
        .unwrap()
        .replace("{\"n\":1}", "{\"n\":1e16}");
    let Value::Object(map) = &mut record else {
        unreachable!()
    };
    let mut transformation = map.get("transformation").unwrap().clone();
    if let Value::Object(t) = &mut transformation {
        let mut parameters = t.get("parameters").unwrap().clone();
        if let Value::Object(p) = &mut parameters {
            let mut provider_specific = Map::new();
            provider_specific.insert("n", Value::Float(1e16));
            p.insert("provider_specific", Value::Object(provider_specific));
        }
        t.insert("parameters", parameters);
    }
    map.insert("transformation", transformation);
    let by_value = validate_record(&record, Trust::None, None, false);
    assert_eq!(by_value.error_code, Some(ErrorCode::IntegerOutOfRange));
    let by_text = validate_record_bytes(text.as_bytes(), Trust::None, None, false);
    assert_eq!(by_value.to_canonical_json(), by_text.to_canonical_json());
}
