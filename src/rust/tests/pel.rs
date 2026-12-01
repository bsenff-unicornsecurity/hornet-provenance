//! PEL 2 and 3: strict parsing, canonicalization (PEL 2.4 worked examples,
//! RFC 8785 number cases), the error-code ranks, and hashing.

mod common;

use hornet_cpl::pel::{
    self, canonicalize, check_value, content_hash, hash_bytes, number_to_string, parameters_hash,
    parse_strict, parse_strict_with_depth, prompt_hash, record_hash, MaxDepth, EMPTY_HASH,
    MAX_NESTING_DEPTH,
};
use hornet_cpl::{ErrorCode, Map, Value};

fn canon(text: &str) -> String {
    let value = parse_strict(text).unwrap_or_else(|e| panic!("{text}: {e}"));
    String::from_utf8(canonicalize(&value).expect("canonicalize")).expect("utf-8")
}

fn canon_hex(text: &str) -> String {
    pel::hex(&canonicalize(&parse_strict(text).expect("parse")).expect("canonicalize"))
}

fn code(text: impl AsRef<[u8]>) -> ErrorCode {
    let err = parse_strict(text).expect_err("must be rejected");
    assert_eq!(err.path.as_deref(), Some(""), "parse errors have path \"\"");
    err.code
}

fn nest(depth: usize, inner: &str) -> String {
    format!("{}{}{}", "[".repeat(depth), inner, "]".repeat(depth))
}

// ---------------------------------------------------------------------------
// PEL 2.4 worked examples
// ---------------------------------------------------------------------------

#[test]
fn e1_numbers() {
    assert_eq!(
        canon("[1.0,1e21,1e15,1e-7,0.000001,-0.0,5e-324,0.30000000000000004,123.456,2e-3,4.5,-1.5e300]"),
        "[1,1e+21,1000000000000000,1e-7,0.000001,0,5e-324,0.30000000000000004,123.456,0.002,4.5,-1.5e+300]"
    );
}

#[test]
fn e2_member_order_by_utf16_code_units() {
    assert_eq!(
        canon_hex(r#"{"€":1,"\r":2,"ö":3,"😀":4,"\ufb33":5,"a":{"z":null,"b":[true,false]}}"#),
        "7b225c72223a322c2261223a7b2262223a5b747275652c66616c73655d2c227a223a6e756c6c7d2c22c3b6223a332c22e282ac223a312c22f09f9880223a342c22efacb3223a357d"
    );
}

#[test]
fn e3_string_escapes() {
    assert_eq!(
        canon_hex(r#""\u000f\n\t\"\\\u2028/""#),
        "225c75303030665c6e5c745c225c5ce280a82f22"
    );
}

#[test]
fn e4_booleans_are_not_numbers() {
    assert_eq!(canon(r#"{"a":true,"b":1}"#), r#"{"a":true,"b":1}"#);
}

#[test]
fn e5_utf8_output() {
    assert_eq!(canon_hex(r#"{"k":"é"}"#), "7b226b223a22c3a9227d");
}

#[test]
fn e6_largest_accepted_integer() {
    assert_eq!(
        canon(r#"{"x":9007199254740991}"#),
        r#"{"x":9007199254740991}"#
    );
    assert_eq!(
        canon(r#"{"x":-9007199254740991}"#),
        r#"{"x":-9007199254740991}"#
    );
}

#[test]
fn pel_2_4_rejections() {
    for text in [r#"{"x":NaN}"#, r#"{"x":Infinity}"#, r#"{"x":-Infinity}"#] {
        assert_eq!(code(text), ErrorCode::NumberNotFinite, "{text}");
    }
    for text in [r#"{"x":9007199254740992}"#, r#"{"x":-9007199254740992}"#] {
        assert_eq!(code(text), ErrorCode::IntegerOutOfRange, "{text}");
    }
    assert_eq!(code(r#"{"x":"\ud800"}"#), ErrorCode::LoneSurrogate);
    assert_eq!(code(r#"{"x":1,"x":2}"#), ErrorCode::DuplicateKey);
}

// ---------------------------------------------------------------------------
// Parse rules and ranks (PEL 2.2 / 2.5)
// ---------------------------------------------------------------------------

#[test]
fn invalid_json_cases() {
    let cases: [&[u8]; 22] = [
        b"",
        b"   ",
        b"\xef\xbb\xbf[]",
        b"\xff",
        b"\xc0\xaf",
        b"\xed\xa0\x80",
        b"[1,]",
        b"{\"a\":1,}",
        b"[1] [2]",
        b"01",
        b"-",
        b"1.",
        b".5",
        b"1e",
        b"+1",
        b"'a'",
        b"\"\x01\"",
        b"\"\\x\"",
        b"\"\\u12g4\"",
        b"[1}",
        b"\x0c1",
        b"tru",
    ];
    for text in cases {
        assert_eq!(
            code(text),
            ErrorCode::InvalidJson,
            "{:?}",
            String::from_utf8_lossy(text)
        );
    }
    // Only space, tab, line feed and carriage return are JSON whitespace.
    assert_eq!(code("1\u{a0}"), ErrorCode::InvalidJson);
    assert_eq!(code("\u{2028}[1]"), ErrorCode::InvalidJson);
    assert_eq!(code("-NaN"), ErrorCode::InvalidJson);
    assert_eq!(code("[Infinityx]"), ErrorCode::InvalidJson);
}

#[test]
fn rank_order() {
    // invalid_json beats everything, including depth.
    assert_eq!(
        code(nest(300, "")[..299].to_string() + "1"),
        ErrorCode::InvalidJson
    );
    assert_eq!(code(format!("{} x", nest(257, ""))), ErrorCode::InvalidJson);
    // A raw control character in a string is not RFC 8259 JSON text, so a
    // deep document containing one is invalid_json, not limit_exceeded (the
    // Python reference reports limit_exceeded here; see README).
    assert_eq!(code(nest(257, "\"\u{1}\"")), ErrorCode::InvalidJson);
    assert_eq!(code(nest(257, "\"\t\"")), ErrorCode::InvalidJson);
    // limit_exceeded ranks before rules 2 to 5 (NaN tokens count as rule-1-valid).
    assert_eq!(code(nest(257, "NaN")), ErrorCode::LimitExceeded);
    assert_eq!(
        code(format!("[{{\"a\":1,\"a\":2}},{}]", nest(256, ""))),
        ErrorCode::LimitExceeded
    );
    // duplicate_key before number_not_finite, before integer_out_of_range,
    // before lone_surrogate, whatever the text position.
    assert_eq!(code(r#"[NaN,{"a":1,"a":2}]"#), ErrorCode::DuplicateKey);
    assert_eq!(
        code(r#"[9007199254740992,NaN]"#),
        ErrorCode::NumberNotFinite
    );
    assert_eq!(code(r#"["\udc00",1e999]"#), ErrorCode::NumberNotFinite);
    assert_eq!(
        code(r#"["\udc00",-9007199254740992]"#),
        ErrorCode::IntegerOutOfRange
    );
    assert_eq!(code(r#"{"\ud800":1,"\ud800":2}"#), ErrorCode::DuplicateKey);
}

#[test]
fn duplicate_keys_compare_after_unescaping() {
    assert_eq!(code(r#"{"a":1,"\u0061":2}"#), ErrorCode::DuplicateKey);
    assert_eq!(
        code(r#"{"😀":1,"\ud83d\ude00":2}"#),
        ErrorCode::DuplicateKey
    );
    // Different lone surrogates are different names.
    assert_eq!(code(r#"{"\ud800":1,"\ud801":2}"#), ErrorCode::LoneSurrogate);
    assert_eq!(code(r#"{"\ud800":1,"\ufffd":2}"#), ErrorCode::LoneSurrogate);
    // Same name in different objects is fine.
    assert_eq!(canon(r#"[{"a":1},{"a":2}]"#), r#"[{"a":1},{"a":2}]"#);
}

#[test]
fn surrogates() {
    assert_eq!(canon(r#""\ud83d\ude00""#), "\"😀\"");
    assert_eq!(code(r#""\ude00\ud83d""#), ErrorCode::LoneSurrogate);
    assert_eq!(code(r#""\ud83d""#), ErrorCode::LoneSurrogate);
    assert_eq!(code(r#""\ud83dx""#), ErrorCode::LoneSurrogate);
    assert_eq!(code(r#""\ud800\ud800\udc00""#), ErrorCode::LoneSurrogate);
    assert_eq!(canon(r#""\uD83D\uDE00""#), "\"😀\"");
}

#[test]
fn numbers_parse_rules() {
    assert_eq!(code("1e400"), ErrorCode::NumberNotFinite);
    assert_eq!(code("-1e400"), ErrorCode::NumberNotFinite);
    assert_eq!(canon("1e-400"), "0");
    assert_eq!(canon("-0"), "0");
    assert_eq!(parse_strict("-0").unwrap(), Value::Int(0));
    assert_eq!(parse_strict("1.0").unwrap(), Value::Float(1.0));
    assert_eq!(parse_strict("10").unwrap(), Value::Int(10));
    assert_eq!(parse_strict("1E2").unwrap(), Value::Float(100.0));
    // 17+ digit integer literals are out of range without being evaluated.
    assert_eq!(code("12345678901234567"), ErrorCode::IntegerOutOfRange);
    assert_eq!(
        code(format!("1{}", "0".repeat(5000))),
        ErrorCode::IntegerOutOfRange
    );
    assert_eq!(code("-00"), ErrorCode::InvalidJson);
    // Exponent and fraction forms are doubles; one that JCS writes as an
    // integer literal outside +/-(2^53-1) is out of range too (rule 4).
    assert_eq!(canon("1e21"), "1e+21");
    assert_eq!(canon("9007199254740991.0"), "9007199254740991");
    assert_eq!(code("9007199254740993.0"), ErrorCode::IntegerOutOfRange);
    assert_eq!(code("1e16"), ErrorCode::IntegerOutOfRange);
    assert_eq!(code("-9.999999999999999e20"), ErrorCode::IntegerOutOfRange);
    assert_eq!(canon(&format!("0.{}1", "0".repeat(400))), "0");
}

#[test]
fn depth_rule() {
    assert!(parse_strict(nest(256, "0")).is_ok());
    assert!(parse_strict(nest(256, "")).is_ok());
    assert_eq!(code(nest(257, "0")), ErrorCode::LimitExceeded);
    assert_eq!(code(nest(257, "")), ErrorCode::LimitExceeded);
    let objects = |n: usize| format!("{}1{}", "{\"a\":".repeat(n), "}".repeat(n));
    assert!(parse_strict(objects(256)).is_ok());
    assert_eq!(code(objects(257)), ErrorCode::LimitExceeded);
    // Very deep input neither overflows the stack nor builds a deep value.
    assert_eq!(code(nest(1_000_000, "")), ErrorCode::LimitExceeded);
    assert_eq!(code("[".repeat(1_000_000)), ErrorCode::InvalidJson);
    // A lowered limit.
    let two = MaxDepth::new(2).unwrap();
    assert!(parse_strict_with_depth("[[1]]", two).is_ok());
    assert_eq!(
        parse_strict_with_depth("[[[1]]]", two).unwrap_err().code,
        ErrorCode::LimitExceeded
    );
    assert!(MaxDepth::new(0).is_none());
    assert!(MaxDepth::new(257).is_none());
    assert_eq!(MaxDepth::DEFAULT.get(), MAX_NESTING_DEPTH);
}

#[test]
fn member_order_is_preserved_by_the_parser() {
    let value = parse_strict(r#"{"b":1,"a":2,"c":{"z":1,"y":2}}"#).unwrap();
    let keys: Vec<&String> = value.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["b", "a", "c"]);
}

// ---------------------------------------------------------------------------
// Canonicalizing values directly
// ---------------------------------------------------------------------------

#[test]
fn canonicalizer_rejects_what_the_parser_rejects() {
    let mut deep = Value::Int(0);
    for _ in 0..257 {
        deep = Value::Array(vec![deep]);
    }
    assert_eq!(
        canonicalize(&deep).unwrap_err().code,
        ErrorCode::LimitExceeded
    );
    if let Value::Array(mut inner) = deep {
        let ok = inner.pop().unwrap();
        assert!(canonicalize(&ok).is_ok());
    }
    assert_eq!(
        canonicalize(&Value::Float(f64::NAN)).unwrap_err().code,
        ErrorCode::NumberNotFinite
    );
    assert_eq!(
        canonicalize(&Value::Float(f64::INFINITY)).unwrap_err().code,
        ErrorCode::NumberNotFinite
    );
    assert_eq!(
        canonicalize(&Value::Int(9_007_199_254_740_992))
            .unwrap_err()
            .code,
        ErrorCode::IntegerOutOfRange
    );
    assert_eq!(
        canonicalize(&Value::Int(i64::MIN)).unwrap_err().code,
        ErrorCode::IntegerOutOfRange
    );
    // Rank: depth before numbers.
    let mut mixed = Value::Array(vec![Value::Float(f64::NAN)]);
    for _ in 0..300 {
        mixed = Value::Array(vec![mixed]);
    }
    assert_eq!(
        check_value(&mixed, MaxDepth::DEFAULT),
        Some(ErrorCode::LimitExceeded)
    );
    assert_eq!(
        check_value(
            &Value::Array(vec![Value::Int(i64::MAX), Value::Float(f64::NAN)]),
            MaxDepth::DEFAULT
        ),
        Some(ErrorCode::NumberNotFinite)
    );
}

#[test]
fn control_characters_and_escapes() {
    let all: String = (0u8..0x20).map(char::from).collect();
    let out = canonicalize(&Value::String(all)).unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "\"\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007\\b\\t\\n\\u000b\\f\\r\\u000e\\u000f\\u0010\\u0011\\u0012\\u0013\\u0014\\u0015\\u0016\\u0017\\u0018\\u0019\\u001a\\u001b\\u001c\\u001d\\u001e\\u001f\""
    );
    assert_eq!(
        canon(r#""\u007f\u0080\u2029\/""#),
        "\"\u{7f}\u{80}\u{2029}/\""
    );
}

// ---------------------------------------------------------------------------
// RFC 8785 numbers (Appendix B) and the ECMAScript layout
// ---------------------------------------------------------------------------

#[test]
fn rfc8785_appendix_b_numbers() {
    let cases: [(u64, &str); 24] = [
        (0x0000000000000000, "0"),
        (0x8000000000000000, "0"),
        (0x0000000000000001, "5e-324"),
        (0x8000000000000001, "-5e-324"),
        (0x7fefffffffffffff, "1.7976931348623157e+308"),
        (0xffefffffffffffff, "-1.7976931348623157e+308"),
        (0x4340000000000000, "9007199254740992"),
        (0xc340000000000000, "-9007199254740992"),
        (0x4430000000000000, "295147905179352830000"),
        (0x44b52d02c7e14af5, "9.999999999999997e+22"),
        (0x44b52d02c7e14af6, "1e+23"),
        (0x44b52d02c7e14af7, "1.0000000000000001e+23"),
        (0x444b1ae4d6e2ef4e, "999999999999999700000"),
        (0x444b1ae4d6e2ef4f, "999999999999999900000"),
        (0x444b1ae4d6e2ef50, "1e+21"),
        (0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"),
        (0x3eb0c6f7a0b5ed8d, "0.000001"),
        (0x41b3de4355555553, "333333333.3333332"),
        (0x41b3de4355555554, "333333333.33333325"),
        (0x41b3de4355555555, "333333333.3333333"),
        (0x41b3de4355555556, "333333333.3333334"),
        (0x41b3de4355555557, "333333333.33333343"),
        (0xbecbf647612f3696, "-0.0000033333333333333333"),
        (0x43143ff3c1cb0959, "1424953923781206.2"),
    ];
    for (bits, expected) in cases {
        let value = f64::from_bits(bits);
        assert_eq!(number_to_string(value), expected, "{bits:#018x}");
        // canonicalize refuses what JCS writes as an integer literal outside
        // +/-(2^53-1) (PEL 2.2 rule 4); number_to_string still formats it.
        let canonical = canonicalize(&Value::Float(value));
        if pel::is_unsafe_integral_float(value) {
            assert_eq!(
                canonical.unwrap_err().code,
                ErrorCode::IntegerOutOfRange,
                "{bits:#018x}"
            );
        } else {
            assert_eq!(canonical.unwrap(), expected.as_bytes(), "{bits:#018x}");
        }
    }
    assert_eq!(number_to_string(f64::NAN), "NaN");
    assert_eq!(number_to_string(f64::NEG_INFINITY), "-Infinity");
}

#[test]
fn ecmascript_layout_boundaries() {
    for (value, expected) in [
        (1e20, "100000000000000000000"),
        (1e21, "1e+21"),
        (1.5e21, "1.5e+21"),
        (123456789012345680000.0, "123456789012345680000"),
        (1e-6, "0.000001"),
        (1.5e-6, "0.0000015"),
        (1e-7, "1e-7"),
        (1.5e-7, "1.5e-7"),
        (0.1, "0.1"),
        (-0.5, "-0.5"),
        (100.0, "100"),
        (12.5, "12.5"),
        (f64::MIN_POSITIVE, "2.2250738585072014e-308"),
    ] {
        assert_eq!(number_to_string(value), expected);
    }
}

// ---------------------------------------------------------------------------
// Hashing (PEL 3)
// ---------------------------------------------------------------------------

#[test]
fn hash_values() {
    assert_eq!(hash_bytes(b""), EMPTY_HASH);
    assert_eq!(content_hash(""), EMPTY_HASH);
    assert_eq!(
        content_hash("Release 0.2 binds every input by hash."),
        "sha256:81257cfded38b375d5ed057ff0aacf47b2ff991751eae65b128d62cc6e381d55"
    );
    assert_eq!(
        content_hash(b"Summarize the release notes."),
        "sha256:75f0c25f4b15c766fb42220b45d3208ee62b0a3938c86daa05bdb3ab890d961a"
    );
    assert_eq!(
        content_hash(br#"{"results":[]}"#),
        "sha256:5021e624e752b001ce3e3846e8f158ed4aeb93a4c9a72fdb35a0c5b14a0eea84"
    );
}

fn object(text: &str) -> Map {
    parse_strict(text).unwrap().as_object().unwrap().clone()
}

#[test]
fn parameters_hash_examples() {
    assert_eq!(parameters_hash(None).unwrap(), EMPTY_HASH);
    assert_eq!(
        parameters_hash(Some(&Map::new())).unwrap(),
        "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    );
    assert_eq!(
        parameters_hash(Some(&object(r#"{"temperature":1.0,"max_tokens":256}"#))).unwrap(),
        "sha256:296d422e1cf1acee027d1f0dc3c72e0eb85c822137673a6ef75e401653f7f814"
    );
    assert_eq!(
        parameters_hash(Some(&object(r#"{"temperature":0.7,"max_tokens":256}"#))).unwrap(),
        "sha256:4efc543d232404524c3a985c097b25b4601811b0f824244122e678f12c34580f"
    );
}

#[test]
fn record_hash_removes_exactly_two_members() {
    let base = object(r#"{"a":1,"integrity":{"content_hash":"x"}}"#);
    let with =
        object(r#"{"integrity":{"signature":{"v":1},"content_hash":"x","record_hash":"y"},"a":1}"#);
    assert_eq!(record_hash(&base).unwrap(), record_hash(&with).unwrap());
    // Deleted, not set to null; integrity stays even when empty.
    let empty = object(r#"{"integrity":{"record_hash":"y"}}"#);
    assert_eq!(
        record_hash(&empty).unwrap(),
        hash_bytes(br#"{"integrity":{}}"#)
    );
    let null_sig = object(r#"{"integrity":{"signature":null}}"#);
    assert_eq!(
        record_hash(&null_sig).unwrap(),
        hash_bytes(br#"{"integrity":{}}"#)
    );
    // Other members are covered.
    let other = object(r#"{"a":2,"integrity":{"content_hash":"x"}}"#);
    assert_ne!(record_hash(&base).unwrap(), record_hash(&other).unwrap());
    // A non-object integrity cannot be hashed.
    let bad = object(r#"{"integrity":[]}"#);
    let err = record_hash(&bad).unwrap_err();
    assert_eq!(
        (err.code, err.path.as_deref()),
        (ErrorCode::InvalidField, Some("/integrity"))
    );
    // No integrity: the record is hashed as is.
    assert_eq!(
        record_hash(&object(r#"{"a":1}"#)).unwrap(),
        hash_bytes(br#"{"a":1}"#)
    );
}

#[test]
fn prompt_hash_modes() {
    assert_eq!(prompt_hash("", None).unwrap(), EMPTY_HASH);
    assert_eq!(
        prompt_hash("Summarize the release notes.", None).unwrap(),
        content_hash("Summarize the release notes.")
    );
    // Values computed with the Python reference SDK (hmac module).
    let key: Vec<u8> = (0u8..32).collect();
    let keyed = prompt_hash("Summarize the release notes.", Some(&key)).unwrap();
    assert_eq!(
        keyed,
        "hmac-sha256:5a348827e4046db58525bc34822eac292f04925621693c14974761d6c80fe0f0"
    );
    assert_eq!(
        prompt_hash("", Some(&key)).unwrap(),
        "hmac-sha256:d38b42096d80f45f826b44a9d5607de72496a415d3f4a1a8c88e3bb9da8dc1cb"
    );
    assert_eq!(
        prompt_hash("x", Some(&key[..31])).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
}

#[test]
fn key_id_example() {
    let pk: [u8; 32] = common::unhex(common::RFC8032[0].1).try_into().unwrap();
    let id = pel::key_id(&pk);
    assert_eq!(id, "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk");
    assert_eq!(id.len(), 51);
}
