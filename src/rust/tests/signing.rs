//! PEL 4 and 5.2 steps 6-13: base64url, point checks, RFC 8032 vectors, the
//! CPL Examples A/B and the PEL 4.5 signature, forgeries, and the
//! verification steps.

mod common;

use common::{unhex, vector, EXAMPLE_KEY_FILE, RFC8032};
use ed25519_dalek::Verifier as _;
use hornet_cpl::pel::{self, canonicalize, parse_strict};
use hornet_cpl::signing::{
    b64url_decode, b64url_encode, cofactorless_equation_holds, derive_public_key,
    is_canonical_point, is_small_order, is_valid_timestamp, key_id_for, sign_ed25519, sign_record,
    signing_input, utc_now_timestamp, verify_ed25519, verify_signature, B64Error,
    VerificationResult, ED25519_L, SMALL_ORDER_ENCODINGS,
};
use hornet_cpl::trust::{load_key_file, PinnedKey, TrustStore};
use hornet_cpl::{ErrorCode, Map, Value};

const TEST1_KEY_ID: &str = "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk";
const EXAMPLE_A_VALUE: &str =
    "zN1N1TfqX3LWscSncfjteMYmGyMi27nC3H-9VvgsybTahy7CGJNveHSi2I3QmBD8xUjoyo9sUrrPhJcqL8AjDA";
const EXAMPLE_B_VALUE: &str =
    "6bh9tq0TyzYEHkaQ2diU-8s5KqH1UfI4aXZeLN59fDGk79Eo-KtQYJ_6Ow0plnDZdQjF8GN15YC3jQUo83_VAw";

fn seed(n: usize) -> String {
    b64url_encode(&unhex(RFC8032[n].0))
}

/// CPL 3.8 Example A or B exactly as printed (from the record vectors).
fn example(which: &str) -> Map {
    let v = vector(
        "record",
        "positive",
        &format!("record-valid-example-{which}"),
    );
    let bytes = common::byte_string(v.get("input").unwrap()).unwrap();
    parse_strict(bytes).unwrap().as_object().unwrap().clone()
}

fn store() -> TrustStore {
    load_key_file(EXAMPLE_KEY_FILE).unwrap()
}

fn at_path<'a>(map: &'a mut Map, path: &[&str]) -> &'a mut Map {
    let mut current = map;
    for key in path {
        current = current.get_mut(key).unwrap().as_object_mut().unwrap();
    }
    current
}

fn verify(record: &Map, trust: Option<&TrustStore>) -> VerificationResult {
    verify_signature(
        &Value::Object(record.clone()),
        trust.map(|t| t as &dyn hornet_cpl::trust::KeyLookup),
        false,
    )
}

// ---------------------------------------------------------------------------
// base64url (PEL 4.4)
// ---------------------------------------------------------------------------

#[test]
fn b64url_worked_examples() {
    let sig = unhex(RFC8032[0].3);
    let text =
        "5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc-bRr0lv18FlbviRlUUFDjnoQCw";
    assert_eq!(b64url_encode(&sig), text);
    assert_eq!(b64url_decode(text, Some(64)).unwrap(), sig);
    let pk = unhex(RFC8032[0].1);
    assert_eq!(
        b64url_encode(&pk),
        "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    );
    for n in 0..=10usize {
        let data: Vec<u8> = (0..n as u8).map(|b| b.wrapping_mul(97)).collect();
        assert_eq!(b64url_decode(&b64url_encode(&data), None).unwrap(), data);
    }
}

#[test]
fn b64url_is_strict() {
    let good = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    assert_eq!(
        b64url_decode(&format!("{good}="), Some(32)),
        Err(B64Error::Alphabet)
    );
    assert_eq!(b64url_decode("11qY+AYK", None), Err(B64Error::Alphabet));
    assert_eq!(b64url_decode("11qY/AYK", None), Err(B64Error::Alphabet));
    assert_eq!(b64url_decode("11qY AYK", None), Err(B64Error::Alphabet));
    assert_eq!(b64url_decode("11qY\nAYK", None), Err(B64Error::Alphabet));
    assert_eq!(b64url_decode("A", None), Err(B64Error::Length));
    assert_eq!(b64url_decode("AB", None), Err(B64Error::TrailingBits));
    assert_eq!(b64url_decode("AQ", None).unwrap(), vec![1]);
    // Non-zero trailing bits of the last character.
    assert_eq!(
        b64url_decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURp", Some(32)),
        Err(B64Error::TrailingBits)
    );
    assert_eq!(
        b64url_decode(&good[..40], Some(32)),
        Err(B64Error::WrongSize)
    );
    assert_eq!(b64url_decode(good, Some(64)), Err(B64Error::WrongSize));
    assert_eq!(b64url_decode("", None).unwrap(), Vec::<u8>::new());
}

// ---------------------------------------------------------------------------
// Point checks (PEL 4.6)
// ---------------------------------------------------------------------------

#[test]
fn small_order_table() {
    for entry in SMALL_ORDER_ENCODINGS {
        assert!(is_small_order(&entry));
        let mut high = entry;
        high[31] |= 0x80;
        assert!(is_small_order(&high));
    }
    for (_, pk, _, _) in RFC8032 {
        assert!(!is_small_order(&unhex(pk)));
        assert!(is_canonical_point(&unhex(pk)));
    }
    assert!(!is_small_order(&[0u8; 31]));
}

#[test]
fn canonical_point_encodings() {
    // Canonical entries of the table decode; the non-canonical ones do not.
    let canonical = [true, true, true, true, true, false, false];
    for (entry, expected) in SMALL_ORDER_ENCODINGS.iter().zip(canonical) {
        assert_eq!(is_canonical_point(entry), expected, "{}", pel::hex(entry));
    }
    // x = 0 with the sign bit set fails RFC 8032 5.1.3 decoding.
    let mut one = SMALL_ORDER_ENCODINGS[1];
    one[31] |= 0x80;
    assert!(!is_canonical_point(&one));
    let mut minus_one = SMALL_ORDER_ENCODINGS[4];
    minus_one[31] |= 0x80;
    assert!(!is_canonical_point(&minus_one));
    // The order-8 point with its sign bit set is the other root: canonical.
    let mut eight = SMALL_ORDER_ENCODINGS[2];
    eight[31] |= 0x80;
    assert!(is_canonical_point(&eight));
    // y >= p is never canonical, and y = 2 is not on the curve.
    assert!(!is_canonical_point(&unhex(
        "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
    )));
    let mut two = [0u8; 32];
    two[0] = 2;
    assert!(!is_canonical_point(&two));
    assert!(!is_canonical_point(&[1u8; 31]));
}

// ---------------------------------------------------------------------------
// RFC 8032 section 7.1
// ---------------------------------------------------------------------------

#[test]
fn rfc8032_test_vectors() {
    for (i, (seed_hex, pk_hex, msg_hex, sig_hex)) in RFC8032.iter().enumerate() {
        let seed = b64url_encode(&unhex(seed_hex));
        assert_eq!(
            derive_public_key(&seed).unwrap(),
            b64url_encode(&unhex(pk_hex)),
            "TEST {}",
            i + 1
        );
        let sig = sign_ed25519(&seed, &unhex(msg_hex)).unwrap();
        assert_eq!(pel::hex(&sig), *sig_hex, "TEST {}", i + 1);
        assert!(verify_ed25519(&unhex(pk_hex), &sig, &unhex(msg_hex)));
        let mut tampered = sig;
        tampered[0] ^= 1;
        assert!(!verify_ed25519(&unhex(pk_hex), &tampered, &unhex(msg_hex)));
        assert!(!verify_ed25519(&unhex(pk_hex), &sig, b"other message"));
    }
    assert_eq!(
        key_id_for(&b64url_encode(&unhex(RFC8032[0].1))).unwrap(),
        TEST1_KEY_ID
    );
}

#[test]
fn verify_rejects_s_not_below_l() {
    let pk = unhex(RFC8032[0].1);
    let sig = unhex(RFC8032[0].3);
    // S + L is the same scalar mod L: the equation would hold, 4.6 rejects it.
    let mut s = [0u8; 32];
    s.copy_from_slice(&sig[32..]);
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(s[i]) + u16::from(ED25519_L[i]) + carry;
        s[i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    let mut malleated = sig.clone();
    malleated[32..].copy_from_slice(&s);
    assert!(!verify_ed25519(&pk, &malleated, b""));
    let mut with_l = sig.clone();
    with_l[32..].copy_from_slice(&ED25519_L);
    assert!(!verify_ed25519(&pk, &with_l, b""));
    assert!(!verify_ed25519(&pk, &sig[..63], b""));
    assert!(!verify_ed25519(&pk[..31], &sig, b""));
}

// ---------------------------------------------------------------------------
// CPL Examples A and B, PEL 4.5
// ---------------------------------------------------------------------------

#[test]
fn example_record_hashes() {
    assert_eq!(
        pel::record_hash(&example("a")).unwrap(),
        "sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b"
    );
    assert_eq!(
        pel::record_hash(&example("b")).unwrap(),
        "sha256:2cc6fcffb3e210324ecd972e31fa416c8c2ae8b98549cd43aaec2fcb83289832"
    );
}

#[test]
fn pel_4_5_signing_input_and_signature() {
    let expected_m = r#"{"context":{"models_used":["qwen3:30b@q4_k_m"]},"cpl_version":"0.2","input_refs":[{"hash":"sha256:75f0c25f4b15c766fb42220b45d3208ee62b0a3938c86daa05bdb3ab890d961a","ref_id":"request:abc123","ref_type":"user_input"}],"integrity":{"content_hash":"sha256:81257cfded38b375d5ed057ff0aacf47b2ff991751eae65b128d62cc6e381d55","record_hash":"sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b","signature":{"algorithm":"ed25519","key_id":"ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk","signed_at":"2026-01-19T10:30:00.250Z","signer_id":"example-signer"}},"origin":{"execution_environment":"local","producer_id":"ollama:qwen3:30b","producer_type":"local_llm","producer_version":"q4_k_m"},"record_id":"cpl:550e8400-e29b-41d4-a716-446655440000","timestamp_utc":"2026-01-19T10:30:00.000Z","transformation":{"operation":"generate","parameters":{"max_tokens":256,"temperature":0.7},"parameters_hash":"sha256:4efc543d232404524c3a985c097b25b4601811b0f824244122e678f12c34580f"}}"#;
    let a = example("a");
    assert_eq!(
        String::from_utf8(signing_input(&a).unwrap()).unwrap(),
        expected_m
    );
    let value = b64url_encode(&sign_ed25519(&seed(0), expected_m.as_bytes()).unwrap());
    assert_eq!(value, EXAMPLE_A_VALUE);
    // timestamp_token is outside the signing input too.
    let mut with_token = a.clone();
    at_path(&mut with_token, &["integrity", "signature"])
        .insert("timestamp_token", Value::from("B".repeat(96)));
    assert_eq!(signing_input(&with_token).unwrap(), expected_m.as_bytes());
}

#[test]
fn sign_record_reproduces_examples() {
    for (which, signed_at, value) in [
        ("a", "2026-01-19T10:30:00.250Z", EXAMPLE_A_VALUE),
        ("b", "2026-01-20T09:00:00.000Z", EXAMPLE_B_VALUE),
    ] {
        let printed = example(which);
        // Start from the unsigned record: no signature, no record_hash.
        let mut unsigned = printed.clone();
        let integrity = at_path(&mut unsigned, &["integrity"]);
        integrity.remove("signature");
        integrity.remove("record_hash");
        let signed = sign_record(&unsigned, &seed(0), "example-signer", Some(signed_at)).unwrap();
        let sig = signed
            .get("integrity")
            .and_then(|i| i.get("signature"))
            .unwrap();
        assert_eq!(
            sig.get("value").and_then(Value::as_str),
            Some(value),
            "Example {which}"
        );
        assert_eq!(
            sig.get("key_id").and_then(Value::as_str),
            Some(TEST1_KEY_ID)
        );
        assert_eq!(
            canonicalize(&Value::Object(signed.clone())).unwrap(),
            canonicalize(&Value::Object(printed.clone())).unwrap(),
            "Example {which}"
        );
        let result = verify(&signed, Some(&store()));
        assert!(result.valid && result.signed, "{result:?}");
        // Re-signing drops an existing signature and replaces record_hash.
        let resigned = sign_record(&printed, &seed(0), "example-signer", Some(signed_at)).unwrap();
        assert_eq!(resigned, signed);
    }
}

#[test]
fn sign_record_argument_errors() {
    let a = example("a");
    let e = |r: Result<Map, hornet_cpl::PelError>| r.unwrap_err().code;
    assert_eq!(
        e(sign_record(&a, "short", "s", None)),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        e(sign_record(&a, &seed(0), "", None)),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        e(sign_record(
            &a,
            &seed(0),
            "s",
            Some("2026-02-30T00:00:00.000Z")
        )),
        ErrorCode::InvalidArgument
    );
    let mut no_integrity = a.clone();
    no_integrity.remove("integrity");
    assert_eq!(
        e(sign_record(&no_integrity, &seed(0), "s", None)),
        ErrorCode::MissingField
    );
    // Default signed_at is now, in the CPL 3.1 format.
    let signed = sign_record(&a, &seed(0), "s", None).unwrap();
    let at = signed
        .get("integrity")
        .unwrap()
        .get("signature")
        .unwrap()
        .get("signed_at")
        .unwrap();
    assert!(is_valid_timestamp(at.as_str().unwrap()));
}

#[test]
fn timestamps() {
    assert!(is_valid_timestamp("2026-01-19T10:30:00.000Z"));
    assert!(is_valid_timestamp("2024-02-29T23:59:59.999Z"));
    assert!(is_valid_timestamp("2000-02-29T00:00:00.000Z"));
    for bad in [
        "2026-01-19T10:30:00Z",
        "2026-01-19T10:30:00.00Z",
        "2026-01-19t10:30:00.000Z",
        "2026-01-19T10:30:00.000+00:00",
        "2026-01-19T10:30:60.000Z",
        "2026-01-19T24:00:00.000Z",
        "2026-02-29T00:00:00.000Z",
        "1900-02-29T00:00:00.000Z",
        "2026-13-01T00:00:00.000Z",
        "2026-00-01T00:00:00.000Z",
        "2026-04-31T00:00:00.000Z",
        "0000-01-01T00:00:00.000Z",
        "２026-01-19T10:30:00.000Z",
    ] {
        assert!(!is_valid_timestamp(bad), "{bad}");
    }
    assert!(is_valid_timestamp(&utc_now_timestamp()));
}

// ---------------------------------------------------------------------------
// Forgeries (PEL 4.6)
// ---------------------------------------------------------------------------

#[test]
fn small_order_forgery_is_rejected() {
    // R = A = the order-8 point, S = 0, k = 7 mod 8: the bare cofactorless
    // equation holds (OpenSSL accepts), PEL 4.6 rejects it.
    let v = vector(
        "record",
        "negative",
        "record-invalid-key-file-forgery-small-order",
    );
    let record = parse_strict(common::byte_string(v.get("input").unwrap()).unwrap()).unwrap();
    let record = record.as_object().unwrap();
    let a = SMALL_ORDER_ENCODINGS[2];
    let value = record
        .get("integrity")
        .unwrap()
        .get("signature")
        .unwrap()
        .get("value")
        .unwrap();
    let sig = b64url_decode(value.as_str().unwrap(), Some(64)).unwrap();
    assert_eq!(&sig[..32], &a);
    assert_eq!(&sig[32..], &[0u8; 32]);
    let m = signing_input(record).unwrap();
    assert!(
        cofactorless_equation_holds(&a, &sig, &m),
        "the forgery satisfies the bare equation"
    );
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&a).unwrap();
    let dalek_sig = ed25519_dalek::Signature::from_bytes(&sig.clone().try_into().unwrap());
    assert!(
        vk.verify(&m, &dalek_sig).is_ok(),
        "library verify accepts the forgery"
    );
    assert!(!verify_ed25519(&a, &sig, &m));
    // Its key file cannot be loaded; with the TEST 1 key file it is unknown_key.
    let keys = common::byte_string(v.get("keys").unwrap()).unwrap();
    assert_eq!(
        load_key_file(keys).unwrap_err().code(),
        ErrorCode::InvalidKeyFile
    );
    let r = verify(record, Some(&store()));
    assert_eq!(r.error_code, Some(ErrorCode::UnknownKey));
    // Even a store that pins the point directly (bypassing load checks via a
    // resolver) yields signature_invalid, never valid.
    struct Pin(String);
    impl hornet_cpl::trust::KeyResolver for Pin {
        fn resolve(&self, _: &str, _: Option<&str>) -> Option<String> {
            Some(self.0.clone())
        }
    }
    let pin = Pin(b64url_encode(&a));
    let lookup = hornet_cpl::trust::ResolverLookup(&pin);
    let r = verify_signature(&Value::Object(record.clone()), Some(&lookup), false);
    assert_eq!(r.error_code, Some(ErrorCode::SignatureInvalid));
    assert!(!r.valid);
}

#[test]
fn mixed_order_signature_is_rejected() {
    let v = vector("record", "negative", "record-signature-invalid-mixed-order");
    let record = parse_strict(common::byte_string(v.get("input").unwrap()).unwrap()).unwrap();
    let keys = common::byte_string(v.get("keys").unwrap()).unwrap();
    let trust = load_key_file(keys).unwrap();
    let entry: &PinnedKey = trust.iter().next().unwrap();
    let pk = b64url_decode(&entry.public_key, Some(32)).unwrap();
    assert_eq!(
        pel::hex(&pk),
        "3e5106c5c3d133e32f6ec8667de152a5ec4b45ca12067491ada76ddc2534dda8"
    );
    let map = record.as_object().unwrap();
    let value = map
        .get("integrity")
        .unwrap()
        .get("signature")
        .unwrap()
        .get("value")
        .unwrap();
    let sig = b64url_decode(value.as_str().unwrap(), Some(64)).unwrap();
    assert!(is_small_order(&sig[..32]), "R has order 8");
    assert!(
        !is_small_order(&pk) && is_canonical_point(&pk),
        "the key loads"
    );
    let m = signing_input(map).unwrap();
    // The raw library check (cofactorless, non-strict) accepts it...
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk.clone().try_into().unwrap()).unwrap();
    let dalek_sig = ed25519_dalek::Signature::from_bytes(&sig.clone().try_into().unwrap());
    assert!(
        vk.verify(&m, &dalek_sig).is_ok(),
        "library verify accepts the mixed-order signature"
    );
    assert!(cofactorless_equation_holds(&pk, &sig, &m));
    // ...PEL 4.6 does not.
    assert!(!verify_ed25519(&pk, &sig, &m));
    let r = verify_signature(&record, Some(&trust), false);
    assert_eq!(r.to_value(), *v.get("expected").unwrap());
}

// ---------------------------------------------------------------------------
// Verification steps (PEL 5.2 / 5.3)
// ---------------------------------------------------------------------------

fn expect(result: &VerificationResult, code: ErrorCode, path: &str) {
    assert!(!result.valid);
    assert!(!result.signed);
    assert_eq!(result.error_code, Some(code), "{result:?}");
    assert_eq!(result.error_path.as_deref(), Some(path));
}

#[test]
fn verification_steps_in_order() {
    let a = example("a");
    let trust = store();
    let hash =
        Some("sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b".to_owned());

    let ok = verify(&a, Some(&trust));
    assert!(ok.valid && ok.signed && ok.error_code.is_none() && ok.error_path.is_none());
    assert_eq!(ok.record_hash, hash);
    assert_eq!(ok.key_id.as_deref(), Some(TEST1_KEY_ID));

    // Not an object.
    let r = verify_signature(&Value::Array(vec![]), None, false);
    expect(&r, ErrorCode::InvalidField, "");
    assert_eq!(r.record_hash, None);

    // Step 6.
    let mut unsigned = a.clone();
    at_path(&mut unsigned, &["integrity"]).remove("signature");
    let r = verify(&unsigned, None);
    assert!(r.valid && !r.signed && r.key_id.is_none());
    assert_eq!(r.record_hash, hash);
    let r = verify_signature(&Value::Object(unsigned.clone()), None, true);
    expect(&r, ErrorCode::SignatureMissing, "/integrity/signature");
    assert_eq!(r.record_hash, hash);
    let mut null_sig = unsigned.clone();
    at_path(&mut null_sig, &["integrity"]).insert("signature", Value::Null);
    assert!(verify(&null_sig, None).valid);

    let with = |f: &dyn Fn(&mut Map)| {
        let mut r = a.clone();
        f(at_path(&mut r, &["integrity", "signature"]));
        r
    };
    // Step 7 (reserved identifiers included) keeps key_id.
    for alg in [
        Value::from("ecdsa-p256"),
        Value::from("Ed25519"),
        Value::Int(1),
        Value::Null,
    ] {
        let rec = with(&|s| {
            s.insert("algorithm", alg.clone());
        });
        let r = verify(&rec, Some(&trust));
        expect(
            &r,
            ErrorCode::UnsupportedAlgorithm,
            "/integrity/signature/algorithm",
        );
        assert_eq!(r.key_id.as_deref(), Some(TEST1_KEY_ID));
        assert_eq!(r.record_hash, hash);
    }
    // Step 8.
    for value in [
        Value::from(format!("{EXAMPLE_A_VALUE}=")),
        Value::from(&EXAMPLE_A_VALUE[..85]),
        Value::from(EXAMPLE_A_VALUE.replace('-', "+")),
        Value::Int(0),
    ] {
        let rec = with(&|s| {
            s.insert("value", value.clone());
        });
        expect(
            &verify(&rec, Some(&trust)),
            ErrorCode::MalformedSignature,
            "/integrity/signature/value",
        );
    }
    let rec = with(&|s| {
        s.remove("value");
    });
    expect(
        &verify(&rec, Some(&trust)),
        ErrorCode::MalformedSignature,
        "/integrity/signature/value",
    );
    // Step 9: no store, unknown id, non-string id.
    expect(
        &verify(&a, None),
        ErrorCode::UnknownKey,
        "/integrity/signature/key_id",
    );
    expect(
        &verify(&a, Some(&TrustStore::new())),
        ErrorCode::UnknownKey,
        "/integrity/signature/key_id",
    );
    let rec = with(&|s| {
        s.insert("key_id", Value::Int(5));
    });
    let r = verify(&rec, Some(&trust));
    expect(&r, ErrorCode::UnknownKey, "/integrity/signature/key_id");
    assert_eq!(r.key_id, None);
    // Step 10.
    let rec = with(&|s| {
        s.insert("signer_id", Value::from("someone-else"));
    });
    expect(
        &verify(&rec, Some(&trust)),
        ErrorCode::SignerMismatch,
        "/integrity/signature/signer_id",
    );
    // Step 11, inclusive bounds.
    let window = |nb: Option<&str>, na: Option<&str>| {
        let mut s = TrustStore::new();
        s.add(PinnedKey {
            key_id: TEST1_KEY_ID.to_owned(),
            public_key: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo".to_owned(),
            signer_id: None,
            not_before: nb.map(str::to_owned),
            not_after: na.map(str::to_owned),
        })
        .unwrap();
        s
    };
    let signed_at = "2026-01-19T10:30:00.250Z";
    assert!(verify(&a, Some(&window(Some(signed_at), Some(signed_at)))).valid);
    expect(
        &verify(&a, Some(&window(Some("2026-01-19T10:30:00.251Z"), None))),
        ErrorCode::KeyOutsideValidity,
        "/integrity/signature/signed_at",
    );
    expect(
        &verify(&a, Some(&window(None, Some("2026-01-19T10:30:00.249Z")))),
        ErrorCode::KeyOutsideValidity,
        "/integrity/signature/signed_at",
    );
    let rec = with(&|s| {
        s.insert("signed_at", Value::from("not a time"));
    });
    expect(
        &verify(&rec, Some(&window(None, Some("2030-01-01T00:00:00.000Z")))),
        ErrorCode::KeyOutsideValidity,
        "/integrity/signature/signed_at",
    );
    // Step 12: any change to a signed member.
    let rec = with(&|s| {
        s.insert("signed_at", Value::from("2026-01-19T10:30:00.251Z"));
    });
    expect(
        &verify(&rec, Some(&trust)),
        ErrorCode::SignatureInvalid,
        "/integrity/signature/value",
    );
    let mut tampered = a.clone();
    tampered.insert("extensions", Value::Object(Map::new()));
    let r = verify(&tampered, Some(&trust));
    expect(
        &r,
        ErrorCode::SignatureInvalid,
        "/integrity/signature/value",
    );
    assert_ne!(
        r.record_hash, hash,
        "record_hash is recomputed over the received record"
    );
    // A timestamp_token never changes the result.
    let rec = with(&|s| {
        s.insert("timestamp_token", Value::from("B".repeat(96)));
    });
    assert_eq!(verify(&rec, Some(&trust)), ok);
    // integrity problems.
    let mut no_integrity = a.clone();
    no_integrity.remove("integrity");
    expect(
        &verify(&no_integrity, Some(&trust)),
        ErrorCode::MissingField,
        "/integrity",
    );
    let mut bad = a.clone();
    bad.insert("integrity", Value::Int(1));
    let r = verify(&bad, Some(&trust));
    expect(&r, ErrorCode::InvalidField, "/integrity");
    assert_eq!(r.record_hash, None);
    let rec = {
        let mut r = a.clone();
        at_path(&mut r, &["integrity"]).insert("signature", Value::from("x"));
        r
    };
    expect(
        &verify(&rec, Some(&trust)),
        ErrorCode::InvalidField,
        "/integrity/signature",
    );
}

#[test]
fn result_object_has_the_seven_members_in_order() {
    let r = verify(&example("a"), Some(&store()));
    let v = r.to_value();
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        [
            "valid",
            "error_code",
            "error_path",
            "record_hash",
            "signed",
            "key_id",
            "warnings"
        ]
    );
    assert_eq!(v.get("error_code"), Some(&Value::Null));
    assert_eq!(v.get("warnings"), Some(&Value::Array(vec![])));
}
