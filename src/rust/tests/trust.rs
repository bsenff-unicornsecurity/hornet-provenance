//! PEL 5.1 key files and the trust store.

mod common;

use common::EXAMPLE_KEY_FILE;
use hornet_cpl::signing::{b64url_encode, SMALL_ORDER_ENCODINGS};
use hornet_cpl::trust::{
    load_key_file, KeyFileCause, KeyLookup, KeyResolver, PinnedKey, ResolverLookup, TrustStore,
};
use hornet_cpl::ErrorCode;

const KID: &str = "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk";
const PK: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
// RFC 8032 TEST 2.
const KID2: &str = "ed25519:GgI57PwU6zXDjo-Bb7HqSFVk6JXoXJyvN_6q6uvDLzQ";

fn entry(extra: &str) -> String {
    format!(r#"[{{"key_id":"{KID}","algorithm":"ed25519","public_key":"{PK}"{extra}}}]"#)
}

fn cause(text: &str) -> KeyFileCause {
    let err = load_key_file(text).expect_err(text);
    assert_eq!(err.code(), ErrorCode::InvalidKeyFile);
    err.cause
}

#[test]
fn example_key_file_loads() {
    let store = load_key_file(EXAMPLE_KEY_FILE).unwrap();
    assert_eq!(store.len(), 1);
    let key = store.get(KID).unwrap();
    assert_eq!(key.public_key, PK);
    assert_eq!(key.signer_id.as_deref(), Some("example-signer"));
    assert!(load_key_file("[]").unwrap().is_empty());
    assert!(load_key_file(" [ ] \n").unwrap().is_empty());
}

#[test]
fn key_file_rejections() {
    use KeyFileCause::*;
    assert_eq!(cause(""), Parse(ErrorCode::InvalidJson));
    assert_eq!(cause("\u{feff}[]"), Parse(ErrorCode::InvalidJson));
    assert_eq!(
        cause(&format!("{}{}", "[".repeat(257), "]".repeat(257))),
        Parse(ErrorCode::LimitExceeded)
    );
    assert_eq!(
        cause(&entry(r#","key_id":"x""#)),
        Parse(ErrorCode::DuplicateKey)
    );
    assert_eq!(cause(r#"[NaN]"#), Parse(ErrorCode::NumberNotFinite));
    assert_eq!(
        cause(r#"[9007199254740992]"#),
        Parse(ErrorCode::IntegerOutOfRange)
    );
    assert_eq!(cause(r#"["\ud800"]"#), Parse(ErrorCode::LoneSurrogate));
    assert_eq!(cause("{}"), NotArray);
    assert_eq!(cause("[1]"), EntryNotObject);
    assert_eq!(cause("[null]"), EntryNotObject);
    assert_eq!(cause(&entry(r#","label":"x""#)), UnknownMember);
    assert_eq!(
        cause(r#"[{"algorithm":"ed25519","public_key":"x"}]"#),
        MissingMember
    );
    assert_eq!(
        cause(&format!(
            r#"[{{"key_id":null,"algorithm":"ed25519","public_key":"{PK}"}}]"#
        )),
        MissingMember
    );
    assert_eq!(
        cause(&format!(r#"[{{"key_id":"{KID}","algorithm":"ed25519"}}]"#)),
        MissingMember
    );
    assert_eq!(
        cause(&format!(
            r#"[{{"key_id":"","algorithm":"ed25519","public_key":"{PK}"}}]"#
        )),
        InvalidMember
    );
    assert_eq!(
        cause(&format!(
            r#"[{{"key_id":1,"algorithm":"ed25519","public_key":"{PK}"}}]"#
        )),
        InvalidMember
    );
    for alg in [r#""Ed25519""#, r#""ecdsa-p256""#, "1"] {
        assert_eq!(
            cause(&format!(
                r#"[{{"key_id":"{KID}","algorithm":{alg},"public_key":"{PK}"}}]"#
            )),
            UnsupportedAlgorithm
        );
    }
    assert_eq!(
        cause(&format!(
            r#"[{{"key_id":"{KID}","algorithm":"ed25519","public_key":7}}]"#
        )),
        InvalidMember
    );
    assert_eq!(cause(&entry(r#","signer_id":"""#)), InvalidMember);
    assert_eq!(cause(&entry(r#","signer_id":5"#)), InvalidMember);
    assert_eq!(cause(&entry(r#","signer_id":null"#)), InvalidMember);
    assert_eq!(cause(&entry(r#","not_before":null"#)), InvalidMember);
    assert_eq!(
        cause(&entry(r#","not_after":"2026-01-01T00:00:00Z""#)),
        InvalidMember
    );
    assert_eq!(
        cause(&entry(
            r#","not_before":"2026-01-02T00:00:00.000Z","not_after":"2026-01-01T00:00:00.000Z""#
        )),
        InvalidWindow
    );
    for bad in [format!("{PK}="), PK[..42].to_owned(), PK.replace('_', "/")] {
        assert_eq!(
            cause(&format!(
                r#"[{{"key_id":"{KID}","algorithm":"ed25519","public_key":"{bad}"}}]"#
            )),
            PublicKeyEncoding,
            "{bad}"
        );
    }
    assert_eq!(
        cause(&format!(
            r#"[{{"key_id":"{KID2}","algorithm":"ed25519","public_key":"{PK}"}}]"#
        )),
        KeyIdMismatch
    );
    let dup = format!(
        r#"[{{"key_id":"{KID}","algorithm":"ed25519","public_key":"{PK}"}},{{"key_id":"{KID}","algorithm":"ed25519","public_key":"{PK}"}}]"#
    );
    assert_eq!(cause(&dup), DuplicateKeyId);
}

#[test]
fn small_order_and_non_canonical_keys_are_rejected() {
    for (i, entry) in SMALL_ORDER_ENCODINGS.iter().enumerate() {
        for high in [0u8, 0x80] {
            let mut pk = *entry;
            pk[31] |= high;
            let id = hornet_cpl::pel::key_id(&pk);
            let text = format!(
                r#"[{{"key_id":"{id}","algorithm":"ed25519","public_key":"{}"}}]"#,
                b64url_encode(&pk)
            );
            let got = cause(&text);
            // The canonical entries fail the small-order check; the
            // non-canonical ones (y >= p, or x = 0 with the sign bit) fail
            // the canonical-encoding check first.
            let canonical = i < 5 && !(high != 0 && (i == 1 || i == 4));
            let expected = if canonical {
                KeyFileCause::PublicKeySmallOrder
            } else {
                KeyFileCause::PublicKeyNotCanonical
            };
            assert_eq!(got, expected, "entry {i}, high bit {high:#x}");
        }
    }
}

#[test]
fn store_add_get_remove_resolve() {
    let mut store = TrustStore::new();
    let key = PinnedKey {
        key_id: KID.to_owned(),
        public_key: PK.to_owned(),
        signer_id: None,
        not_before: Some("2026-01-01T00:00:00.000Z".to_owned()),
        not_after: Some("2026-12-31T23:59:59.999Z".to_owned()),
    };
    store.add(key.clone()).unwrap();
    assert_eq!(
        store.add(key.clone()).unwrap_err().cause,
        KeyFileCause::DuplicateKeyId
    );
    assert!(store.contains(KID));
    // Windows are inclusive; get ignores them.
    assert_eq!(store.resolve(KID, None).unwrap(), Some(PK));
    assert_eq!(
        store
            .resolve(KID, Some("2026-01-01T00:00:00.000Z"))
            .unwrap(),
        Some(PK)
    );
    assert_eq!(
        store
            .resolve(KID, Some("2026-12-31T23:59:59.999Z"))
            .unwrap(),
        Some(PK)
    );
    assert_eq!(
        store
            .resolve(KID, Some("2025-12-31T23:59:59.999Z"))
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .resolve(KID, Some("2027-01-01T00:00:00.000Z"))
            .unwrap(),
        None
    );
    assert_eq!(store.resolve("nope", None).unwrap(), None);
    assert_eq!(
        store.resolve(KID, Some("yesterday")).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        KeyResolver::resolve(&store, KID, Some("2026-06-01T00:00:00.000Z")),
        Some(PK.to_owned())
    );
    assert_eq!(KeyLookup::get(&store, KID), Some(key.clone()));
    assert_eq!(store.remove(KID), Some(key));
    assert!(store.is_empty() && store.get(KID).is_none());

    let mut bad = PinnedKey::new(KID2, PK);
    assert_eq!(
        store.add(bad.clone()).unwrap_err().cause,
        KeyFileCause::KeyIdMismatch
    );
    bad.key_id = KID.to_owned();
    bad.not_before = Some("2026-01-01".to_owned());
    assert_eq!(
        store.add(bad).unwrap_err().cause,
        KeyFileCause::InvalidMember
    );
}

#[test]
fn resolver_adapter_has_no_signer_or_window() {
    let store = load_key_file(EXAMPLE_KEY_FILE).unwrap();
    let lookup = ResolverLookup(&store);
    let key = lookup.get(KID).unwrap();
    assert_eq!(key, PinnedKey::new(KID, PK));
    assert!(lookup.get("unknown").is_none());
}
