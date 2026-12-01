//! Property test: no input makes the validator, the record parser or the
//! record-model check panic.
//!
//! `validate_record_bytes` and `validate_record` would turn a panic into
//! the fail-closed report (`invalid_field` at `""`), which would hide it;
//! so this test installs a panic hook that records any panic, and asserts
//! that none happened. `HCPL_PANIC_CASES` (default 20000) and
//! `HCPL_FUZZ_SEED` change the run.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};

use common::{byte_string, corpus, load_json, Rng, EXAMPLE_KEY_FILE};
use hornet_cpl::pel::{canonicalize, parse_strict};
use hornet_cpl::record::CPLRecord;
use hornet_cpl::validator::{check_record_model, validate_record, validate_record_bytes, Trust};
use hornet_cpl::{ErrorCode, Map, Value};

static PANICS: AtomicUsize = AtomicUsize::new(0);

fn random_value(rng: &mut Rng, depth: usize) -> Value {
    match rng.below(if depth > 4 { 5 } else { 8 }) {
        0 => Value::Null,
        1 => Value::Bool(rng.chance(50)),
        2 => Value::Int((rng.next() % 2_000_000) as i64 - 1_000_000),
        3 => Value::Float(f64::from_bits(rng.next())),
        4 => {
            let pool = [
                "",
                "0.2",
                "local_llm",
                "x-acme-bot",
                "sha256:",
                "ed25519",
                "\u{1f600}",
                "~/",
                "2026-01-19T10:30:00.000Z",
            ];
            Value::from(*rng.pick(&pool))
        }
        5 => Value::Array(
            (0..rng.below(4))
                .map(|_| random_value(rng, depth + 1))
                .collect(),
        ),
        _ => {
            let names = [
                "cpl_version",
                "origin",
                "integrity",
                "signature",
                "input_refs",
                "transformation",
                "parameters",
                "extensions",
                "x-hcpl-retroactive",
                "context",
                "provider_refs",
                "value",
                "0",
                "",
            ];
            let mut m = Map::new();
            for _ in 0..rng.below(5) {
                let name = *rng.pick(&names);
                m.insert(name, random_value(rng, depth + 1));
            }
            Value::Object(m)
        }
    }
}

fn replace_random(rng: &mut Rng, value: &mut Value) {
    if rng.chance(70) {
        match value {
            Value::Object(m) if !m.is_empty() => {
                let key = m.keys().nth(rng.below(m.len())).cloned().unwrap();
                return replace_random(rng, m.get_mut(&key).unwrap());
            }
            Value::Array(a) if !a.is_empty() => {
                let i = rng.below(a.len());
                return replace_random(rng, &mut a[i]);
            }
            _ => {}
        }
    }
    *value = random_value(rng, 2);
}

#[test]
fn nothing_panics() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        PANICS.fetch_add(1, Ordering::SeqCst);
        previous(info);
    }));

    let cases: usize = std::env::var("HCPL_PANIC_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20_000);
    let seed: u64 = std::env::var("HCPL_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x0bad_5eed_0000_0001);
    let mut rng = Rng(seed | 1);

    let dir = corpus().join("record").join("positive");
    let mut seeds = Vec::new();
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    for path in files {
        let v = load_json(&path);
        let input = byte_string(v.get("input").unwrap()).unwrap();
        seeds.push(parse_strict(&input).unwrap());
    }
    let key_files: [&[u8]; 4] = [EXAMPLE_KEY_FILE.as_bytes(), b"[]", b"[{}]", b"\xff"];

    let mut whole_document = 0;
    for _ in 0..cases {
        let input: Vec<u8> = match rng.below(4) {
            0 => (0..rng.below(64)).map(|_| rng.next() as u8).collect(),
            _ => {
                let mut v = rng.pick(&seeds).clone();
                for _ in 0..=rng.below(4) {
                    replace_random(&mut rng, &mut v);
                }
                if let Ok(mut bytes) = canonicalize(&v) {
                    if rng.chance(20) && !bytes.is_empty() {
                        let at = rng.below(bytes.len());
                        bytes[at] = rng.next() as u8;
                    }
                    bytes
                } else {
                    // Non-finite floats from `random_value`: check the value.
                    let report = validate_record(&v, Trust::None, None, false);
                    assert!(!report.valid);
                    continue;
                }
            }
        };
        let trust = if rng.chance(20) {
            Trust::None
        } else {
            Trust::KeyFile(key_files[rng.below(key_files.len())])
        };
        let content = rng.chance(30).then_some(&b"content"[..]);
        let require = rng.chance(50);
        let report = validate_record_bytes(&input, trust, content, require);
        if report.error_code == Some(ErrorCode::InvalidField)
            && report.error_path.as_deref() == Some("")
        {
            whole_document += 1;
        }
        let _ = CPLRecord::from_json(&input);
        if let Ok(value) = parse_strict(&input) {
            let _ = check_record_model(&value);
            let again = validate_record(&value, trust, content, require);
            assert_eq!(again, report);
            if let Ok(record) = CPLRecord::from_value(&value) {
                let _ = record.to_canonical_json();
                let _ = record.verify_record_hash();
            }
        }
    }
    // Very deep and very long inputs.
    for n in [257usize, 10_000, 1_000_000] {
        let deep = format!("{}{}", "[".repeat(n), "]".repeat(n));
        let report = validate_record_bytes(deep.as_bytes(), Trust::None, None, false);
        assert_eq!(report.error_code, Some(ErrorCode::LimitExceeded));
        let deep = format!("{{\"a\":{}{}}}", "{\"a\":".repeat(n), "}".repeat(n));
        assert!(!validate_record_bytes(deep.as_bytes(), Trust::None, None, false).valid);
    }
    assert_eq!(PANICS.load(Ordering::SeqCst), 0, "a panic occurred");
    eprintln!(
        "never-panic: {cases} inputs, no panic; {whole_document} invalid_field reports at \"\""
    );
}
