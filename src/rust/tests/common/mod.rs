//! Shared helpers for the integration tests: repository paths, the
//! conformance-vector byte strings, hex and standard base64.
#![allow(dead_code)]

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use hornet_cpl::pel::parse_strict;
use hornet_cpl::Value;

/// The repository root (two levels above the crate).
pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

/// The v0.2 conformance corpus directory.
pub fn corpus() -> PathBuf {
    repo_root().join("test-vectors").join("v0.2")
}

/// Parse a vector file (ASCII JSON) with the crate's own strict parser.
pub fn load_json(path: &std::path::Path) -> Value {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    parse_strict(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Load `test-vectors/v0.2/<kind>/<polarity>/<id>.json`.
pub fn vector(kind: &str, polarity: &str, id: &str) -> Value {
    load_json(
        &corpus()
            .join(kind)
            .join(polarity)
            .join(format!("{id}.json")),
    )
}

/// Decode a vector byte string object (`{"utf8": ...}` or `{"base64": ...}`);
/// `null` is `None`.
pub fn byte_string(value: &Value) -> Option<Vec<u8>> {
    if value.is_null() {
        return None;
    }
    let map = value.as_object().expect("byte string object");
    assert_eq!(map.len(), 1, "a byte string has exactly one member");
    if let Some(text) = map.get("utf8") {
        return Some(text.as_str().expect("utf8 string").as_bytes().to_vec());
    }
    let b64 = map
        .get("base64")
        .and_then(Value::as_str)
        .expect("base64 string");
    Some(std_b64_decode(b64))
}

/// Standard base64 (with padding) decoding, for vector byte strings.
pub fn std_b64_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for &c in text.as_bytes() {
        if c == b'=' {
            break;
        }
        let v = ALPHABET
            .iter()
            .position(|&a| a == c)
            .expect("base64 character") as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// Lowercase hex decoding.
pub fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0, "odd-length hex");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// The RFC 8032 section 7.1 test vectors: (seed, public key, message, signature).
pub const RFC8032: [(&str, &str, &str, &str); 3] = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
];

/// The PEL 5.1 example key file (the RFC 8032 TEST 1 key).
pub const EXAMPLE_KEY_FILE: &str = r#"[
  {
    "key_id": "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk",
    "algorithm": "ed25519",
    "public_key": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    "signer_id": "example-signer"
  }
]"#;

/// xorshift64* (deterministic, no dependency).
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    pub fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// True when `python3` can run `code` with `PYTHONPATH=src/python`.
pub fn python_can(code: &str) -> bool {
    let python_dir = repo_root().join("src").join("python");
    Command::new("python3")
        .args(["-c", code])
        .env("PYTHONPATH", &python_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Skip (or, with `HCPL_REQUIRE_PYTHON=1`, fail) when `python3` cannot run
/// `code` with the Python SDK; true when the test should run.
pub fn require_python(code: &str) -> bool {
    if python_can(code) {
        return true;
    }
    assert!(
        std::env::var("HCPL_REQUIRE_PYTHON").is_err(),
        "python3 with src/python is required"
    );
    eprintln!("SKIPPED: python3 with the hornet_cpl Python SDK is not available");
    false
}

/// Run the Python `script` with `PYTHONPATH=src/python`, feed it `lines`
/// (one per input) on stdin and return its stdout lines.
pub fn run_python_lines(script: &str, lines: &[String]) -> Vec<String> {
    let python_dir = repo_root().join("src").join("python");
    let mut child = Command::new("python3")
        .args(["-c", script])
        .env("PYTHONPATH", &python_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3");
    let mut payload = lines.join("\n");
    payload.push('\n');
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(payload.as_bytes()));
    let output = child.wait_with_output().expect("python output");
    writer.join().unwrap().unwrap();
    assert!(output.status.success(), "python helper failed");
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The unpadded base64url seed of an RFC 8032 section 7.1 test key (0 to 2).
pub fn rfc8032_seed(index: usize) -> String {
    hornet_cpl::signing::b64url_encode(&unhex(RFC8032[index].0))
}
