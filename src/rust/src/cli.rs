//! The `hornet-cpl` command-line interface (CPL/PEL v0.2).
//!
//! Byte-for-byte port of `src/python/hornet_cpl/cli.py`: seven commands
//! (`hash`, `keygen`, `key-id`, `emit`, `verify`, `bundle`, `verify-chain`), the same
//! argument scanning, the same stdout bytes, the same first stderr line and
//! the same exit status (0 success or valid, 1 verification failed, 2 usage,
//! input or I/O error).

use std::io::{Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::chain::{
    collect, verify_export_policy, AcceptedProfiles, BundleScopePolicy, CollectError,
    DirectoryRecordStore, ExportPolicy, Limits,
};
use crate::error::ErrorCode;
use crate::pel::{self, EMPTY_HASH};
use crate::signing;
use crate::trust::load_key_file;
use crate::types::CPL_VERSION;
use crate::validator::{is_record_id, is_sha256_hash, validate_record_bytes, Trust};
use crate::value::{Map, Value};

/// The exact help text (LF endings, trailing LF).
pub const HELP: &str = r#"usage: hornet-cpl <command> [arguments]

commands:
  hash KIND [FILE|-] [--hmac-key-file F]
      print the PEL hash of FILE (default stdin); KIND is content, parameters, record or prompt
  keygen --out-private F --out-key-file F [--signer-id S] [--not-before T] [--not-after T]
      create an Ed25519 private key file (mode 0600) and a PEL 5.1 key file
  key-id --public-key PK [--legacy-compat]
      print the key_id of a public key (PEL 4.2), and its legacy v0.1 identifier
  emit --spec F|- [--sign-key F --signer-id S [--signed-at T]] [--hmac-key-file F]
      build a CPL record from a JSON spec and print it (JCS) on stdout
  verify RECORD|- [--keys F] [--content F|-] [--require-signature] [--json]
      verify a record (PEL 5.2) and print the PEL 5.3 report
  bundle --subject F|- --store DIR (-o|--out) F [--name N] [--keys F|-]
      collect a record and its ancestry from DIR into a new CPL 5.1 bundle file
  verify-chain --bundle F|- --keys F|- [--artifact F|-] [--max-LIMIT N]...
               [--accept-profile chained-only] [--build-info] [--json]
               [--scope-extension X --scope-field F --scope-value V [--required-signer S]]
               [--expected-terminal-id ID --expected-terminal-hash HASH]
               [--verify-export-inventory] [--include-unchecked-inputs] [--require-checked-content]
      verify a bundle (CPL 5.4) and print the CPL 4.6 report; LIMIT is one of
      bundle-bytes, records, record-bytes, input-refs, nesting-depth (CPL 4.4);
      --accept-profile chained-only accepts unsigned records that declare it (CPL 3.14)
      --require-checked-content requires --artifact and rejects any external input references
  --version (or version) [--build]
      print the SDK version and the CPL version, and with --build the source commit

exit status: 0 success or valid, 1 verification failed, 2 usage, input or I/O error
"#;

/// The v0.2 commands.
const COMMANDS: [&str; 7] = [
    "hash",
    "keygen",
    "key-id",
    "emit",
    "verify",
    "bundle",
    "verify-chain",
];

/// Value options per command (the option token as given on the command line).
const VALUE_OPTIONS: &[(&str, &[&str])] = &[
    ("hash", &["--hmac-key-file"]),
    (
        "keygen",
        &[
            "--out-private",
            "--out-key-file",
            "--signer-id",
            "--not-before",
            "--not-after",
        ],
    ),
    ("key-id", &["--public-key"]),
    (
        "emit",
        &[
            "--spec",
            "--sign-key",
            "--signer-id",
            "--signed-at",
            "--hmac-key-file",
        ],
    ),
    ("verify", &["--keys", "--content"]),
    (
        "bundle",
        &["--subject", "--store", "--out", "--name", "--keys"],
    ),
    (
        "verify-chain",
        &[
            "--bundle",
            "--keys",
            "--artifact",
            "--max-bundle-bytes",
            "--max-records",
            "--max-record-bytes",
            "--max-input-refs",
            "--max-nesting-depth",
            "--accept-profile",
            "--scope-extension",
            "--scope-field",
            "--scope-value",
            "--required-signer",
            "--expected-terminal-id",
            "--expected-terminal-hash",
        ],
    ),
];

/// Flag options per command.
const FLAG_OPTIONS: &[(&str, &[&str])] = &[
    ("hash", &[]),
    ("keygen", &[]),
    ("key-id", &["--legacy-compat"]),
    ("emit", &[]),
    ("verify", &["--require-signature", "--json"]),
    ("bundle", &[]),
    (
        "verify-chain",
        &[
            "--json",
            "--build-info",
            "--verify-export-inventory",
            "--include-unchecked-inputs",
            "--require-checked-content",
        ],
    ),
];

/// Number of positional arguments each command takes.
const POSITIONALS: &[(&str, usize)] = &[
    ("hash", 2),
    ("keygen", 0),
    ("key-id", 0),
    ("emit", 0),
    ("verify", 1),
    ("bundle", 0),
    ("verify-chain", 0),
];

/// The verify-chain limit options (checked in this order) and their limit
/// names (CPL 4.4).
const LIMIT_OPTIONS: &[(&str, &str)] = &[
    ("--max-bundle-bytes", "max_bundle_bytes"),
    ("--max-records", "max_records"),
    ("--max-record-bytes", "max_record_bytes"),
    ("--max-input-refs", "max_input_refs"),
    ("--max-nesting-depth", "max_nesting_depth"),
];

/// The report members verify-chain prints without --json (records as a
/// count).
const CHAIN_SUMMARY: [&str; 7] = [
    "valid",
    "error_code",
    "error_path",
    "records",
    "retroactive_records",
    "artifact_checked",
    "limits",
];

/// The bundle file suffix dropped from --out to form the default subject
/// name.
const BUNDLE_SUFFIX: &str = ".provenance.json";

/// The hash kinds of `hash KIND`.
const HASH_KINDS: [&str; 4] = ["content", "parameters", "record", "prompt"];

/// The members an emit spec may carry.
const SPEC_MEMBERS: [&str; 11] = [
    "record_id",
    "timestamp_utc",
    "origin",
    "input_refs",
    "transformation",
    "context",
    "extensions",
    "content",
    "content_file",
    "system_prompt",
    "input_prompt",
];

/// The members of an input_refs entry that supply or bind the referenced
/// bytes.
const REF_HASH_MEMBERS: [&str; 4] = ["hash", "content", "content_file", "record_file"];

/// A usage, input, I/O or configuration error with the message to print.
struct CliError(String);

enum ScanFailure {
    Help,
    Message(String),
}

/// `(options, flags, positionals)` of a successful argument scan.
type ScanResult = (Vec<(String, String)>, Vec<String>, Vec<String>);

fn value_options(command: &str) -> &'static [&'static str] {
    VALUE_OPTIONS
        .iter()
        .find(|(c, _)| *c == command)
        .map(|(_, o)| *o)
        .unwrap_or(&[])
}

fn flag_options(command: &str) -> &'static [&'static str] {
    FLAG_OPTIONS
        .iter()
        .find(|(c, _)| *c == command)
        .map(|(_, o)| *o)
        .unwrap_or(&[])
}

fn max_positionals(command: &str) -> usize {
    POSITIONALS
        .iter()
        .find(|(c, _)| *c == command)
        .map(|(_, n)| *n)
        .unwrap_or(0)
}

fn jcs(value: &Value) -> String {
    pel::canonicalize(value)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

fn out_line(w: &mut dyn Write, line: &str) {
    let _ = write!(w, "{line}");
    let _ = w.write_all(b"\n");
}

/// The `hornet-cpl <SDK version> (cpl <CPL version>)` line printed by `--version`.
fn version_line() -> String {
    format!(
        "hornet-cpl {} (cpl {CPL_VERSION})\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// The `build: <implementation> <commit or unknown>` line.
fn build_line() -> String {
    let info = crate::build::build_info();
    format!(
        "build: {} {}",
        info.implementation,
        info.commit.as_deref().unwrap_or("unknown")
    )
}

fn print_help(w: &mut dyn Write) {
    let _ = w.write_all(HELP.as_bytes());
    let _ = w.flush();
}

/// Scan the tokens after the command word, left to right.
///
/// Returns `(options, flags, positionals)`. The first error ends the run;
/// `-h`/`--help` returns the `Help` sentinel. A value option's value is the
/// next token whatever it is. `--opt=value` forms, abbreviations and another
/// command's options are unknown.
fn scan(command: &str, tokens: &[String]) -> Result<ScanResult, ScanFailure> {
    let value_opts = value_options(command);
    let flag_opts = flag_options(command);
    let max_pos = max_positionals(command);
    let mut options: Vec<(String, String)> = Vec::new();
    let mut flags: Vec<String> = Vec::new();
    let mut positionals: Vec<String> = Vec::new();
    let mut index = 0usize;
    while index < tokens.len() {
        let mut token = tokens[index].as_str();
        if command == "bundle" && token == "-o" {
            token = "--out";
        }
        if token == "-h" || token == "--help" {
            return Err(ScanFailure::Help);
        }
        if token == "-" || !token.starts_with('-') {
            if positionals.len() >= max_pos {
                return Err(ScanFailure::Message(format!("unexpected argument {token}")));
            }
            positionals.push(tokens[index].clone());
            index += 1;
        } else if value_opts.contains(&token) {
            if options.iter().any(|(k, _)| k == token) {
                return Err(ScanFailure::Message(format!("option {token} given twice")));
            }
            if index + 1 >= tokens.len() {
                return Err(ScanFailure::Message(format!(
                    "option {token} requires a value"
                )));
            }
            options.push((token.to_owned(), tokens[index + 1].clone()));
            index += 2;
        } else if flag_opts.contains(&token) {
            if flags.iter().any(|f| f == token) {
                return Err(ScanFailure::Message(format!("option {token} given twice")));
            }
            flags.push(token.to_owned());
            index += 1;
        } else {
            return Err(ScanFailure::Message(format!("unknown option {token}")));
        }
    }
    Ok((options, flags, positionals))
}

fn opt<'a>(options: &'a [(String, String)], name: &str) -> Option<&'a str> {
    options
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// Read `path` as bytes, or read stdin to the end when `path` is `-`.
///
/// Reading stdin never fails with `cannot read` (matching the Python
/// reference, where only a `FileNotFoundError`-class failure of a real
/// path is a `CliError`); a real path that cannot be read is a `CliError`.
fn read_file(path: &str, stdin: &mut dyn Read) -> Result<Vec<u8>, CliError> {
    if path == "-" {
        let mut buf = Vec::new();
        stdin
            .read_to_end(&mut buf)
            .map_err(|_| CliError(String::new()))?;
        Ok(buf)
    } else {
        std::fs::read(path).map_err(|_| CliError(format!("cannot read {path}")))
    }
}

fn read_hmac_key(path: &str, stdin: &mut dyn Read) -> Result<Vec<u8>, CliError> {
    let key = read_file(path, stdin)?;
    if key.len() < 32 {
        return Err(CliError(format!(
            "hmac key file {path} holds fewer than 32 bytes"
        )));
    }
    Ok(key)
}

/// Strict-parse `data` (PEL 2.2) and require a JSON object.
///
/// On a parse failure the error is `<parse_prefix>: <code>`; when the
/// parsed value is not an object the error is `not_object_message`.
fn strict_object(
    data: &[u8],
    parse_prefix: &str,
    not_object_message: &str,
) -> Result<Map, CliError> {
    let value = match pel::parse_strict(data) {
        Ok(v) => v,
        Err(e) => {
            return Err(CliError(format!("{parse_prefix}: {}", e.code.as_str())));
        }
    };
    let Value::Object(map) = value else {
        return Err(CliError(not_object_message.to_owned()));
    };
    Ok(map)
}

/// Python `str.splitlines` over `text` (the line breaks of str, not just
/// `\n` and `\r\n`).
fn py_split_lines(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut start = 0usize;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match text[i..].chars().next() {
            Some(
                c @ ('\r' | '\n' | '\u{0b}' | '\u{0c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}'
                | '\u{2028}' | '\u{2029}'),
            ) => {
                let _ = c;
                let len = text[i..].chars().next().unwrap().len_utf8();
                let is_crlf = c == '\r' && bytes.get(i + 1) == Some(&b'\n');
                lines.push(text[start..i].to_owned());
                i += if is_crlf { len + 1 } else { len };
                start = i;
            }
            _ => {
                i += text[i..].chars().next().map_or(1, |c| c.len_utf8());
            }
        }
    }
    if start < text.len() {
        lines.push(text[start..].to_owned());
    }
    lines
}

/// Python `str.strip` (the Unicode White_Space characters).
fn py_strip(text: &str) -> &str {
    let is_ws = |c: char| {
        matches!(
            c,
            ' ' | '\t'
                | '\n'
                | '\x0b'
                | '\x0c'
                | '\r'
                | '\u{1c}'
                | '\u{1d}'
                | '\u{1e}'
                | '\u{85}'
                | '\u{a0}'
                | '\u{1680}'
                | '\u{2000}'
                ..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
        )
    };
    let bytes = text.as_bytes();
    let mut lo = 0usize;
    let mut hi = bytes.len();
    while lo < hi {
        let len = text[lo..].chars().next().map_or(1, |c| c.len_utf8());
        if is_ws(text[lo..].chars().next().unwrap()) {
            lo += len;
        } else {
            break;
        }
    }
    while hi > lo {
        let before = &text[..hi];
        let c = before.chars().next_back().unwrap();
        if is_ws(c) {
            hi -= c.len_utf8();
        } else {
            break;
        }
    }
    &text[lo..hi]
}

/// Load the raw base64url Ed25519 seed from a one-line file (the Python
/// reference's `signing.load_private_key`).
///
/// `Err(None)` is the OSError class (`cannot read {path}`); `Err(Some(_))`
/// is any other failure (`invalid private key file {path}`).
fn load_private_key(path: &str) -> Result<String, Option<String>> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = std::fs::metadata(path).map_err(|_| None)?;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(Some(String::new()));
    }
    let data = std::fs::read(path).map_err(|_| None)?;
    let text = std::str::from_utf8(&data).map_err(|_| Some(String::new()))?;
    let lines = py_split_lines(text);
    if lines.len() != 1 || py_strip(&lines[0]).is_empty() {
        return Err(Some(String::new()));
    }
    let key_text = py_strip(&lines[0]).to_owned();
    signing::b64url_decode(&key_text, Some(32)).map_err(|_| Some(String::new()))?;
    Ok(key_text)
}

/// The current UTC time as a CPL 3.1 timestamp (millisecond precision).
fn utc_now() -> String {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let millis = elapsed.as_secs().saturating_mul(1000) + u64::from(elapsed.subsec_millis());
    let total = elapsed.as_secs();
    let secs = total % 86_400;
    let day = total / 86_400;
    let (y, mo, d) = civil_from_days(day);
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60,
        millis % 1000
    )
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian.
fn civil_from_days(z: u64) -> (u64, u64, u64) {
    let mut z = z as i64 + 719_468;
    if z >= 0 {
    } else {
        z -= 146096;
    }
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    ((y + if m <= 2 { 1 } else { 0 }) as u64, m as u64, d as u64)
}

/// A random UUIDv4 text `xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx` (lowercase
/// hex, y one of 89ab).
fn random_uuid() -> String {
    let mut b = [0u8; 16];
    fill_random(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = |i: usize, n: usize| {
        b[i..i + n]
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
    };
    format!(
        "{}-{}-{}-{}-{}",
        h(0, 4),
        h(4, 2),
        h(6, 2),
        h(8, 2),
        h(10, 6)
    )
}

fn fill_random(bytes: &mut [u8]) {
    getrandom::getrandom(bytes).expect("getrandom failed");
}

/// Create `path` fresh (mode `mode`, umask-proof) and write `bytes` to it.
fn write_new(path: &str, mode: u32, bytes: &[u8]) -> Result<(), CliError> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|_| CliError(format!("cannot write {path}")))?;
    let _ = file
        .set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(|_| ());
    file.write_all(bytes)
        .map_err(|_| CliError(format!("cannot write {path}")))?;
    file.flush()
        .map_err(|_| CliError(format!("cannot write {path}")))?;
    Ok(())
}

fn cmd_hash(
    options: &[(String, String)],
    positionals: &[String],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
) -> Result<i32, CliError> {
    let Some(kind) = positionals.first() else {
        return Err(CliError("missing argument KIND".into()));
    };
    if !HASH_KINDS.contains(&kind.as_str()) {
        return Err(CliError(format!("unknown hash kind {kind}")));
    }
    let file_arg = positionals.get(1).map(String::as_str);
    if opt(options, "--hmac-key-file").is_some() && kind != "prompt" {
        return Err(CliError(
            "option --hmac-key-file is valid only with kind prompt".into(),
        ));
    }
    let mut hmac_key: Option<Vec<u8>> = None;
    if let Some(path) = opt(options, "--hmac-key-file") {
        hmac_key = Some(read_hmac_key(path, stdin)?);
    }
    let data = match file_arg {
        Some(p) => read_file(p, stdin)?,
        None => {
            let mut buf = Vec::new();
            stdin
                .read_to_end(&mut buf)
                .map_err(|_| CliError(String::new()))?;
            buf
        }
    };
    let hash = match kind.as_str() {
        "content" => Ok(pel::content_hash(&data)),
        "prompt" => pel::prompt_hash(&data, hmac_key.as_deref()),
        "parameters" => {
            let obj = strict_object(&data, "invalid JSON", "not a JSON object")?;
            pel::parameters_hash(Some(&obj))
        }
        _ => {
            let record = strict_object(&data, "invalid JSON", "not a JSON object")?;
            if let Some(v) = record.get("integrity") {
                if !v.as_object().is_some() {
                    return Err(CliError("integrity is not an object".into()));
                }
            }
            pel::record_hash(&record)
        }
    };
    let hash = hash.map_err(|e| CliError(format!("invalid JSON: {}", e.code.as_str())))?;
    out_line(stdout, &hash);
    Ok(0)
}

/// `key-id --public-key PK [--legacy-compat]` (PEL 4.2).
fn cmd_key_id(
    options: &[(String, String)],
    flags: &[String],
    stdout: &mut dyn Write,
) -> Result<i32, CliError> {
    let Some(public_key) = opt(options, "--public-key") else {
        return Err(CliError("missing option --public-key".into()));
    };
    let Ok(key_id) = signing::key_id_for(public_key) else {
        return Err(CliError("invalid value for --public-key".into()));
    };
    out_line(stdout, &format!("key_id: {}", jcs(&Value::String(key_id))));
    if flags.iter().any(|f| f == "--legacy-compat") {
        let legacy = signing::legacy_key_id(public_key)
            .map_err(|_| CliError("invalid value for --public-key".into()))?;
        out_line(
            stdout,
            &format!("legacy_key_id: {}", jcs(&Value::String(legacy))),
        );
    }
    Ok(0)
}

fn cmd_keygen(
    options: &[(String, String)],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32, CliError> {
    let Some(out_private) = opt(options, "--out-private") else {
        return Err(CliError("missing option --out-private".into()));
    };
    let Some(out_key_file) = opt(options, "--out-key-file") else {
        return Err(CliError("missing option --out-key-file".into()));
    };
    if out_private.is_empty() || out_private == "-" {
        return Err(CliError("invalid value for --out-private".into()));
    }
    if out_key_file.is_empty() || out_key_file == "-" {
        return Err(CliError("invalid value for --out-key-file".into()));
    }
    if out_private == out_key_file {
        return Err(CliError(
            "--out-private and --out-key-file must differ".into(),
        ));
    }
    let signer_id = opt(options, "--signer-id");
    if signer_id == Some("") {
        return Err(CliError("invalid value for --signer-id".into()));
    }
    let not_before = opt(options, "--not-before");
    if not_before.is_some_and(|t| !signing::is_valid_timestamp(t)) {
        return Err(CliError("invalid value for --not-before".into()));
    }
    let not_after = opt(options, "--not-after");
    if not_after.is_some_and(|t| !signing::is_valid_timestamp(t)) {
        return Err(CliError("invalid value for --not-after".into()));
    }
    if let (Some(nb), Some(na)) = (not_before, not_after) {
        if nb > na {
            return Err(CliError("--not-before is later than --not-after".into()));
        }
    }
    for path in [out_private, out_key_file] {
        if Path::new(path).symlink_metadata().is_ok() {
            return Err(CliError(format!("{path} already exists")));
        }
    }
    let mut seed = [0u8; 32];
    fill_random(&mut seed);
    let private_key = signing::b64url_encode(&seed);
    let public_key = signing::derive_public_key(&private_key)
        .map_err(|e| CliError(format!("internal error: {}", e.code.as_str())))?;
    let key_id = signing::key_id_for(&public_key)
        .map_err(|e| CliError(format!("internal error: {}", e.code.as_str())))?;
    let mut entry = Map::new();
    entry.insert("key_id", Value::String(key_id));
    entry.insert("algorithm", Value::from("ed25519"));
    entry.insert("public_key", Value::from(public_key.as_str()));
    if let Some(s) = signer_id {
        entry.insert("signer_id", Value::from(s));
    }
    if let Some(t) = not_before {
        entry.insert("not_before", Value::from(t));
    }
    if let Some(t) = not_after {
        entry.insert("not_after", Value::from(t));
    }
    let private_bytes = format!("{private_key}\n").into_bytes();
    write_new(out_private, 0o600, &private_bytes)?;
    let key_bytes = match pel::canonicalize(&Value::Array(vec![Value::Object(entry.clone())])) {
        Ok(mut bytes) => {
            bytes.push(b'\n');
            bytes
        }
        Err(_) => {
            let _ = std::fs::remove_file(out_private);
            return Err(CliError(format!("cannot write {out_key_file}")));
        }
    };
    if write_new(out_key_file, 0o600, &key_bytes).is_err() {
        let _ = std::fs::remove_file(out_private);
        return Err(CliError(format!("cannot write {out_key_file}")));
    }
    let _ = stderr;
    out_line(
        stdout,
        &format!("key_id: {}", jcs(entry.get("key_id").unwrap())),
    );
    out_line(
        stdout,
        &format!(
            "private_key_file: {}",
            jcs(&Value::String(out_private.to_owned()))
        ),
    );
    out_line(
        stdout,
        &format!("key_file: {}", jcs(&Value::String(out_key_file.to_owned()))),
    );
    Ok(0)
}

fn parse_spec(data: &[u8], hmac_key_present: bool) -> Result<Map, CliError> {
    let spec = strict_object(data, "invalid spec", "invalid spec: not an object")?;
    for (member, _) in spec.iter() {
        if !SPEC_MEMBERS.contains(&member.as_str()) {
            return Err(CliError("invalid spec: unknown member".into()));
        }
    }
    let content_present = spec.contains_key("content");
    let content_file_present = spec.contains_key("content_file");
    if (content_present && content_file_present) || !(content_present || content_file_present) {
        return Err(CliError("invalid spec: content".into()));
    }
    if content_present && spec.get("content").map_or(true, |v| v.as_str().is_none()) {
        return Err(CliError("invalid spec: content".into()));
    }
    if content_file_present
        && spec
            .get("content_file")
            .map_or(true, |v| v.as_str().is_none())
    {
        return Err(CliError("invalid spec: content".into()));
    }
    for member in ["system_prompt", "input_prompt"] {
        if spec.get(member).is_some_and(|v| v.as_str().is_none()) {
            return Err(CliError(format!("invalid spec: {member}")));
        }
    }
    if let Some(transformation) = spec.get("transformation") {
        let t = transformation.as_object();
        let t = match t {
            Some(t) => t,
            None => return Err(CliError("invalid spec: transformation".into())),
        };
        let parameters_bad = t.get("parameters").is_some_and(|v| v.as_object().is_none());
        if t.contains_key("parameters_hash")
            || parameters_bad
            || (t.contains_key("system_prompt_hash") && spec.contains_key("system_prompt"))
            || (t.contains_key("input_hash") && spec.contains_key("input_prompt"))
            || (t.contains_key("hash_alg") && hmac_key_present)
        {
            return Err(CliError("invalid spec: transformation".into()));
        }
    }
    if let Some(input_refs) = spec.get("input_refs") {
        let list = match input_refs.as_array() {
            Some(list) => list,
            None => return Err(CliError("invalid spec: input_refs".into())),
        };
        for (index, entry_value) in list.iter().enumerate() {
            let entry = match entry_value.as_object() {
                Some(entry) => entry,
                None => return Err(CliError(format!("invalid spec: input_refs/{index}"))),
            };
            let hash_members = REF_HASH_MEMBERS
                .iter()
                .filter(|m| entry.contains_key(m))
                .count();
            if hash_members > 1 {
                return Err(CliError(format!("invalid spec: input_refs/{index}")));
            }
            for member in ["content", "content_file"] {
                if entry.get(member).is_some_and(|v| v.as_str().is_none()) {
                    return Err(CliError(format!("invalid spec: input_refs/{index}")));
                }
            }
            if let Some(record_file) = entry.get("record_file") {
                let extra = entry.iter().any(|(k, _)| k != "record_file");
                if extra || record_file.as_str().is_none() {
                    return Err(CliError(format!("invalid spec: input_refs/{index}")));
                }
            }
        }
    }
    Ok(spec)
}

fn cmd_emit(
    options: &[(String, String)],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
) -> Result<i32, CliError> {
    if opt(options, "--spec").is_none() {
        return Err(CliError("missing option --spec".into()));
    }
    if opt(options, "--sign-key").is_some() && opt(options, "--signer-id").is_none() {
        return Err(CliError("option --sign-key requires --signer-id".into()));
    }
    if opt(options, "--signer-id").is_some() && opt(options, "--sign-key").is_none() {
        return Err(CliError("option --signer-id requires --sign-key".into()));
    }
    if opt(options, "--signed-at").is_some() && opt(options, "--sign-key").is_none() {
        return Err(CliError("option --signed-at requires --sign-key".into()));
    }
    let signer_id = opt(options, "--signer-id");
    if signer_id == Some("") {
        return Err(CliError("invalid value for --signer-id".into()));
    }
    let signed_at = opt(options, "--signed-at");
    if signed_at.is_some_and(|t| !signing::is_valid_timestamp(t)) {
        return Err(CliError("invalid value for --signed-at".into()));
    }

    // Step 1: the signing key.
    let mut seed: Option<String> = None;
    if let Some(sign_key) = opt(options, "--sign-key") {
        seed = Some(match load_private_key(sign_key) {
            Ok(s) => s,
            Err(None) => return Err(CliError(format!("cannot read {sign_key}"))),
            Err(Some(_)) => return Err(CliError(format!("invalid private key file {sign_key}"))),
        });
    }

    // Step 2: the HMAC key file.
    let mut hmac_key: Option<Vec<u8>> = None;
    if let Some(path) = opt(options, "--hmac-key-file") {
        hmac_key = Some(read_hmac_key(path, stdin)?);
    }

    // Step 3: read and validate the spec.
    let spec = parse_spec(
        &read_file(opt(options, "--spec").unwrap(), stdin)?,
        hmac_key.is_some(),
    )?;

    // Step 4: the output content bytes.
    let content: Vec<u8> = if let Some(v) = spec.get("content") {
        v.as_str().unwrap().as_bytes().to_vec()
    } else {
        read_file(spec.get("content_file").unwrap().as_str().unwrap(), stdin)?
    };

    // Step 5: resolve the input references, in order.
    let mut input_refs: Vec<Value> = Vec::new();
    if let Some(list) = spec.get("input_refs").and_then(Value::as_array) {
        for (index, entry_value) in list.iter().enumerate() {
            let entry = entry_value.as_object().unwrap();
            let resolved = if entry.contains_key("content") {
                let mut r = entry.clone();
                r.remove("content");
                let text = entry.get("content").unwrap().as_str().unwrap();
                r.insert("hash", Value::from(pel::content_hash(text)));
                r
            } else if entry.contains_key("content_file") {
                let mut r = entry.clone();
                r.remove("content_file");
                let path = entry.get("content_file").unwrap().as_str().unwrap();
                let bytes = read_file(path, stdin)?;
                r.insert("hash", Value::from(pel::content_hash(&bytes)));
                r
            } else if entry.contains_key("record_file") {
                let path = entry.get("record_file").unwrap().as_str().unwrap();
                let data = match read_file(path, stdin) {
                    Ok(b) => b,
                    Err(e) => {
                        if e.0.starts_with("cannot read") {
                            return Err(e);
                        }
                        return Err(CliError(format!("invalid spec: input_refs/{index}")));
                    }
                };
                let referenced =
                    match strict_object(&data, "invalid spec", "invalid spec: not an object") {
                        Ok(m) => m,
                        Err(e) => {
                            if e.0.starts_with("cannot read") {
                                return Err(e);
                            }
                            return Err(CliError(format!("invalid spec: input_refs/{index}")));
                        }
                    };
                let record_id = referenced.get("record_id").and_then(Value::as_str);
                let ref_integrity = referenced.get("integrity").and_then(Value::as_object);
                let expected = ref_integrity
                    .and_then(|i| i.get("record_hash"))
                    .and_then(Value::as_str);
                let matches = record_id.is_some()
                    && ref_integrity.is_some()
                    && pel::record_hash(&referenced).ok().as_deref() == expected;
                if !matches {
                    return Err(CliError(format!("invalid spec: input_refs/{index}")));
                }
                let mut r = Map::new();
                r.insert("ref_type", Value::from("cpl_record"));
                r.insert("ref_id", Value::from(record_id.unwrap()));
                r.insert("hash", Value::from(expected.unwrap()));
                r
            } else {
                entry.clone()
            };
            input_refs.push(Value::Object(resolved));
        }
    }

    // Step 6: build the record.
    let mut record = Map::new();
    record.insert("cpl_version", Value::from("0.2"));
    record.insert(
        "record_id",
        match spec.get("record_id") {
            Some(v) => v.clone(),
            None => Value::from(format!("cpl:{}", random_uuid())),
        },
    );
    record.insert(
        "timestamp_utc",
        match spec.get("timestamp_utc") {
            Some(v) => v.clone(),
            None => Value::from(utc_now()),
        },
    );
    for member in ["origin", "context", "extensions"] {
        if let Some(v) = spec.get(member) {
            record.insert(member, v.clone());
        }
    }
    record.insert("input_refs", Value::Array(input_refs));
    let mut transformation = match spec.get("transformation") {
        Some(v) => v.as_object().unwrap().clone(),
        None => Map::new(),
    };
    let parameters_hash = if let Some(params) = transformation.get("parameters") {
        pel::parameters_hash(params.as_object())
            .map_err(|e| CliError(format!("invalid spec: {}", e.code.as_str())))?
    } else {
        EMPTY_HASH.to_owned()
    };
    transformation.insert("parameters_hash", Value::from(parameters_hash));
    if hmac_key.is_some() {
        transformation.insert("hash_alg", Value::from("hmac-sha256"));
    }
    if let Some(sp) = spec.get("system_prompt") {
        let hash = pel::prompt_hash(sp.as_str().unwrap(), hmac_key.as_deref())
            .map_err(|e| CliError(format!("invalid spec: {}", e.code.as_str())))?;
        transformation.insert("system_prompt_hash", Value::from(hash));
    }
    if let Some(ip) = spec.get("input_prompt") {
        let hash = pel::prompt_hash(ip.as_str().unwrap(), hmac_key.as_deref())
            .map_err(|e| CliError(format!("invalid spec: {}", e.code.as_str())))?;
        transformation.insert("input_hash", Value::from(hash));
    }
    record.insert("transformation", Value::Object(transformation));
    let mut integrity = Map::new();
    integrity.insert("content_hash", Value::from(pel::content_hash(&content)));
    record.insert("integrity", Value::Object(integrity.clone()));
    let record_hash = pel::record_hash(&record)
        .map_err(|e| CliError(format!("invalid spec: {}", e.code.as_str())))?;
    integrity.insert("record_hash", Value::from(record_hash));
    record.insert("integrity", Value::Object(integrity));

    // Step 7: validate the record we are about to print.
    let canonical = pel::canonicalize(&Value::Object(record.clone()))
        .map_err(|e| CliError(format!("invalid record: {}", e.code.as_str())))?;
    let report = validate_record_bytes(&canonical, Trust::None, None, false);
    if !report.valid {
        let path = report
            .error_path
            .clone()
            .map_or("null".to_owned(), |p| jcs(&Value::String(p)));
        return Err(CliError(format!(
            "invalid record: {} {path}",
            report
                .error_code
                .map(|c| c.as_str())
                .unwrap_or("invalid_record")
        )));
    }

    // Step 8: sign it.
    let record = match (seed.as_deref(), signer_id) {
        (Some(seed), Some(signer)) => signing::sign_record(&record, seed, signer, signed_at)
            .map_err(|e| CliError(format!("invalid record: {}", e.code.as_str())))?,
        _ => record,
    };

    // Step 9: print it.
    let bytes = pel::canonicalize(&Value::Object(record))
        .map_err(|e| CliError(format!("invalid record: {}", e.code.as_str())))?;
    let _ = stdout.write_all(&bytes);
    let _ = stdout.write_all(b"\n");
    let _ = stdout.flush();
    Ok(0)
}

fn cmd_verify(
    options: &[(String, String)],
    flags: &[String],
    positionals: &[String],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32, CliError> {
    let Some(record_arg) = positionals.first() else {
        return Err(CliError("missing argument RECORD".into()));
    };
    let keys_arg = opt(options, "--keys");
    let content_arg = opt(options, "--content");
    let record_opt: Option<&str> = Some(record_arg.as_str());
    let dash_count = [record_opt, keys_arg, content_arg]
        .iter()
        .filter(|a| a.as_deref() == Some("-"))
        .count();
    if dash_count > 1 {
        return Err(CliError("stdin (-) used more than once".into()));
    }
    let record_bytes = read_file(record_arg, stdin)?;
    let keys_bytes = keys_arg.map(|p| read_file(p, stdin)).transpose()?;
    let content_bytes = content_arg.map(|p| read_file(p, stdin)).transpose()?;
    let trust = match &keys_bytes {
        Some(b) => Trust::KeyFile(b),
        None => Trust::None,
    };
    let report = validate_record_bytes(
        &record_bytes,
        trust,
        content_bytes.as_deref(),
        flags.contains(&"--require-signature".to_owned()),
    );
    if flags.contains(&"--json".to_owned()) {
        let bytes = pel::canonicalize(&report.to_value())
            .map_err(|e| CliError(format!("internal error: {}", e.code.as_str())))?;
        let _ = stdout.write_all(&bytes);
        let _ = stdout.write_all(b"\n");
        let _ = stdout.flush();
    } else {
        let value = report.to_value();
        if let Value::Object(map) = &value {
            for (key, v) in map.iter() {
                out_line(stdout, &format!("{key}: {}", jcs(v)));
            }
        }
        let _ = stdout.flush();
    }
    if report
        .error_code
        .is_some_and(|c| c == ErrorCode::InvalidKeyFile)
    {
        // `invalid_key_file` can only come from a key file the caller gave.
        out_line(
            stderr,
            &format!("hornet-cpl: error: invalid key file {}", keys_arg.unwrap()),
        );
        return Ok(2);
    }
    Ok(if report.valid { 0 } else { 1 })
}

fn cmd_bundle(
    options: &[(String, String)],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
) -> Result<i32, CliError> {
    for option in ["--subject", "--store", "--out"] {
        if opt(options, option).is_none() {
            return Err(CliError(format!("missing option {option}")));
        }
    }
    let out = opt(options, "--out").unwrap();
    if out.is_empty() || out == "-" || out.ends_with('/') {
        return Err(CliError("invalid value for --out".into()));
    }
    if opt(options, "--name") == Some("") {
        return Err(CliError("invalid value for --name".into()));
    }
    if opt(options, "--subject") == Some("-") && opt(options, "--keys") == Some("-") {
        return Err(CliError("stdin (-) used more than once".into()));
    }
    if Path::new(out).symlink_metadata().is_ok() {
        return Err(CliError(format!("{out} already exists")));
    }
    let store = opt(options, "--store").unwrap();
    if !std::fs::metadata(store).is_ok_and(|m| m.is_dir()) {
        return Err(CliError(format!("cannot read {store}")));
    }
    let subject = strict_object(
        &read_file(opt(options, "--subject").unwrap(), stdin)?,
        "invalid subject",
        "invalid subject: not an object",
    )?;
    if subject.get("record_id").and_then(Value::as_str).is_none() {
        return Err(CliError("invalid subject: record_id".into()));
    }
    let integrity_ok = subject
        .get("integrity")
        .and_then(Value::as_object)
        .and_then(|i| i.get("content_hash"))
        .and_then(Value::as_str)
        .is_some();
    if !integrity_ok {
        return Err(CliError("invalid subject: integrity".into()));
    }
    let mut keys: Option<Value> = None;
    if let Some(path) = opt(options, "--keys") {
        let data = read_file(path, stdin)?;
        if load_key_file(&data).is_err() {
            return Err(CliError(format!("invalid key file {path}")));
        }
        keys = Some(
            pel::parse_strict(&data).map_err(|_| CliError(format!("invalid key file {path}")))?,
        );
    }
    let mut name = opt(options, "--name").unwrap_or("");
    if opt(options, "--name").is_none() {
        let base = std::path::Path::new(out)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(out);
        name = base;
        if name.ends_with(BUNDLE_SUFFIX) && name.len() > BUNDLE_SUFFIX.len() {
            name = &name[..name.len() - BUNDLE_SUFFIX.len()];
        }
    }
    let store = DirectoryRecordStore::new(store);
    let bundle = match collect(&subject, &store, name, keys.as_ref()) {
        Ok(b) => b,
        Err(CollectError { code, record_id }) => {
            return Err(CliError(format!(
                "cannot collect: {} {}",
                code.as_str(),
                jcs(&Value::String(record_id))
            )))
        }
    };
    let bytes = pel::canonicalize(&bundle)
        .map_err(|e| CliError(format!("cannot write {out}: {}", e.code.as_str())))?;
    let mut bundle_bytes = bytes;
    bundle_bytes.push(b'\n');
    write_new(out, 0o644, &bundle_bytes)?;
    let content_hash = bundle
        .get("subject")
        .and_then(Value::as_object)
        .and_then(|s| s.get("content_hash"))
        .cloned()
        .unwrap_or(Value::Null);
    let records = bundle
        .get("records")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    out_line(
        stdout,
        &format!("bundle_file: {}", jcs(&Value::String(out.to_owned()))),
    );
    out_line(
        stdout,
        &format!("name: {}", jcs(&Value::String(name.to_owned()))),
    );
    out_line(stdout, &format!("content_hash: {}", jcs(&content_hash)));
    out_line(stdout, &format!("records: {records}"));
    Ok(0)
}

fn cmd_verify_chain(
    options: &[(String, String)],
    flags: &[String],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32, CliError> {
    for option in ["--bundle", "--keys"] {
        if opt(options, option).is_none() {
            return Err(CliError(format!("missing option {option}")));
        }
    }
    let mut limits = Limits::default();
    let mut nesting: Option<u64> = None;
    let mut huge: Vec<(&'static str, u64)> = Vec::new();
    for &(option, limit) in LIMIT_OPTIONS {
        if let Some(text) = opt(options, option) {
            let ok = (1..=15).contains(&text.len())
                && text.is_ascii()
                && text.chars().all(|c| c.is_ascii_digit())
                && !text.starts_with('0');
            if !ok {
                return Err(CliError(format!("invalid value for {option}")));
            }
            let value: u64 = text
                .parse()
                .map_err(|_| CliError(format!("invalid value for {option}")))?;
            if limit == "max_nesting_depth" {
                if value > 256 {
                    return Err(CliError("--max-nesting-depth must not exceed 256".into()));
                }
                nesting = Some(value);
            } else if value > 9_007_199_254_740_991 {
                // Above the largest representable limit: unreachable in
                // practice, so apply the largest and restore the given
                // value in the report's limits member.
                limits = limits.with(limit, 9_007_199_254_740_991).unwrap_or(limits);
                huge.push((limit, value));
            } else {
                limits = limits.with(limit, value).unwrap_or(limits);
            }
        }
    }
    if let Some(value) = nesting {
        limits = limits.with("max_nesting_depth", value).unwrap_or(limits);
    }
    let mut accepted = AcceptedProfiles::default();
    if let Some(profile) = opt(options, "--accept-profile") {
        accepted = AcceptedProfiles::from_names(&[profile])
            .ok()
            .filter(|_| profile == "chained-only")
            .ok_or_else(|| CliError("invalid value for --accept-profile".into()))?;
    }
    let scope_options = (
        opt(options, "--scope-extension"),
        opt(options, "--scope-field"),
        opt(options, "--scope-value"),
        opt(options, "--required-signer"),
    );
    let inventory_requested = flags.iter().any(|flag| flag == "--verify-export-inventory");
    let terminal =
        match (
            opt(options, "--expected-terminal-id"),
            opt(options, "--expected-terminal-hash"),
        ) {
            (None, None) => None,
            (Some(id), Some(hash)) if is_record_id(id) && is_sha256_hash(hash) => Some((id, hash)),
            (Some(_), Some(_)) => {
                return Err(CliError(
                    "expected terminal requires a record ID and SHA-256 record hash".into(),
                ))
            }
            _ => return Err(CliError(
                "expected terminal requires --expected-terminal-id and --expected-terminal-hash"
                    .into(),
            )),
        };
    let export_requested = inventory_requested || terminal.is_some();
    if export_requested && opt(options, "--accept-profile").is_some() {
        return Err(CliError(
            "export policy cannot be combined with --accept-profile".into(),
        ));
    }
    let scope = match scope_options {
        (None, None, None, None) => None,
        (None, None, None, Some(signer)) => Some(
            BundleScopePolicy::signer_only(signer).map_err(|message| CliError(message.into()))?,
        ),
        (Some(extension), Some(field), Some(value), signer) => Some(
            BundleScopePolicy::new(extension, field, value, signer)
                .map_err(|message| CliError(message.into()))?,
        ),
        _ => {
            return Err(CliError(
                "scope policy requires --scope-extension, --scope-field and --scope-value".into(),
            ))
        }
    };
    let strict = flags.iter().any(|flag| flag == "--require-checked-content");
    let coverage = strict
        || flags
            .iter()
            .any(|flag| flag == "--include-unchecked-inputs");
    if flags.iter().any(|f| f == "--build-info") {
        out_line(stderr, &format!("hornet-cpl: {}", build_line()));
    }
    let keys_arg = opt(options, "--keys").unwrap();
    let artifact_arg = opt(options, "--artifact");
    let sources: [&Option<&str>; 3] = [
        &Some(opt(options, "--bundle").unwrap()),
        &Some(keys_arg),
        &artifact_arg,
    ];
    if sources.iter().filter(|s| s.as_deref() == Some("-")).count() > 1 {
        return Err(CliError("stdin (-) used more than once".into()));
    }
    let bundle_bytes = read_file(opt(options, "--bundle").unwrap(), stdin)?;
    let keys_bytes = read_file(keys_arg, stdin)?;
    let artifact_bytes = artifact_arg.map(|p| read_file(p, stdin)).transpose()?;
    let trust = Trust::KeyFile(&keys_bytes);
    let artifact = artifact_bytes.as_deref();
    let checked = verify_export_policy(
        &bundle_bytes,
        trust,
        artifact,
        &limits,
        &accepted,
        &ExportPolicy {
            inventory: inventory_requested,
            terminal,
            scope: scope.as_ref(),
            coverage,
        },
    );
    let report = checked.chain;
    let coverage_error = if strict && checked.valid && !report.artifact_checked {
        Some("unchecked_artifact")
    } else if strict
        && checked.valid
        && checked
            .unchecked_inputs
            .as_ref()
            .is_some_and(|inputs| !inputs.is_empty())
    {
        Some("unchecked_inputs")
    } else {
        None
    };
    let valid = checked.valid && coverage_error.is_none();
    let mut value = report.to_value();
    if !huge.is_empty() {
        if let Value::Object(map) = &mut value {
            if let Some(Value::Object(limits_map)) = map.get_mut("limits") {
                for (name, raw) in &huge {
                    limits_map.insert(name.to_owned(), Value::Int(i64::try_from(*raw).unwrap()));
                }
            }
        }
    }
    let as_json = flags.iter().any(|flag| flag == "--json");
    let mut fields = if scope.is_some() || export_requested {
        if !as_json {
            if let Value::Object(chain) = &mut value {
                chain.insert(
                    "records",
                    Value::Int(i64::try_from(report.records.len()).unwrap()),
                );
            }
        }
        let mut outcome = Map::new();
        outcome.insert("chain", value);
        let mut fields = vec!["valid", "chain"];
        if export_requested {
            outcome.insert(
                "inventory",
                checked
                    .inventory
                    .map_or(Value::Null, |result| result.to_value()),
            );
            fields.push("inventory");
        }
        if scope.is_some() {
            outcome.insert(
                "scopePolicy",
                checked
                    .scope
                    .map_or(Value::Null, |result| result.to_value()),
            );
            fields.push("scopePolicy");
        }
        value = Value::Object(outcome);
        fields
    } else {
        CHAIN_SUMMARY.to_vec()
    };
    let Value::Object(map) = &mut value else {
        unreachable!()
    };
    map.insert("valid", Value::Bool(valid));
    if coverage {
        let inputs = checked.unchecked_inputs.map_or(Value::Null, |inputs| {
            Value::Array(
                inputs
                    .into_iter()
                    .map(|input| {
                        let mut entry = Map::new();
                        entry.insert("record_id", Value::String(input.record_id));
                        entry.insert(
                            "input_index",
                            Value::Int(i64::try_from(input.input_index).unwrap()),
                        );
                        entry.insert("ref_type", Value::String(input.ref_type));
                        entry.insert("ref_id", Value::String(input.ref_id));
                        Value::Object(entry)
                    })
                    .collect(),
            )
        });
        map.insert("unchecked_inputs", inputs);
        fields.push("unchecked_inputs");
    }
    if let Some(code) = coverage_error {
        if !fields.contains(&"error_code") {
            fields.push("error_code");
        }
        map.insert("error_code", Value::from(code));
        map.insert("coverage_error", Value::from(code));
        fields.push("coverage_error");
    }
    if as_json {
        let bytes = pel::canonicalize(&value)
            .map_err(|e| CliError(format!("internal error: {}", e.code.as_str())))?;
        let _ = stdout.write_all(&bytes);
        let _ = stdout.write_all(b"\n");
    } else {
        for member in fields {
            let display = if member == "records" {
                report.records.len().to_string()
            } else {
                jcs(map.get(member).unwrap_or(&Value::Null))
            };
            out_line(stdout, &format!("{member}: {display}"));
        }
    }
    let _ = stdout.flush();
    if valid {
        return Ok(0);
    }
    if report
        .error_code
        .is_some_and(|c| c == ErrorCode::InvalidKeyFile)
    {
        out_line(
            stderr,
            &format!("hornet-cpl: error: invalid key file {keys_arg}"),
        );
        return Ok(2);
    }
    Ok(1)
}

/// Dispatch `argv` to a command and return the exit status.
fn dispatch(
    argv: &[String],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let result = if argv.is_empty() {
        Err(CliError("missing command".into()))
    } else {
        let command = argv[0].as_str();
        if command == "-h" || command == "--help" {
            print_help(stdout);
            return 0;
        }
        if command == "--version" || command == "version" {
            let build = argv.get(1).map(String::as_str) == Some("--build");
            if let Some(extra) = argv.get(if build { 2 } else { 1 }) {
                Err(CliError(format!("unexpected argument {extra}")))
            } else {
                let _ = stdout.write_all(version_line().as_bytes());
                if build {
                    out_line(stdout, &build_line());
                }
                let _ = stdout.flush();
                return 0;
            }
        } else if !COMMANDS.contains(&command) {
            Err(CliError(format!("unknown command {command}")))
        } else {
            match scan(command, &argv[1..]) {
                Err(ScanFailure::Help) => {
                    print_help(stdout);
                    return 0;
                }
                Err(ScanFailure::Message(m)) => Err(CliError(m)),
                Ok((options, flags, positionals)) => match command {
                    "hash" => cmd_hash(&options, &positionals, stdin, stdout),
                    "keygen" => cmd_keygen(&options, stdout, stderr),
                    "key-id" => cmd_key_id(&options, &flags, stdout),
                    "emit" => cmd_emit(&options, stdin, stdout),
                    "verify" => cmd_verify(&options, &flags, &positionals, stdin, stdout, stderr),
                    "bundle" => cmd_bundle(&options, stdin, stdout),
                    _ => cmd_verify_chain(&options, &flags, stdin, stdout, stderr),
                },
            }
        }
    };
    match result {
        Ok(code) => code,
        Err(CliError(message)) => {
            if message.is_empty() {
                out_line(stderr, "hornet-cpl: error: internal error");
            } else {
                out_line(stderr, &format!("hornet-cpl: error: {message}"));
            }
            2
        }
    }
}

/// Run the CLI on `argv` (the arguments after the program name) with the
/// given streams and return the exit status.
///
/// This function never panics out: panics and unexpected library errors are
/// reported as `hornet-cpl: error: internal error` with status 2. `Help`
/// prints the help text to stdout with status 0; a `CliError` prints one
/// `hornet-cpl: error: <message>` line to stderr with status 2.
pub fn run(
    argv: &[String],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dispatch(argv, stdin, stdout, stderr)
    }));
    match result {
        Ok(code) => code,
        Err(_) => {
            out_line(stderr, "hornet-cpl: error: internal error");
            2
        }
    }
}

/// Binary entry point: `argv` is `std::env::args_os().skip(1)`; streams are
/// the locked standard streams.
pub fn main() -> i32 {
    let argv: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut stdin = stdin.lock();
    let mut stdout = stdout.lock();
    let mut stderr = stderr.lock();
    run(&argv, &mut stdin, &mut stdout, &mut stderr)
}
