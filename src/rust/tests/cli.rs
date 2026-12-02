//! End-to-end tests for the `hornet-cpl` binary: help and usage errors,
//! `hash`, and the keygen / emit / verify / bundle / verify-chain flow.

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

mod common;

use common::{byte_string, vector};
use hornet_cpl::cli::HELP;
use hornet_cpl::pel;
use hornet_cpl::value::{Map, Value};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_hornet-cpl")
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "hornet-cpl-cli-test-{}-{}-{n}",
        std::process::id(),
        tag
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(dir: &std::path::Path, args: &[&str], stdin: &[u8]) -> (Vec<u8>, String, i32) {
    let mut child = Command::new(bin())
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(stdin).unwrap();
    let output = child.wait_with_output().unwrap();
    (
        output.stdout,
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.code().unwrap(),
    )
}

fn write_file(dir: &std::path::Path, name: &str, bytes: &[u8]) -> String {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    path.to_str().unwrap().to_owned()
}

#[test]
fn version() {
    let dir = temp_dir("version");
    let expected = format!("hornet-cpl {} (cpl 0.2)\n", env!("CARGO_PKG_VERSION"));
    for flag in ["--version", "version"] {
        let (out, err, code) = run(&dir, &[flag], &[]);
        assert_eq!(code, 0);
        assert!(err.is_empty());
        assert_eq!(out, expected.as_bytes());
    }
    let (out, err, code) = run(&dir, &["--version", "x"], &[]);
    assert_eq!(code, 2);
    assert!(out.is_empty());
    assert_eq!(err, "hornet-cpl: error: unexpected argument x\n");
    let (out, err, code) = run(&dir, &["verify", "a.json", "--version"], &[]);
    assert_eq!(code, 2);
    assert!(out.is_empty());
    assert_eq!(err, "hornet-cpl: error: unknown option --version\n");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn help_and_usage_errors() {
    let dir = temp_dir("usage");
    let (out, err, code) = run(&dir, &[], &[]);
    assert_eq!(code, 2);
    assert!(out.is_empty());
    assert_eq!(err, "hornet-cpl: error: missing command\n");

    for flag in ["--help", "-h"] {
        let (out, err, code) = run(&dir, &[flag], &[]);
        assert_eq!(code, 0);
        assert!(err.is_empty());
        assert_eq!(out, HELP.as_bytes());
    }

    let cases: [(&[&str], &str); 8] = [
        (&["hash"], "hornet-cpl: error: missing argument KIND\n"),
        (
            &["hash", "foo"],
            "hornet-cpl: error: unknown hash kind foo\n",
        ),
        (&["sign"], "hornet-cpl: error: unknown command sign\n"),
        (
            &["verify", "a.json", "--json", "--json"],
            "hornet-cpl: error: option --json given twice\n",
        ),
        (
            &["hash", "content", "--hmac-key-file"],
            "hornet-cpl: error: option --hmac-key-file requires a value\n",
        ),
        (
            &["verify", "a.json", "--bogus"],
            "hornet-cpl: error: unknown option --bogus\n",
        ),
        (
            &["bundle", "--subject", "s.json", "--store", "st"],
            "hornet-cpl: error: missing option --out\n",
        ),
        (
            &["keygen", "--out-private", "p"],
            "hornet-cpl: error: missing option --out-key-file\n",
        ),
    ];
    for (args, err) in cases {
        let (out, got, code) = run(&dir, args, &[]);
        assert_eq!(code, 2, "args {args:?}");
        assert!(out.is_empty(), "args {args:?}");
        assert_eq!(got, err, "args {args:?}");
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn hash_command() {
    let dir = temp_dir("hash");
    let data = b"Release 0.2 binds every input by hash.";
    let path = write_file(&dir, "data.txt", data);

    let (out, err, code) = run(&dir, &["hash", "content", &path], &[]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{}\n", pel::content_hash(data)).as_bytes());

    let (out, err, code) = run(&dir, &["hash", "content", "-"], data);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{}\n", pel::content_hash(data)).as_bytes());

    let (out, err, code) = run(&dir, &["hash", "content"], data);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{}\n", pel::content_hash(data)).as_bytes());

    let params = br#"{"temperature":0.5}"#;
    let params_path = write_file(&dir, "params.json", params);
    let parsed = pel::parse_strict(params).unwrap();
    let obj = parsed.as_object().unwrap();
    let (out, err, code) = run(&dir, &["hash", "parameters", &params_path], &[]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        format!("{}\n", pel::parameters_hash(Some(obj)).unwrap()).as_bytes()
    );

    let record = br#"{
        "cpl_version": "0.2",
        "record_id": "cpl:00000001-0000-4000-8000-000000000001",
        "timestamp_utc": "2026-01-19T10:30:00.000Z",
        "origin": {
            "producer_type": "tool",
            "producer_id": "t",
            "producer_version": "1",
            "execution_environment": "local"
        },
        "input_refs": [],
        "transformation": {"operation": "compose", "parameters_hash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        "integrity": {"content_hash": "sha256:296d422e1cf1acee027d1f0dc3c72e0eb85c822137673a6ef75e401653f7f814"}
    }"#;
    let record_path = write_file(&dir, "record.json", record);
    let parsed = pel::parse_strict(record).unwrap();
    let obj = parsed.as_object().unwrap();
    let (out, err, code) = run(&dir, &["hash", "record", &record_path], &[]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        format!("{}\n", pel::record_hash(obj).unwrap()).as_bytes()
    );

    let key = vec![7u8; 32];
    let key_path = write_file(&dir, "hk", &key);
    let (out, err, code) = run(
        &dir,
        &["hash", "prompt", "data.txt", "--hmac-key-file", &key_path],
        &[],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        format!("{}\n", pel::prompt_hash(data, Some(&key)).unwrap()).as_bytes()
    );

    let (out, err, code) = run(&dir, &["hash", "record"], br#"{"integrity": 5}"#);
    assert_eq!(code, 2);
    assert!(out.is_empty());
    assert_eq!(err, "hornet-cpl: error: integrity is not an object\n");

    let (out, err, code) = run(&dir, &["hash", "parameters"], b"[1]");
    assert_eq!(code, 2);
    assert!(out.is_empty());
    assert_eq!(err, "hornet-cpl: error: not a JSON object\n");

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn full_flow_keygen_emit_verify_bundle_verify_chain() {
    let dir = temp_dir("flow");
    use std::os::unix::fs::PermissionsExt;

    // keygen
    let (out, err, code) = run(
        &dir,
        &[
            "keygen",
            "--out-private",
            "k.key",
            "--out-key-file",
            "k.json",
            "--signer-id",
            "s1",
        ],
        &[],
    );
    assert_eq!(code, 0, "{err}");
    let text = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = text.split('\n').collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[3], "");
    assert!(lines[0].starts_with("key_id: \"ed25519:"));
    assert!(lines[0].contains('"'));
    assert_eq!(lines[1], "private_key_file: \"k.key\"");
    assert_eq!(lines[2], "key_file: \"k.json\"");
    let priv_mode = fs::metadata(dir.join("k.key"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(priv_mode & 0o777, 0o600);
    let key_bytes = fs::read(dir.join("k.json")).unwrap();
    let key_doc = pel::parse_strict(&key_bytes).unwrap();
    assert!(key_doc.as_array().is_some());

    // emit an unsigned spec, then a signed record from it.
    let spec = r#"{
        "origin": {
            "producer_type": "tool",
            "producer_id": "t",
            "producer_version": "1",
            "execution_environment": "local"
        },
        "transformation": {
            "operation": "generate",
            "parameters": {"temperature": 0.7}
        },
        "content": "root content"
    }"#;
    let spec_path = write_file(&dir, "spec.json", spec.as_bytes());
    let (out, err, code) = run(&dir, &["emit", "--spec", &spec_path], &[]);
    assert_eq!(code, 0, "{err}");
    fs::write(dir.join("r1.json"), &out).unwrap();

    let (out, err, code) = run(
        &dir,
        &[
            "emit",
            "--spec",
            &spec_path,
            "--sign-key",
            "k.key",
            "--signer-id",
            "s1",
        ],
        &[],
    );
    assert_eq!(code, 0, "{err}");
    fs::write(dir.join("r2.json"), &out).unwrap();
    let signed = pel::parse_strict(&out).unwrap();
    let signed_map = signed.as_object().unwrap();
    let integrity = signed_map.get("integrity").unwrap().as_object().unwrap();
    assert!(integrity.get("signature").is_some());

    // verify the signed record against the generated key file.
    fs::write(dir.join("content.txt"), b"root content").unwrap();
    let (out, err, code) = run(
        &dir,
        &[
            "verify",
            "r2.json",
            "--keys",
            "k.json",
            "--content",
            "content.txt",
            "--require-signature",
            "--json",
        ],
        &[],
    );
    assert_eq!(code, 0, "{err}");
    let report: Map = pel::parse_strict(&out)
        .unwrap()
        .as_object()
        .unwrap()
        .clone();
    assert_eq!(report.get("valid").and_then(Value::as_bool), Some(true));
    assert_eq!(report.get("signed").and_then(Value::as_bool), Some(true));

    // A record signed with the generated key must not verify against a
    // different (empty) key file.
    fs::write(dir.join("other.json"), b"[]").unwrap();
    let (out, err, code) = run(
        &dir,
        &["verify", "r2.json", "--keys", "other.json", "--json"],
        &[],
    );
    assert_eq!(code, 1, "{err}");
    assert!(String::from_utf8_lossy(&out).contains("\"unknown_key\""));

    // The unsigned record fails with a require_signature.
    let (out, err, code) = run(
        &dir,
        &[
            "verify",
            "r1.json",
            "--keys",
            "k.json",
            "--require-signature",
            "--json",
        ],
        &[],
    );
    assert_eq!(code, 1, "{err}");
    assert!(String::from_utf8_lossy(&out).contains("\"signature_missing\""));

    // An invalid key file on stdin exits 2 with the report on stdout.
    let (out, err, code) = run(&dir, &["verify", "r2.json", "--keys", "-"], b"{}");
    assert_eq!(code, 2);
    assert!(!out.is_empty());
    assert_eq!(err, "hornet-cpl: error: invalid key file -\n");

    // bundle: a two-record chain, both records signed with k.json. The
    // unsigned r1 above cannot take part (signature_missing), so the chain
    // starts at a fresh signed record (sa) referenced by a second signed
    // record (r2).
    let spec2 = r#"{
        "origin": {
            "producer_type": "tool",
            "producer_id": "t",
            "producer_version": "1",
            "execution_environment": "local"
        },
        "transformation": {
            "operation": "generate",
            "parameters": {"temperature": 0.7}
        },
        "input_refs": [{"record_file": "sa.json"}],
        "content": "second content"
    }"#;
    let spec2_path = write_file(&dir, "spec2.json", spec2.as_bytes());
    fs::create_dir_all(dir.join("store")).unwrap();
    let (out, err, code) = run(
        &dir,
        &[
            "emit",
            "--spec",
            &spec_path,
            "--sign-key",
            "k.key",
            "--signer-id",
            "s1",
        ],
        &[],
    );
    assert_eq!(code, 0, "{err}");
    fs::write(dir.join("sa.json"), &out).unwrap();
    fs::copy(dir.join("sa.json"), dir.join("store").join("r1.json")).unwrap();
    let (out, err, code) = run(
        &dir,
        &[
            "emit",
            "--spec",
            &spec2_path,
            "--sign-key",
            "k.key",
            "--signer-id",
            "s1",
        ],
        &[],
    );
    assert_eq!(code, 0, "{err}");
    fs::write(dir.join("store").join("r2.json"), &out).unwrap();

    let (out, err, code) = run(
        &dir,
        &[
            "bundle",
            "--subject",
            "store/r2.json",
            "--store",
            "store",
            "-o",
            "chain.provenance.json",
            "--keys",
            "k.json",
        ],
        &[],
    );
    assert_eq!(code, 0, "{err}");
    assert!(
        String::from_utf8_lossy(&out).starts_with("bundle_file: \"chain.provenance.json\"\nname: ")
    );
    assert!(String::from_utf8_lossy(&out).contains("name: \"chain\"\n"));
    let bundle_bytes = fs::read(dir.join("chain.provenance.json")).unwrap();
    let bundle = pel::parse_strict(&bundle_bytes).unwrap();
    assert_eq!(
        bundle
            .as_object()
            .unwrap()
            .get("bundle_version")
            .and_then(Value::as_str),
        Some("0.2")
    );
    assert_eq!(
        bundle
            .as_object()
            .unwrap()
            .get("records")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        2
    );

    // verify-chain against the real artifact: the bundle's terminal record
    // (r2) has content "second content".
    fs::write(dir.join("artifact.txt"), b"second content").unwrap();
    let (out, err, code) = run(
        &dir,
        &[
            "verify-chain",
            "--bundle",
            "chain.provenance.json",
            "--keys",
            "k.json",
            "--artifact",
            "artifact.txt",
            "--json",
        ],
        &[],
    );
    assert_eq!(code, 0, "{err}");
    let report: Map = pel::parse_strict(&out)
        .unwrap()
        .as_object()
        .unwrap()
        .clone();
    assert_eq!(report.get("valid").and_then(Value::as_bool), Some(true));
    assert_eq!(
        report.get("artifact_checked").and_then(Value::as_bool),
        Some(true)
    );

    // A wrong artifact exits 1.
    fs::write(dir.join("wrong.txt"), b"not the artifact").unwrap();
    let (out, err, code) = run(
        &dir,
        &[
            "verify-chain",
            "--bundle",
            "chain.provenance.json",
            "--keys",
            "k.json",
            "--artifact",
            "wrong.txt",
            "--json",
        ],
        &[],
    );
    assert_eq!(code, 1, "{err}");
    assert!(String::from_utf8_lossy(&out).contains("\"artifact_mismatch\""));

    // verify-chain with an invalid key file on stdin exits 2.
    let (out, err, code) = run(
        &dir,
        &[
            "verify-chain",
            "--bundle",
            "chain.provenance.json",
            "--keys",
            "-",
        ],
        b"not a key file",
    );
    assert_eq!(code, 2);
    assert!(!out.is_empty());
    assert_eq!(err, "hornet-cpl: error: invalid key file -\n");

    // A limit that cannot be met exits 1 with the summary, not JSON.
    let (out, err, code) = run(
        &dir,
        &[
            "verify-chain",
            "--bundle",
            "chain.provenance.json",
            "--keys",
            "k.json",
            "--max-records",
            "1",
        ],
        &[],
    );
    assert_eq!(code, 1, "{err}");
    assert!(String::from_utf8_lossy(&out).starts_with("valid: false\n"));
    assert!(String::from_utf8_lossy(&out).contains("records: 0\n"));

    // An invalid limit value is a usage error.
    let (_, err, code) = run(
        &dir,
        &[
            "verify-chain",
            "--bundle",
            "chain.provenance.json",
            "--keys",
            "k.json",
            "--max-nesting-depth",
            "257",
        ],
        &[],
    );
    assert_eq!(code, 2);
    assert_eq!(
        err,
        "hornet-cpl: error: --max-nesting-depth must not exceed 256\n"
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn verify_chain_accept_profile() {
    let dir = temp_dir("accept-profile");
    let v = vector(
        "chain",
        "positive",
        "chain-valid-profile-chained-only-accepted",
    );
    fs::write(
        dir.join("pb.json"),
        byte_string(v.get("bundle").unwrap()).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("pk.json"),
        byte_string(v.get("keys").unwrap()).unwrap(),
    )
    .unwrap();
    let base = [
        "verify-chain",
        "--bundle",
        "pb.json",
        "--keys",
        "pk.json",
        "--json",
    ];
    let (out, err, code) = run(&dir, &base, &[]);
    let report = pel::parse_strict(&out).unwrap();
    assert_eq!(
        report.get("error_code").and_then(Value::as_str),
        Some("profile_not_accepted")
    );
    assert_eq!((err.as_str(), code), ("", 1));

    let mut args = base.to_vec();
    args.extend(["--accept-profile", "chained-only"]);
    let (out, err, code) = run(&dir, &args, &[]);
    let mut expected = pel::canonicalize(v.get("expected").unwrap()).unwrap();
    expected.push(b'\n');
    assert_eq!(out, expected);
    assert_eq!((err.as_str(), code), ("", 0));

    let mut args = base.to_vec();
    args.extend(["--accept-profile", "unsigned"]);
    let (_, err, code) = run(&dir, &args, &[]);
    assert_eq!(
        err,
        "hornet-cpl: error: invalid value for --accept-profile\n"
    );
    assert_eq!(code, 2);
}

#[test]
fn key_id_and_legacy_compat() {
    let dir = temp_dir("key-id");
    let public_key = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"; // RFC 8032 TEST 1
    let (out, err, code) = run(&dir, &["key-id", "--public-key", public_key], &[]);
    assert_eq!(
        (out.as_slice(), err.as_str(), code),
        (
            &b"key_id: \"ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk\"\n"[..],
            "",
            0
        )
    );
    let (out, _, _) = run(
        &dir,
        &["key-id", "--public-key", public_key, "--legacy-compat"],
        &[],
    );
    let text = String::from_utf8(out).unwrap();
    assert_eq!(
        text.split('\n').nth(1),
        Some("legacy_key_id: \"ed25519:If4x36FUomFia_hU\"")
    );
    let (_, err, code) = run(&dir, &["key-id", "--public-key", "AAAA"], &[]);
    assert_eq!(
        (err.as_str(), code),
        ("hornet-cpl: error: invalid value for --public-key\n", 2)
    );
    let (_, err, code) = run(&dir, &["key-id"], &[]);
    assert_eq!(
        (err.as_str(), code),
        ("hornet-cpl: error: missing option --public-key\n", 2)
    );
}

#[test]
fn version_build_and_verify_chain_build_info() {
    let dir = temp_dir("build");
    let (out, err, code) = run(&dir, &["version", "--build"], &[]);
    let text = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = text.split('\n').collect();
    assert!(lines[0].starts_with("hornet-cpl "));
    let parts: Vec<&str> = lines[1].split(' ').collect();
    assert_eq!((parts[0], parts[1]), ("build:", "rust"));
    assert!(parts[2] == "unknown" || parts[2].len() == 40);
    assert_eq!((err.as_str(), code), ("", 0));
    let (_, err, code) = run(&dir, &["version", "--json"], &[]);
    assert_eq!(
        (err.as_str(), code),
        ("hornet-cpl: error: unexpected argument --json\n", 2)
    );
    let v = vector(
        "chain",
        "positive",
        "chain-valid-profile-chained-only-accepted",
    );
    fs::write(
        dir.join("bu.json"),
        byte_string(v.get("bundle").unwrap()).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("ke.json"),
        byte_string(v.get("keys").unwrap()).unwrap(),
    )
    .unwrap();
    let (_, err, _) = run(
        &dir,
        &[
            "verify-chain",
            "--bundle",
            "bu.json",
            "--keys",
            "ke.json",
            "--build-info",
        ],
        &[],
    );
    assert_eq!(
        err,
        format!("{}\n", lines[1].replacen("build:", "hornet-cpl: build:", 1))
    );
}

#[test]
fn verify_chain_scope_preserves_the_cpl_result_and_checks_the_signer() {
    use hornet_cpl::signing;
    let dir = temp_dir("scope");
    let seed = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
    let public_key = signing::derive_public_key(seed).unwrap();
    let key_id = signing::key_id_for(&public_key).unwrap();
    let keys =
        format!(r#"[{{"key_id":"{key_id}","algorithm":"ed25519","public_key":"{public_key}"}}]"#);
    write_file(&dir, "keys.json", keys.as_bytes());

    let spec = br#"{
        "origin":{"producer_type":"tool","producer_id":"scope-test","producer_version":"1",
                  "execution_environment":"local"},
        "transformation":{"operation":"generate"},
        "content":"complete",
        "extensions":{"x-test-scope":{"tenant/id":"alpha"}}
    }"#;
    fs::create_dir_all(dir.join("records")).unwrap();
    write_file(&dir, "seed", seed.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.join("seed"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (record, err, code) = run(
        &dir,
        &[
            "emit",
            "--spec",
            "-",
            "--sign-key",
            "seed",
            "--signer-id",
            "scope-signer",
        ],
        spec,
    );
    assert_eq!((err.as_str(), code), ("", 0));
    write_file(&dir, "records/record.json", &record);
    let (_, err, code) = run(
        &dir,
        &[
            "bundle",
            "--subject",
            "records/record.json",
            "--store",
            "records",
            "--out",
            "bundle.json",
        ],
        &[],
    );
    assert_eq!((err.as_str(), code), ("", 0));
    let base = [
        "verify-chain",
        "--bundle",
        "bundle.json",
        "--keys",
        "keys.json",
        "--json",
    ];
    let (chain, err, code) = run(&dir, &base, &[]);
    assert_eq!((err.as_str(), code), ("", 0));
    let expected_chain = pel::parse_strict(&chain).unwrap();
    let good = [
        "--scope-extension",
        "x-test-scope",
        "--scope-field",
        "tenant/id",
        "--scope-value",
        "alpha",
        "--required-signer",
        "scope-signer",
    ];
    let (out, err, code) = run(&dir, &[base.as_slice(), good.as_slice()].concat(), &[]);
    assert_eq!((err.as_str(), code), ("", 0));
    let out = pel::parse_strict(&out).unwrap();
    assert_eq!(out.get("chain"), Some(&expected_chain));
    assert_eq!(
        out.get("scopePolicy").unwrap().get("valid"),
        Some(&Value::Bool(true))
    );

    let wrong = [
        "--scope-extension",
        "x-test-scope",
        "--scope-field",
        "tenant/id",
        "--scope-value",
        "beta",
    ];
    let (out, err, code) = run(&dir, &[base.as_slice(), wrong.as_slice()].concat(), &[]);
    assert_eq!((err.as_str(), code), ("", 1));
    let out = pel::parse_strict(&out).unwrap();
    let scope = out.get("scopePolicy").unwrap();
    assert_eq!(out.get("chain"), Some(&expected_chain));
    assert_eq!(
        scope.get("errorCode").and_then(Value::as_str),
        Some("extension_mismatch")
    );
    assert_eq!(
        scope.get("errorPath").and_then(Value::as_str),
        Some("/records/0/extensions/x-test-scope/tenant~1id")
    );
    let (out, err, code) = run(
        &dir,
        &[base.as_slice(), &["--required-signer", "scope-signer"]].concat(),
        &[],
    );
    assert_eq!(code, 0);
    assert!(err.is_empty());
    let signer_only = pel::parse_strict(out.as_bytes()).unwrap();
    assert_eq!(signer_only.get("valid"), Some(&Value::Bool(true)));
    fs::remove_dir_all(&dir).unwrap();
}
