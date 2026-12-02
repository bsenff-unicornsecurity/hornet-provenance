"""
Tests for the hornet-cpl command-line interface v0.2 (hornet_cpl.cli).

The CLI is exercised the way operators and CI use it: as the
``python -m hornet_cpl.cli`` subprocess, with bytes on stdin and bytes on
stdout/stderr. Fixtures are built at run time from the normative spec
(documents of docs/specs/CPL.md 3.8 Examples A and B and docs/specs/PEL.md
5.1) plus the RFC 8032 TEST 1 seed stored as a 0o600 key file.
"""

import base64
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from hornet_cpl import CPLEmitter, SIGNING_AVAILABLE, Signer, chain, pel, signing, trust

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src" / "python"
_FENCE = "```"
CPL_TEXT = (REPO_ROOT / "docs" / "specs" / "CPL.md").read_text(encoding="utf-8")
PEL_TEXT = (REPO_ROOT / "docs" / "specs" / "PEL.md").read_text(encoding="utf-8")

TEST1_SEED_HEX = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
HMAC_KEY = bytes(range(32, 72))
PROMPT = b"You are terse."
USER_INPUT = "Summarize the release notes."
CONTENT_A = b"Release 0.2 binds every input by hash."
CONTENT_B = b"Release 0.2 binds every input by hash. No search results were found."

HELP_TEXT = (
    "usage: hornet-cpl <command> [arguments]\n"
    "\n"
    "commands:\n"
    "  hash KIND [FILE|-] [--hmac-key-file F]\n"
    "      print the PEL hash of FILE (default stdin); KIND is content, parameters, record or prompt\n"
    "  keygen --out-private F --out-key-file F [--signer-id S] [--not-before T] [--not-after T]\n"
    "      create an Ed25519 private key file (mode 0600) and a PEL 5.1 key file\n"
    "  key-id --public-key PK [--legacy-compat]\n"
    "      print the key_id of a public key (PEL 4.2), and its legacy v0.1 identifier\n"
    "  emit --spec F|- [--sign-key F --signer-id S [--signed-at T]] [--hmac-key-file F]\n"
    "      build a CPL record from a JSON spec and print it (JCS) on stdout\n"
    "  verify RECORD|- [--keys F] [--content F|-] [--require-signature] [--json]\n"
    "      verify a record (PEL 5.2) and print the PEL 5.3 report\n"
    "  bundle --subject F|- --store DIR (-o|--out) F [--name N] [--keys F|-]\n"
    "      collect a record and its ancestry from DIR into a new CPL 5.1 bundle file\n"
    "  verify-chain --bundle F|- --keys F|- [--artifact F|-] [--max-LIMIT N]...\n"
    "               [--accept-profile chained-only] [--build-info] [--json]\n"
    "               [--scope-extension X --scope-field F --scope-value V [--required-signer S]]\n"
    "               [--expected-terminal-id ID --expected-terminal-hash HASH]\n"
    "               [--verify-export-inventory] [--include-unchecked-inputs] [--require-checked-content]\n"
    "      verify a bundle (CPL 5.4) and print the CPL 4.6 report; LIMIT is one of\n"
    "      bundle-bytes, records, record-bytes, input-refs, nesting-depth (CPL 4.4);\n"
    "      --accept-profile chained-only accepts unsigned records that declare it (CPL 3.14)\n"
    "      --require-checked-content requires --artifact and rejects any external input references\n"
    "  --version (or version) [--build]\n"
    "      print the SDK version and the CPL version, and with --build the source commit\n"
    "\n"
    "exit status: 0 success or valid, 1 verification failed, 2 usage, input or I/O error\n"
)


def _section(text: str, start: str, stop: str) -> str:
    """Return the spec section between two ``###`` headers."""
    return text.split("### " + start)[1].split("### " + stop)[0]


def _json_blocks(text: str, start: str, stop: str) -> list[str]:
    """Return the fenced json blocks of one spec section, in order."""
    return re.findall(_FENCE + "json\n(.*?)" + _FENCE, _section(text, start, stop), re.DOTALL)


EXAMPLE_A = json.loads(_json_blocks(CPL_TEXT, "3.8", "3.9")[0])
EXAMPLE_B = json.loads(_json_blocks(CPL_TEXT, "3.8", "3.9")[1])
KEY_FILE_TEXT = _json_blocks(PEL_TEXT, "5.1", "5.2")[0]

#: Example A without its signature (what an unsigned emit must print).
UNSIGNED_A = json.loads(json.dumps(EXAMPLE_A))
del UNSIGNED_A["integrity"]["signature"]


def _jcs(value: object) -> str:
    """Return the JCS encoding of *value* (a decoded string)."""
    return pel.canonicalize(value).decode("utf-8")


def _write(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.write_bytes(data)
    os.chmod(path, mode)


@pytest.fixture()
def ws(tmp_path: Path) -> Path:
    """A workspace holding the spec documents, keys and emit specs."""
    a_text, b_text = _json_blocks(CPL_TEXT, "3.8", "3.9")
    _write(tmp_path / "A.json", a_text.encode("utf-8"))
    _write(tmp_path / "B.json", b_text.encode("utf-8"))
    _write(tmp_path / "keys.json", KEY_FILE_TEXT.encode("utf-8"))
    _write(tmp_path / "a.txt", CONTENT_A)
    _write(tmp_path / "b.txt", CONTENT_B)
    _write(tmp_path / "u.txt", USER_INPUT.encode("utf-8"))
    _write(tmp_path / "hk", HMAC_KEY)
    _write(tmp_path / "short", HMAC_KEY[:31])
    seed = base64.urlsafe_b64encode(bytes.fromhex(TEST1_SEED_HEX)).rstrip(b"=").decode("ascii")
    _write(tmp_path / "test1.key", (seed + "\n").encode("ascii"), 0o600)
    _write(tmp_path / "loose.key", (seed + "\n").encode("ascii"), 0o644)
    _write(tmp_path / "U.json", json.dumps(UNSIGNED_A, indent=2).encode("utf-8"))
    tampered = json.loads(json.dumps(EXAMPLE_A))
    tampered["context"]["models_used"] = ["other@1"]
    _write(tmp_path / "T.json", json.dumps(tampered).encode("utf-8"))
    _write(tmp_path / "nan.json", b'{"a":NaN}')
    _write(tmp_path / "arr.json", b"[1]")
    _write(tmp_path / "bom.json", b"\xef\xbb\xbf" + a_text.encode("utf-8"))
    other = [dict(json.loads(KEY_FILE_TEXT)[0], signer_id="other")]
    _write(tmp_path / "other.json", json.dumps(other).encode("utf-8"))

    origin = {k: EXAMPLE_A[k] for k in ("record_id", "timestamp_utc", "origin", "context")}
    spec_a = dict(
        origin,
        input_refs=[{"ref_type": "user_input", "ref_id": "request:abc123", "content": USER_INPUT}],
        transformation={
            "operation": "generate",
            "parameters": {"temperature": 0.7, "max_tokens": 256},
        },
        content_file="a.txt",
    )
    spec_b = {
        k: EXAMPLE_B[k] for k in ("record_id", "timestamp_utc", "origin", "context", "extensions")
    }
    spec_b.update(
        input_refs=[
            {"record_file": "A.json"},
            {"ref_type": "tool_result", "ref_id": "search:query123", "content": '{"results":[]}'},
        ],
        transformation={
            "operation": "compose",
            "description": EXAMPLE_B["transformation"]["description"],
        },
        content=CONTENT_B.decode("utf-8"),
    )
    spec_p = dict(
        origin,
        input_refs=[{"ref_type": "document", "ref_id": "doc:1", "content_file": "u.txt"}],
        transformation={"operation": "summarize", "hash_key_id": "k1"},
        system_prompt=PROMPT.decode("utf-8"),
        input_prompt=USER_INPUT,
        content="x",
    )
    specs = {
        "sA.json": spec_a,
        "sB.json": spec_b,
        "sP.json": spec_p,
        "sO.json": dict(spec_a, origin=None),
        "sN.json": {k: v for k, v in spec_a.items() if k != "origin"},
        "sE.json": dict(spec_a, extensions={}),
        "sU.json": dict(spec_a, cpl_version="0.2"),
        "sC.json": dict(spec_a, content="x"),
        "sC5.json": dict({k: v for k, v in spec_a.items() if k != "content_file"}, content=5),
        "sT.json": dict(
            spec_a, transformation={"operation": "generate", "parameters_hash": pel.EMPTY_HASH}
        ),
        "sTP.json": dict(spec_a, transformation={"operation": "generate", "parameters": [1]}),
        "sR.json": dict(spec_a, input_refs={}),
        "sR0.json": dict(spec_a, input_refs=[{"record_file": "A.json", "ref_type": "cpl_record"}]),
        "sR1.json": dict(
            spec_a,
            input_refs=[
                {"record_file": "A.json"},
                {"ref_type": "document", "ref_id": "d", "hash": pel.EMPTY_HASH, "content": "x"},
            ],
        ),
        "sRT.json": dict(spec_a, input_refs=[{"record_file": "T.json"}]),
        "sCF.json": dict(spec_a, content_file="nothere.txt"),
        "sSP.json": dict(spec_p, system_prompt=7),
        "sAL.json": dict(
            spec_p,
            transformation={"operation": "summarize", "hash_key_id": "k1", "hash_alg": "sha256"},
        ),
        "sHK.json": dict(spec_p, transformation={"operation": "summarize"}),
        "sQ.json": dict(spec_p, transformation={"operation": "summarize"}),
    }
    for name, spec in specs.items():
        _write(tmp_path / name, json.dumps(spec, ensure_ascii=False).encode("utf-8"))
    return tmp_path


def _run(ws: Path, args: list[str], stdin: bytes = b"") -> tuple[int, bytes, bytes]:
    """Run the CLI as a subprocess in *ws* and return (rc, stdout, stderr)."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_ROOT)
    proc = subprocess.run(
        [sys.executable, "-m", "hornet_cpl.cli", *args],
        input=stdin,
        cwd=ws,
        env=env,
        capture_output=True,
        timeout=120,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _err(ws: Path, args: list[str], message: str, stdin: bytes = b"") -> None:
    """Assert the CLI exits 2 with the exact one-line error and empty stdout."""
    rc, out, err = _run(ws, args, stdin)
    assert rc == 2, (rc, out, err)
    assert out == b"", (out, err)
    assert err.decode("utf-8").split("\n")[0] == f"hornet-cpl: error: {message}", err


def _report_lines(report: dict[str, Any]) -> bytes:
    """The seven-line human-readable report of a verify run."""
    return "".join(f"{key}: {_jcs(value)}\n" for key, value in report.items()).encode("utf-8")


def test_version(ws: Path) -> None:
    version = re.search(
        r'^version = "([^"\n]+)"$', (SRC_ROOT / "pyproject.toml").read_text(), re.MULTILINE
    )
    assert version is not None
    expected = f"hornet-cpl {version.group(1)} (cpl 0.2)\n".encode("ascii")
    for argv in (["--version"], ["version"]):
        assert _run(ws, argv) == (0, expected, b""), argv
    _err(ws, ["--version", "x"], "unexpected argument x")
    _err(ws, ["version", "--json"], "unexpected argument --json")
    _err(ws, ["verify", "A.json", "--version"], "unknown option --version")


def test_help_and_usage_errors(ws: Path) -> None:
    for argv in (
        ["-h"],
        ["--help"],
        ["verify", "A.json", "--help"],
        ["bundle", "--subject", "x", "-h"],
        ["verify-chain", "--help"],
    ):
        rc, out, err = _run(ws, argv)
        assert (rc, out, err) == (0, HELP_TEXT.encode("utf-8"), b""), argv
    _err(ws, [], "missing command")
    _err(ws, ["sign"], "unknown command sign")
    _err(ws, ["verify_chain"], "unknown command verify_chain")
    _err(ws, ["verify", "A.json", "-o", "x"], "unknown option -o")
    _err(
        ws,
        ["bundle", "--subject", "B.json", "--store", "st", "-o", "x", "--out", "y"],
        "option --out given twice",
    )
    _err(ws, ["--json"], "unknown command --json")
    _err(ws, ["hash"], "missing argument KIND")
    _err(ws, ["hash", "foo"], "unknown hash kind foo")
    _err(ws, ["hash", "content", "a.txt", "x"], "unexpected argument x")
    _err(ws, ["hash", "prompt", "--hmac-key-file"], "option --hmac-key-file requires a value")
    _err(
        ws,
        ["hash", "prompt", "--hmac-key-file", "hk", "--hmac-key-file", "hk"],
        "option --hmac-key-file given twice",
    )
    _err(ws, ["hash", "content", "--json"], "unknown option --json")
    _err(ws, ["emit", "--bogus", "-h"], "unknown option --bogus")
    _err(ws, ["emit"], "missing option --spec")
    _err(ws, ["verify"], "missing argument RECORD")
    _err(ws, ["verify", "A.json", "B.json"], "unexpected argument B.json")
    _err(ws, ["verify", "A.json", "--json", "--json"], "option --json given twice")


def test_hash_content(ws: Path) -> None:
    expected = EXAMPLE_A["integrity"]["content_hash"]
    assert _run(ws, ["hash", "content", "a.txt"])[1] == (expected + "\n").encode("ascii")
    assert _run(ws, ["hash", "content"], stdin=CONTENT_A)[1] == (expected + "\n").encode("ascii")
    assert _run(ws, ["hash", "content", "-"], stdin=b"")[1] == (pel.EMPTY_HASH + "\n").encode(
        "ascii"
    )
    _err(ws, ["hash", "content", "nope.json"], "cannot read nope.json")
    _err(
        ws,
        ["hash", "content", "a.txt", "--hmac-key-file", "hk"],
        "option --hmac-key-file is valid only with kind prompt",
    )


def test_hash_parameters(ws: Path) -> None:
    params = {"temperature": 1.0, "max_tokens": 256}
    _write(ws / "p.json", json.dumps(params).encode("utf-8"))
    expected = pel.parameters_hash(json.loads(json.dumps(params)))
    assert _run(ws, ["hash", "parameters", "p.json"])[1] == (expected + "\n").encode("ascii")
    assert _run(ws, ["hash", "parameters", "-"], stdin=b"{}")[1] == (
        pel.parameters_hash({}) + "\n"
    ).encode("ascii")
    _err(ws, ["hash", "parameters"], "not a JSON object", stdin=b"[1]")
    _err(ws, ["hash", "parameters", "nan.json"], "invalid JSON: number_not_finite")


def test_hash_record(ws: Path) -> None:
    expected = EXAMPLE_A["integrity"]["record_hash"]
    assert _run(ws, ["hash", "record", "A.json"])[1] == (expected + "\n").encode("ascii")
    assert _run(ws, ["hash", "record", "U.json"])[1] == (expected + "\n").encode("ascii")
    expected_b = EXAMPLE_B["integrity"]["record_hash"]
    assert _run(ws, ["hash", "record", "-"], stdin=(ws / "B.json").read_bytes())[1] == (
        expected_b + "\n"
    ).encode("ascii")
    _err(ws, ["hash", "record"], "integrity is not an object", stdin=b'{"integrity":5}')
    _err(ws, ["hash", "record", "bom.json"], "invalid JSON: invalid_json")
    _err(ws, ["hash", "record", "nope.json"], "cannot read nope.json")


def test_hash_prompt(ws: Path) -> None:
    expected = EXAMPLE_A["input_refs"][0]["hash"]
    assert _run(ws, ["hash", "prompt", "u.txt"])[1] == (expected + "\n").encode("ascii")
    keyed = pel.prompt_hash(USER_INPUT.encode("utf-8"), HMAC_KEY)
    assert _run(ws, ["hash", "prompt", "u.txt", "--hmac-key-file", "hk"])[1] == (
        keyed + "\n"
    ).encode("ascii")
    assert keyed.startswith("hmac-sha256:")
    _err(
        ws,
        ["hash", "prompt", "u.txt", "--hmac-key-file", "short"],
        "hmac key file short holds fewer than 32 bytes",
    )
    _err(ws, ["hash", "prompt", "nope.txt"], "cannot read nope.txt")


def test_verify_examples_human_and_json(ws: Path) -> None:
    report = {
        "valid": True,
        "error_code": None,
        "error_path": None,
        "record_hash": EXAMPLE_A["integrity"]["record_hash"],
        "signed": True,
        "key_id": json.loads(KEY_FILE_TEXT)[0]["key_id"],
        "warnings": [],
    }
    rc, out, err = _run(ws, ["verify", "A.json", "--keys", "keys.json"])
    assert (rc, err) == (0, b""), (rc, err)
    assert out == _report_lines(report), out
    report_b = dict(report, record_hash=EXAMPLE_B["integrity"]["record_hash"])
    rc, out, err = _run(ws, ["verify", "B.json", "--keys", "keys.json", "--json"])
    assert (rc, err) == (0, b""), (rc, err)
    assert out == (pel.canonicalize(report_b) + b"\n"), out
    rc, out, err = _run(
        ws, ["verify", "-", "--keys", "keys.json"], stdin=(ws / "A.json").read_bytes()
    )
    assert (rc, err) == (0, b""), (rc, err)
    assert out == _report_lines(report), out


def test_verify_failures(ws: Path) -> None:
    # No trust: the signature cannot be checked, but the record is unsigned-valid.
    rc, out, err = _run(ws, ["verify", "A.json"])
    assert rc == 1 and err == b"", (rc, out, err)
    assert out.split(b"\n")[0] == b"valid: false", out
    # A tampered record fails its record hash step.
    rc, out, err = _run(ws, ["verify", "T.json", "--keys", "keys.json"])
    assert rc == 1 and err == b"", (rc, out, err)
    assert b'error_code: "record_hash_mismatch"' in out, out
    # An unsigned record with a signature required fails with signature_missing.
    rc, out, err = _run(ws, ["verify", "U.json", "--require-signature"])
    assert rc == 1 and err == b"", (rc, out, err)
    assert b'error_code: "signature_missing"' in out, out
    rc, out, err = _run(ws, ["verify", "U.json"])
    assert rc == 0, (rc, out, err)
    # Content that does not match the content hash fails.
    rc, out, err = _run(ws, ["verify", "A.json", "--keys", "keys.json", "--content", "b.txt"])
    assert rc == 1 and err == b"", (rc, out, err)
    assert b'error_code: "content_hash_mismatch"' in out, out
    # The right content plus a signature requirement verifies.
    rc, out, err = _run(
        ws, ["verify", "A.json", "--keys", "keys.json", "--content", "a.txt", "--require-signature"]
    )
    assert rc == 0 and out.startswith(b"valid: true"), (rc, out, err)
    # A record signed by another pinned signer fails.
    rc, out, err = _run(ws, ["verify", "A.json", "--keys", "other.json"])
    assert rc == 1 and err == b"", (rc, out, err)
    assert b'error_code: "signer_mismatch"' in out, out
    _err(ws, ["verify", "nope.json"], "cannot read nope.json")
    _err(ws, ["verify", "A.json", "--keys", "nokeys.json"], "cannot read nokeys.json")
    _err(ws, ["verify", "-", "--keys", "-"], "stdin (-) used more than once")


def test_verify_bad_key_file(ws: Path) -> None:
    rc, out, err = _run(ws, ["verify", "A.json", "--keys", "A.json"])
    assert rc == 2, (rc, out, err)
    assert out.split(b"\n")[0] == b"valid: false", out
    assert b'error_code: "invalid_key_file"' in out, out
    assert err.decode("utf-8").split("\n")[0] == "hornet-cpl: error: invalid key file A.json", err
    rc, out, err = _run(ws, ["verify", "A.json", "--keys", "A.json", "--json"])
    assert rc == 2, (rc, out, err)
    assert (
        out
        == pel.canonicalize(
            {
                "valid": False,
                "error_code": "invalid_key_file",
                "error_path": None,
                "record_hash": None,
                "signed": False,
                "key_id": None,
                "warnings": [],
            }
        )
        + b"\n"
    ), out
    assert err.decode("utf-8").split("\n")[0] == "hornet-cpl: error: invalid key file A.json", err


def test_emit_reproduces_examples(ws: Path) -> None:
    signed = [
        "--sign-key",
        "test1.key",
        "--signer-id",
        "example-signer",
        "--signed-at",
        "2026-01-19T10:30:00.250Z",
    ]
    rc, out, err = _run(ws, ["emit", "--spec", "sA.json", *signed])
    assert (rc, err) == (0, b""), (rc, out, err)
    assert out == pel.canonicalize(EXAMPLE_A) + b"\n", out
    # The unsigned spec prints Example A without its signature, byte for byte.
    rc, out, err = _run(ws, ["emit", "--spec", "sA.json"])
    assert (rc, err) == (0, b""), (rc, out, err)
    assert out == pel.canonicalize(UNSIGNED_A) + b"\n", out
    # Example B comes from a record_file ref (Example A on disk) and a content string.
    signed_b = [
        "--sign-key",
        "test1.key",
        "--signer-id",
        "example-signer",
        "--signed-at",
        "2026-01-20T09:00:00.000Z",
    ]
    rc, out, err = _run(ws, ["emit", "--spec", "sB.json", *signed_b])
    assert (rc, err) == (0, b""), (rc, out, err)
    assert out == pel.canonicalize(EXAMPLE_B) + b"\n", out
    # The same spec read from stdin.
    rc, out, err = _run(
        ws,
        ["emit", "--spec", "-"],
        stdin=json.dumps(json.loads((ws / "sA.json").read_bytes())).encode("utf-8"),
    )
    assert (rc, err) == (0, b""), (rc, out, err)
    assert out == pel.canonicalize(UNSIGNED_A) + b"\n", out


def test_emit_spec_errors(ws: Path) -> None:
    cases = [
        ("arr.json", "not an object"),
        ("nan.json", "number_not_finite"),
        ("bom.json", "invalid_json"),
        ("sU.json", "unknown member"),
        ("sC.json", "content"),
        ("sC5.json", "content"),
        ("sSP.json", "system_prompt"),
        ("sT.json", "transformation"),
        ("sTP.json", "transformation"),
        ("sR.json", "input_refs"),
        ("sR0.json", "input_refs/0"),
        ("sR1.json", "input_refs/1"),
        ("sRT.json", "input_refs/0"),
    ]
    for name, member in cases:
        _err(ws, ["emit", "--spec", name], f"invalid spec: {member}")
    _err(
        ws, ["emit", "--spec", "sAL.json", "--hmac-key-file", "hk"], "invalid spec: transformation"
    )
    _err(ws, ["emit", "--spec", "sCF.json"], "cannot read nothere.txt")
    _err(ws, ["emit", "--spec", "nothere.json"], "cannot read nothere.json")
    _err(
        ws,
        ["emit", "--spec", "sP.json", "--hmac-key-file", "short"],
        "hmac key file short holds fewer than 32 bytes",
    )
    # Spec-level errors beat record-level ones (missing origin).
    _err(ws, ["emit", "--spec", "sN.json"], 'invalid record: missing_field "/origin"')
    _err(ws, ["emit", "--spec", "sO.json"], 'invalid record: invalid_field "/origin"')
    _err(ws, ["emit", "--spec", "sE.json"], 'invalid record: invalid_field "/extensions"')
    _err(
        ws,
        ["emit", "--spec", "sP.json"],
        'invalid record: invalid_field "/transformation/hash_key_id"',
    )


def test_emit_hmac_key_never_prints_prompts(ws: Path) -> None:
    origin = {k: EXAMPLE_A[k] for k in ("record_id", "timestamp_utc", "origin", "context")}
    transformation = {
        "operation": "summarize",
        "parameters_hash": pel.EMPTY_HASH,
        "hash_alg": "hmac-sha256",
        "hash_key_id": "k1",
        "system_prompt_hash": pel.prompt_hash(PROMPT, HMAC_KEY),
        "input_hash": pel.prompt_hash(USER_INPUT.encode("utf-8"), HMAC_KEY),
    }
    record = dict(
        origin,
        cpl_version="0.2",
        input_refs=[
            {
                "ref_type": "document",
                "ref_id": "doc:1",
                "hash": pel.content_hash(USER_INPUT.encode("utf-8")),
            }
        ],
        transformation=transformation,
        integrity={"content_hash": pel.content_hash(b"x")},
    )
    record["integrity"]["record_hash"] = pel.record_hash(record)
    rc, out, err = _run(ws, ["emit", "--spec", "sP.json", "--hmac-key-file", "hk"])
    assert (rc, err) == (0, b""), (rc, out, err)
    assert out == pel.canonicalize(record) + b"\n", out
    assert PROMPT not in out
    assert USER_INPUT.encode("utf-8") not in out
    # Without a key the prompt hashes are plain content hashes and no hash_alg is added.
    plain = json.loads(json.dumps(record))
    plain["transformation"]["system_prompt_hash"] = pel.prompt_hash(PROMPT)
    plain["transformation"]["input_hash"] = pel.prompt_hash(USER_INPUT.encode("utf-8"))
    del plain["transformation"]["hash_alg"]
    del plain["transformation"]["hash_key_id"]
    plain["integrity"]["record_hash"] = pel.record_hash(plain)
    rc, out, err = _run(ws, ["emit", "--spec", "sQ.json"])
    assert (rc, err) == (0, b""), (rc, out, err)
    assert out == pel.canonicalize(plain) + b"\n", out
    # A keyed emit without a hash_key_id is an invalid record.
    _err(
        ws,
        ["emit", "--spec", "sHK.json", "--hmac-key-file", "hk"],
        'invalid record: invalid_field "/transformation/hash_key_id"',
    )


def test_emit_signing_key_errors(ws: Path) -> None:
    _err(
        ws,
        ["emit", "--spec", "sA.json", "--sign-key", "test1.key"],
        "option --sign-key requires --signer-id",
    )
    _err(
        ws,
        ["emit", "--spec", "sA.json", "--signer-id", "s"],
        "option --signer-id requires --sign-key",
    )
    _err(
        ws,
        ["emit", "--spec", "sA.json", "--signed-at", "2026-01-19T10:30:00.250Z"],
        "option --signed-at requires --sign-key",
    )
    _err(
        ws,
        [
            "emit",
            "--spec",
            "sA.json",
            "--sign-key",
            "test1.key",
            "--signer-id",
            "s",
            "--signed-at",
            "bad-ts",
        ],
        "invalid value for --signed-at",
    )
    _err(
        ws,
        ["emit", "--spec", "sA.json", "--sign-key", "test1.key", "--signer-id", ""],
        "invalid value for --signer-id",
    )
    if SIGNING_AVAILABLE:
        if os.name != "nt":
            _err(
                ws,
                ["emit", "--spec", "sA.json", "--sign-key", "loose.key", "--signer-id", "s"],
                "invalid private key file loose.key",
            )
        _err(
            ws,
            ["emit", "--spec", "sA.json", "--sign-key", "missing.key", "--signer-id", "s"],
            "cannot read missing.key",
        )
        _err(
            ws,
            ["emit", "--spec", "sA.json", "--sign-key", "a.txt", "--signer-id", "s"],
            "invalid private key file a.txt",
        )


def test_keygen_usage_errors(ws: Path) -> None:
    base = ["keygen", "--out-private", "g.key", "--out-key-file", "g.json"]
    _err(ws, ["keygen"], "missing option --out-private")
    _err(ws, ["keygen", "--out-private", "g.key"], "missing option --out-key-file")
    _err(
        ws,
        ["keygen", "--out-key-file", "g.json", "--out-private", "-"],
        "invalid value for --out-private",
    )
    _err(
        ws,
        ["keygen", "--out-private", "g.key", "--out-key-file", "g.key"],
        "--out-private and --out-key-file must differ",
    )
    _err(ws, [*base, "--signer-id", ""], "invalid value for --signer-id")
    _err(ws, [*base, "--not-before", "2026-01-01"], "invalid value for --not-before")
    _err(ws, [*base, "--not-after", "2026-01-01"], "invalid value for --not-after")
    _err(
        ws,
        [
            "keygen",
            "--out-private",
            "g.key",
            "--out-key-file",
            "g.json",
            "--not-before",
            "2026-12-31T23:59:59.999Z",
            "--not-after",
            "2026-01-01T00:00:00.000Z",
        ],
        "--not-before is later than --not-after",
    )
    _err(
        ws,
        ["keygen", "--out-private", "A.json", "--out-key-file", "n.json"],
        "A.json already exists",
    )
    _err(
        ws,
        ["keygen", "--out-private", "n.key", "--out-key-file", "keys.json"],
        "keys.json already exists",
    )
    link = ws / "dangle.key"
    os.symlink(ws / "nowhere", link)
    _err(
        ws,
        ["keygen", "--out-private", "dangle.key", "--out-key-file", "g.json"],
        "dangle.key already exists",
    )


@pytest.mark.skipif(not SIGNING_AVAILABLE, reason="cryptography not available")
def test_keygen_creates_files(ws: Path) -> None:
    rc, out, err = _run(
        ws,
        [
            "keygen",
            "--out-private",
            "g.key",
            "--out-key-file",
            "g.json",
            "--signer-id",
            "s1",
            "--not-before",
            "2026-01-01T00:00:00.000Z",
            "--not-after",
            "2026-12-31T23:59:59.999Z",
        ],
    )
    assert (rc, err) == (0, b""), (rc, out, err)
    private_path, key_path = ws / "g.key", ws / "g.json"
    # The private key file: one line of unpadded base64url (43 chars) plus LF, mode 0o600.
    seed = private_path.read_text(encoding="ascii")
    assert seed.endswith("\n") and len(seed) == 44, seed
    if os.name != "nt":
        assert stat.S_IMODE(private_path.stat().st_mode) == 0o600
    from hornet_cpl import signing

    seed_b64url = seed.strip()
    assert len(signing.b64url_decode(seed_b64url, 32)) == 32
    public_key = signing.derive_public_key(seed_b64url)
    key_id = signing.key_id_for(public_key)
    # The key file: JCS of the single PEL 5.1 entry plus LF, loadable by trust.
    entry = {
        "key_id": key_id,
        "algorithm": "ed25519",
        "public_key": public_key,
        "signer_id": "s1",
        "not_before": "2026-01-01T00:00:00.000Z",
        "not_after": "2026-12-31T23:59:59.999Z",
    }
    assert key_path.read_bytes() == pel.canonicalize([entry]) + b"\n"
    assert len(trust.load_key_file(key_path.read_bytes())) == 1
    expected = (
        f"key_id: {_jcs(key_id)}\n"
        f"private_key_file: {_jcs('g.key')}\n"
        f"key_file: {_jcs('g.json')}\n"
    ).encode()
    assert out == expected, out
    # Without the optional members the entry carries only the required ones.
    rc, out, err = _run(ws, ["keygen", "--out-private", "h.key", "--out-key-file", "h.json"])
    assert (rc, err) == (0, b""), (rc, out, err)
    seed2 = (ws / "h.key").read_text(encoding="ascii").strip()
    public_key2 = signing.derive_public_key(seed2)
    entry2 = {
        "key_id": signing.key_id_for(public_key2),
        "algorithm": "ed25519",
        "public_key": public_key2,
    }
    assert (ws / "h.json").read_bytes() == pel.canonicalize([entry2]) + b"\n"
    if os.name != "nt":
        assert stat.S_IMODE((ws / "h.key").stat().st_mode) == 0o600


@pytest.mark.skipif(not SIGNING_AVAILABLE, reason="cryptography not available")
def test_keygen_emit_verify_roundtrip(ws: Path) -> None:
    rc, out, err = _run(
        ws, ["keygen", "--out-private", "g.key", "--out-key-file", "g.json", "--signer-id", "s1"]
    )
    assert (rc, err) == (0, b""), (rc, out, err)
    rc, out, err = _run(
        ws,
        [
            "emit",
            "--spec",
            "sA.json",
            "--sign-key",
            "g.key",
            "--signer-id",
            "s1",
            "--signed-at",
            "2026-06-01T00:00:00.000Z",
        ],
    )
    assert (rc, err) == (0, b""), (rc, out, err)
    record = json.loads(out)
    assert record["integrity"]["signature"]["signer_id"] == "s1"
    _write(ws / "r.json", out)
    rc, out, err = _run(ws, ["verify", "r.json", "--keys", "g.json"])
    assert rc == 0 and out.split(b"\n")[0] == b"valid: true", (rc, out, err)
    assert b"signed: true" in out, out
    # The same record does not verify against the RFC 8032 key file.
    rc, out, err = _run(ws, ["verify", "r.json", "--keys", "keys.json"])
    assert rc == 1, (rc, out, err)
    assert b'error_code: "unknown_key"' in out, out


def _chain(ws: Path, *args: str, stdin: bytes = b"") -> tuple[bytes, str, int]:
    """Run the CLI and return (stdout, first stderr line, exit status)."""
    rc, out, err = _run(ws, list(args), stdin)
    return out, err.decode("utf-8").split("\n")[0], rc


def _jcs_line(value: object) -> bytes:
    """Return the JCS bytes of *value* plus LF."""
    return pel.canonicalize(value) + b"\n"


BUNDLE_TEXT = _json_blocks(CPL_TEXT, "5.1", "5.2")[0]
CHAIN_REPORT = json.loads(_json_blocks(CPL_TEXT, "4.6", "4.7")[0])


def chain_human(report: dict[str, Any]) -> bytes:
    members = (
        "valid",
        "error_code",
        "error_path",
        "records",
        "retroactive_records",
        "artifact_checked",
        "limits",
    )
    summary = dict(report, records=len(report["records"]))
    return b"".join(m.encode() + b": " + pel.canonicalize(summary[m]) + b"\n" for m in members)


def test_verify_chain_cpl_example_bundle(ws: Path) -> None:
    (ws / "bu.json").write_text(BUNDLE_TEXT, encoding="utf-8")
    assert _chain(ws, "verify-chain", "--bundle", "bu.json", "--keys", "keys.json", "--json") == (
        _jcs_line(CHAIN_REPORT),
        "",
        0,
    )
    checked = dict(CHAIN_REPORT, artifact_checked=True)
    args = ("verify-chain", "--bundle", "bu.json", "--keys", "keys.json", "--artifact")
    assert _chain(ws, *args, "b.txt") == (chain_human(checked), "", 0)
    out, err, code = _chain(ws, *args, "a.txt", "--json")
    assert (json.loads(out)["error_code"], err, code) == ("artifact_mismatch", "", 1)
    out, err, code = _chain(
        ws, "verify-chain", "--bundle", "-", "--keys", "A.json", stdin=BUNDLE_TEXT.encode()
    )
    assert json.loads(chain_human_to_json(out))["error_code"] == "invalid_key_file"
    assert (err, code) == ("hornet-cpl: error: invalid key file A.json", 2)


def chain_human_to_json(out: bytes) -> str:
    line = [x for x in out.decode().split("\n") if x.startswith("error_code: ")][0]
    return '{"error_code":' + line.split(": ", 1)[1] + "}"


def test_verify_chain_usage_errors_and_limits(ws: Path) -> None:
    (ws / "bu.json").write_text(BUNDLE_TEXT, encoding="utf-8")
    base = ("verify-chain", "--bundle", "bu.json", "--keys", "keys.json")
    assert _chain(ws, "verify-chain", "--bundle", "bu.json") == (
        b"",
        "hornet-cpl: error: missing option --keys",
        2,
    )
    for value in ("0", "01", "-1", "1e3", "1234567890123456"):
        assert _chain(ws, *base, "--max-records", value)[1:] == (
            "hornet-cpl: error: invalid value for --max-records",
            2,
        )
    assert _chain(ws, *base, "--max-nesting-depth", "257")[1:] == (
        "hornet-cpl: error: --max-nesting-depth must not exceed 256",
        2,
    )
    out, _, code = _chain(ws, *base, "--max-nesting-depth", "4", "--json")
    assert (json.loads(out)["error_code"], code) == ("limit_exceeded", 1)
    out, _, code = _chain(ws, *base, "--max-nesting-depth", "5", "--json")
    assert (json.loads(out)["limits"]["max_nesting_depth"], code) == (5, 0)
    assert _chain(ws, "verify-chain", "--bundle", "-", "--keys", "-")[1] == (
        "hornet-cpl: error: stdin (-) used more than once"
    )


def test_verify_chain_accept_profile(ws: Path) -> None:
    vector = json.loads(
        (
            Path(__file__).resolve().parents[2]
            / "test-vectors/v0.2/chain/positive/chain-valid-profile-chained-only-accepted.json"
        ).read_text(encoding="utf-8")
    )
    (ws / "pb.json").write_text(vector["bundle"]["utf8"], encoding="utf-8")
    (ws / "pk.json").write_text(vector["keys"]["utf8"], encoding="utf-8")
    base = ("verify-chain", "--bundle", "pb.json", "--keys", "pk.json", "--json")
    out, err, code = _chain(ws, *base)
    assert (json.loads(out)["error_code"], err, code) == ("profile_not_accepted", "", 1)
    out, err, code = _chain(ws, *base, "--accept-profile", "chained-only")
    assert (json.loads(out), err, code) == (vector["expected"], "", 0)
    assert _chain(ws, *base, "--accept-profile", "unsigned")[1:] == (
        "hornet-cpl: error: invalid value for --accept-profile",
        2,
    )


@pytest.mark.skipif(not SIGNING_AVAILABLE, reason="cryptography is required")
def test_verify_chain_scope_preserves_the_chain_and_rejects_mixed_values(ws: Path) -> None:
    seed = signing.b64url_encode(bytes.fromhex(TEST1_SEED_HEX))
    signer = Signer(seed, "scope-signer")
    emitter = CPLEmitter()
    root = emitter.emit(
        "tool",
        "scope-test",
        "generate",
        b"first",
        extensions={"x-test-scope": {"tenant/id": "alpha"}},
        signer=signer,
    )
    child = emitter.emit(
        "tool",
        "scope-test",
        "generate",
        b"complete",
        extensions={"x-test-scope": {"tenant/id": "beta"}},
        parent_records=[root],
        signer=signer,
    )
    store = chain.MemoryRecordStore()
    store.put(root)
    mixed = chain.collect(child, store, "scope-test")
    (ws / "scope.json").write_bytes(pel.canonicalize(mixed))
    pubkey = signing.derive_public_key(seed)
    keys = pel.canonicalize(
        [{"key_id": signing.key_id_for(pubkey), "algorithm": "ed25519", "public_key": pubkey}]
    )
    (ws / "scope-keys.json").write_bytes(keys)
    base = ("verify-chain", "--bundle", "scope.json", "--keys", "scope-keys.json", "--json")
    unscoped, err, code = _chain(ws, *base)
    assert (err, code) == ("", 0)
    flags = (
        "--scope-extension",
        "x-test-scope",
        "--scope-field",
        "tenant/id",
        "--scope-value",
        "alpha",
    )
    scoped, err, code = _chain(ws, *base, *flags)
    assert (err, code) == ("", 1)
    assert json.loads(scoped) == {
        "valid": False,
        "chain": json.loads(unscoped),
        "scopePolicy": {
            "valid": False,
            "errorCode": "extension_mismatch",
            "errorPath": "/records/1/extensions/x-test-scope/tenant~1id",
        },
    }
    good = chain.collect(root, store, "scope-test")
    (ws / "scope.json").write_bytes(pel.canonicalize(good))
    scoped, err, code = _chain(ws, *base, *flags, "--required-signer", "scope-signer")
    assert (err, code) == ("", 0)
    assert json.loads(scoped)["scopePolicy"] == {
        "valid": True,
        "errorCode": None,
        "errorPath": None,
    }
    wrong, err, code = _chain(ws, *base, *flags, "--required-signer", "wrong")
    assert (err, code) == ("", 1)
    assert json.loads(wrong)["scopePolicy"]["errorCode"] == "signer_mismatch"
    signer_only, err, code = _chain(ws, *base, "--required-signer", "scope-signer")
    assert (err, code) == ("", 0)
    assert json.loads(signer_only)["scopePolicy"]["valid"] is True
    invalid, err, code = _chain(ws, *base, *flags, "--max-nesting-depth", "2")
    assert (err, code) == ("", 1)
    assert json.loads(invalid)["scopePolicy"] is None


def test_key_id_and_legacy_compat(ws: Path) -> None:
    public_key = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"  # RFC 8032 TEST 1
    out, err, code = _chain(ws, "key-id", "--public-key", public_key)
    assert (out, err, code) == (
        b'key_id: "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk"\n',
        "",
        0,
    )
    out, err, code = _chain(ws, "key-id", "--public-key", public_key, "--legacy-compat")
    assert out.decode().split("\n")[1] == 'legacy_key_id: "ed25519:If4x36FUomFia_hU"'
    assert _chain(ws, "key-id", "--public-key", "AAAA")[1:] == (
        "hornet-cpl: error: invalid value for --public-key",
        2,
    )
    assert _chain(ws, "key-id")[1:] == ("hornet-cpl: error: missing option --public-key", 2)


def test_version_build_and_verify_chain_build_info(ws: Path) -> None:
    out, err, code = _chain(ws, "version", "--build")
    lines = out.decode().split("\n")
    assert (lines[0].startswith("hornet-cpl "), lines[1].split(" ")[:2], err, code) == (
        True,
        ["build:", "python"],
        "",
        0,
    )
    assert re.fullmatch(r"build: python ([0-9a-f]{40}|unknown)", lines[1])
    assert _chain(ws, "version", "--json")[1:] == (
        "hornet-cpl: error: unexpected argument --json",
        2,
    )
    (ws / "bu.json").write_text(BUNDLE_TEXT, encoding="utf-8")
    out, err, code = _chain(
        ws, "verify-chain", "--bundle", "bu.json", "--keys", "keys.json", "--build-info"
    )
    assert code == 0 and err == lines[1].replace("build:", "hornet-cpl: build:", 1)


def test_bundle_reproduces_the_cpl_example_and_refuses_to_overwrite(ws: Path) -> None:
    store = ws / "store"
    store.mkdir()
    (store / "a.json").write_text(_json_blocks(CPL_TEXT, "3.8", "3.9")[0], encoding="utf-8")
    (store / "b.json").write_text(_json_blocks(CPL_TEXT, "3.8", "3.9")[1], encoding="utf-8")
    args = ("bundle", "--subject", "B.json", "--store", "store", "--name", "release-notes.txt")
    out, err, code = _chain(ws, *args, "-o", "r.provenance.json")
    assert (err, code) == ("", 0)
    assert out.decode().split("\n")[:4] == [
        'bundle_file: "r.provenance.json"',
        'name: "release-notes.txt"',
        'content_hash: "' + EXAMPLE_B["integrity"]["content_hash"] + '"',
        "records: 2",
    ]
    assert (ws / "r.provenance.json").read_bytes() == _jcs_line(json.loads(BUNDLE_TEXT))
    assert _chain(ws, *args, "--out", "r.provenance.json") == (
        b"",
        "hornet-cpl: error: r.provenance.json already exists",
        2,
    )
    out, _, code = _chain(
        ws,
        "bundle",
        "--subject",
        "B.json",
        "--store",
        "store",
        "-o",
        "x.provenance.json",
        "--keys",
        "keys.json",
    )
    bundle = json.loads((ws / "x.provenance.json").read_bytes())
    assert (
        code == 0
        and bundle["subject"]["name"] == "x"
        and bundle["keys"] == json.loads(KEY_FILE_TEXT)
    )
    (store / "a.json").unlink()
    assert _chain(ws, "bundle", "--subject", "B.json", "--store", "store", "-o", "m.json")[1] == (
        'hornet-cpl: error: cannot collect: missing_ancestor "' + EXAMPLE_A["record_id"] + '"'
    )
    assert _chain(ws, "bundle", "--subject", "A.json", "--store", "nowhere", "-o", "m.json")[1] == (
        "hornet-cpl: error: cannot read nowhere"
    )


@pytest.mark.skipif(not SIGNING_AVAILABLE, reason="cryptography not available")
def test_keygen_emit_bundle_verify_chain(ws: Path) -> None:
    assert _chain(ws, "keygen", "--out-private", "k.key", "--out-key-file", "k.json")[2] == 0
    (ws / "store").mkdir()
    base = {"origin": EXAMPLE_A["origin"], "transformation": {"operation": "generate"}}
    specs = [
        dict(base, content="one"),
        dict(base, input_refs=[{"record_file": "store/r1.json"}], content="two"),
        dict(base, input_refs=[{"record_file": "store/r2.json"}], content_file="b.txt"),
    ]
    for index, spec in enumerate(specs, 1):
        (ws / f"s{index}.json").write_text(json.dumps(spec), encoding="utf-8")
        out, err, code = _chain(
            ws, "emit", "--spec", f"s{index}.json", "--sign-key", "k.key", "--signer-id", "me"
        )
        assert (err, code) == ("", 0)
        (ws / "store" / f"r{index}.json").write_bytes(out)
    subject = ("bundle", "--subject", "store/r3.json", "--store", "store")
    assert _chain(ws, *subject, "-o", "b.txt.provenance.json")[2] == 0
    verify = ("verify-chain", "--bundle", "b.txt.provenance.json", "--artifact", "b.txt")
    out, err, code = _chain(ws, *verify, "--keys", "k.json", "--json")
    report = json.loads(out)
    assert (report["valid"], len(report["records"]), report["artifact_checked"], code) == (
        True,
        3,
        True,
        0,
    )
    out, err, code = _chain(ws, *verify, "--keys", "keys.json")
    assert (out.decode().split("\n")[1], code) == ('error_code: "unknown_key"', 1)
