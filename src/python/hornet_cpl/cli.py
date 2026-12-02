"""
Command-line interface for HORNET CPL records (CPL/PEL v0.2).

The ``hornet-cpl`` console script (entry point ``hornet_cpl.cli:main``) has
seven commands:

- ``hash KIND [FILE|-] [--hmac-key-file F]`` prints the PEL hash of a file
  (default stdin): the content hash (PEL 3.2), the parameters hash (3.3),
  the record hash (3.4) or the prompt hash (3.6, keyed with the raw bytes
  of the HMAC key file when given).
- ``keygen --out-private F --out-key-file F`` creates an Ed25519 private
  key file (one line of unpadded base64url, mode 0600) and a PEL 5.1 key
  file holding the matching pinned public key.
- ``key-id --public-key PK [--legacy-compat]`` prints the PEL 4.2 key_id of
  a public key and, with ``--legacy-compat``, its legacy (v0.1) identifier.
- ``emit --spec F|-`` builds a CPL v0.2 record from a JSON spec and prints
  its JCS bytes on stdout, optionally signed and with keyed prompt hashes.
- ``verify RECORD|-`` verifies a record (PEL 5.2) and prints the PEL 5.3
  report, human-readable by default and as JCS with ``--json``.
- ``bundle --subject F|- --store DIR (-o|--out) F`` collects a record and
  its ancestry from a directory of record files into a new CPL 5.1 bundle
  file (CPL 5.3), optionally embedding a key file with ``--keys``.
- ``verify-chain --bundle F|- --keys F|-`` verifies a bundle (CPL 5.4),
  optionally against the artifact bytes, with lowered CPL 4.4 limits and
  accepting the chained-only profile (CPL 3.14), and prints the CPL 4.6
  report.

``--version`` (or ``version``) prints ``hornet-cpl <SDK version> (cpl <CPL version>)``,
the same line as the TypeScript and Rust CLIs; with ``--build`` it adds the
line ``build: <implementation> <commit or unknown>``. ``verify-chain
--build-info`` writes ``hornet-cpl: build: <implementation> <commit or
unknown>`` to stderr before verifying, so a log shows which build verified.

Every line written to stdout or stderr is UTF-8 and terminated by LF.
``main`` returns the exit status and never raises: 0 for success or a
valid record or bundle, 1 when verify or verify-chain ran and its report
says ``valid = false``, and
2 for usage, input, I/O or configuration errors (one line
``hornet-cpl: error: <message>`` on stderr, nothing on stdout, except a
verify or verify-chain with an invalid key file which also prints its
report).
"""

from __future__ import annotations

import os
import sys
import uuid
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any

from . import __version__, signing
from .build import build_info
from .chain import (
    BundleScopePolicy,
    CollectError,
    DirectoryRecordStore,
    collect,
    verify_bundle,
    verify_scoped_bundle,
)
from .export_inventory import verify_export_inventory
from .pel import (
    EMPTY_HASH,
    canonicalize,
    content_hash,
    parameters_hash,
    prompt_hash,
    record_hash,
)
from .signing import PELError, _is_valid_timestamp
from .trust import load_key_file
from .types import CPL_VERSION
from .validator import _RECORD_ID_RE, _is_hash
from .validator import parse_strict, validate_record_bytes

HELP: str = (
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

# The v0.2 commands.
_COMMANDS: tuple[str, ...] = (
    "hash",
    "keygen",
    "key-id",
    "emit",
    "verify",
    "bundle",
    "verify-chain",
)

# Value options per command (the option token as given on the command line).
_VALUE_OPTIONS: Mapping[str, tuple[str, ...]] = {
    "hash": ("--hmac-key-file",),
    "keygen": ("--out-private", "--out-key-file", "--signer-id", "--not-before", "--not-after"),
    "key-id": ("--public-key",),
    "emit": ("--spec", "--sign-key", "--signer-id", "--signed-at", "--hmac-key-file"),
    "verify": ("--keys", "--content"),
    "bundle": ("--subject", "--store", "--out", "--name", "--keys"),
    "verify-chain": (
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
    ),
}

# Flag options per command.
_FLAG_OPTIONS: Mapping[str, tuple[str, ...]] = {
    "hash": (),
    "keygen": (),
    "key-id": ("--legacy-compat",),
    "emit": (),
    "verify": ("--require-signature", "--json"),
    "bundle": (),
    "verify-chain": (
        "--json",
        "--build-info",
        "--verify-export-inventory",
        "--include-unchecked-inputs",
        "--require-checked-content",
    ),
}

# Number of positional arguments each command takes.
_POSITIONALS: Mapping[str, int] = {
    "hash": 2,
    "keygen": 0,
    "key-id": 0,
    "emit": 0,
    "verify": 1,
    "bundle": 0,
    "verify-chain": 0,
}

# The verify-chain limit options (checked in this order) and their limit names (CPL 4.4).
_LIMIT_OPTIONS: tuple[tuple[str, str], ...] = (
    ("--max-bundle-bytes", "max_bundle_bytes"),
    ("--max-records", "max_records"),
    ("--max-record-bytes", "max_record_bytes"),
    ("--max-input-refs", "max_input_refs"),
    ("--max-nesting-depth", "max_nesting_depth"),
)

# The report members verify-chain prints without --json (records as a count).
_CHAIN_SUMMARY: tuple[str, ...] = (
    "valid",
    "error_code",
    "error_path",
    "records",
    "retroactive_records",
    "artifact_checked",
    "limits",
)

# The bundle file suffix dropped from --out to form the default subject name.
_BUNDLE_SUFFIX = ".provenance.json"

# The hash kinds of ``hash KIND``.
_HASH_KINDS: tuple[str, ...] = ("content", "parameters", "record", "prompt")

# The members an emit spec may carry.
_SPEC_MEMBERS: frozenset[str] = frozenset(
    {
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
    }
)

# The members of an input_refs entry that supply or bind the referenced bytes.
_REF_HASH_MEMBERS: frozenset[str] = frozenset({"hash", "content", "content_file", "record_file"})


class CliError(Exception):
    """A usage, input, I/O or configuration error with the message to print."""


class _Help(Exception):
    """Sentinel raised when ``-h`` or ``--help`` is reached."""


def _stdout(data: bytes) -> None:
    """Write *data* to stdout's binary buffer and flush it."""
    handle = sys.stdout.buffer
    handle.write(data)
    handle.flush()


def _stderr(data: bytes) -> None:
    """Write *data* to stderr's binary buffer and flush it."""
    handle = sys.stderr.buffer
    handle.write(data)
    handle.flush()


def _require_signing() -> None:
    """Raise ``CliError`` when the optional ``cryptography`` package is absent."""
    try:
        import cryptography  # noqa: F401
    except ImportError:
        raise CliError("signing requires the cryptography package") from None


def _read_file(path: str) -> bytes:
    """Read *path* as bytes, or read stdin to the end when *path* is ``-``."""
    if path == "-":
        return sys.stdin.buffer.read()
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError:
        raise CliError(f"cannot read {path}") from None


def _read_hmac_key(path: str) -> bytes:
    """Read the raw HMAC key bytes, which must be at least 32 bytes long."""
    key = _read_file(path)
    if len(key) < 32:
        raise CliError(f"hmac key file {path} holds fewer than 32 bytes")
    return key


def _strict_object(data: bytes, parse_prefix: str, not_object_message: str) -> dict[str, Any]:
    """Strict-parse *data* (PEL 2.2) and require a JSON object.

    On a parse failure the error is ``<parse_prefix>: <code>``; when the
    parsed value is not an object the error is *not_object_message*.
    """
    try:
        value = parse_strict(data)
    except PELError as exc:
        raise CliError(f"{parse_prefix}: {exc.code}") from None
    if not isinstance(value, dict):
        raise CliError(not_object_message)
    return value


def _parse_spec(data: bytes, hmac_key_present: bool) -> dict[str, Any]:
    """Strict-parse an emit spec and validate it (the spec errors of step 3)."""
    spec = _strict_object(data, "invalid spec", "invalid spec: not an object")
    for member in spec:
        if member not in _SPEC_MEMBERS:
            raise CliError("invalid spec: unknown member")
    content_present = "content" in spec
    content_file_present = "content_file" in spec
    if (content_present and content_file_present) or not (content_present or content_file_present):
        raise CliError("invalid spec: content")
    if content_present and not isinstance(spec["content"], str):
        raise CliError("invalid spec: content")
    if content_file_present and not isinstance(spec["content_file"], str):
        raise CliError("invalid spec: content")
    for member in ("system_prompt", "input_prompt"):
        if member in spec and not isinstance(spec[member], str):
            raise CliError(f"invalid spec: {member}")
    if "transformation" in spec:
        transformation = spec["transformation"]
        if (
            not isinstance(transformation, dict)
            or "parameters_hash" in transformation
            or (
                "parameters" in transformation
                and not isinstance(transformation["parameters"], dict)
            )
            or ("system_prompt_hash" in transformation and "system_prompt" in spec)
            or ("input_hash" in transformation and "input_prompt" in spec)
            or ("hash_alg" in transformation and hmac_key_present)
        ):
            raise CliError("invalid spec: transformation")
    if "input_refs" in spec and not isinstance(spec["input_refs"], list):
        raise CliError("invalid spec: input_refs")
    if "input_refs" in spec:
        for index, entry in enumerate(spec["input_refs"]):
            if not isinstance(entry, dict):
                raise CliError(f"invalid spec: input_refs/{index}")
            if len(set(entry) & _REF_HASH_MEMBERS) > 1:
                raise CliError(f"invalid spec: input_refs/{index}")
            for member in ("content", "content_file"):
                if member in entry and not isinstance(entry[member], str):
                    raise CliError(f"invalid spec: input_refs/{index}")
            if "record_file" in entry:
                if set(entry) - {"record_file"}:
                    raise CliError(f"invalid spec: input_refs/{index}")
                if not isinstance(entry["record_file"], str):
                    raise CliError(f"invalid spec: input_refs/{index}")
    return spec


def _utc_now() -> str:
    """Return the current UTC time as a CPL 3.1 timestamp (three fractional digits)."""
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _scan(command: str, tokens: Sequence[str]) -> tuple[dict[str, str], set[str], list[str]]:
    """Scan the tokens after the command word, left to right.

    Returns ``(options, flags, positionals)``. The first error ends the run
    with a ``CliError``; ``-h``/``--help`` raises :class:`_Help`. A value
    option's value is the next token whatever it is. ``--opt=value`` forms,
    abbreviations and another command's options are unknown.
    """
    options: dict[str, str] = {}
    flags: set[str] = set()
    positionals: list[str] = []
    value_options = _VALUE_OPTIONS[command]
    flag_options = _FLAG_OPTIONS[command]
    max_positionals = _POSITIONALS[command]
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if command == "bundle" and token == "-o":
            token = "--out"
        if token in ("-h", "--help"):
            raise _Help()
        if token == "-" or not token.startswith("-"):
            if len(positionals) >= max_positionals:
                raise CliError(f"unexpected argument {token}")
            positionals.append(token)
            index += 1
        elif token in value_options:
            if token in options:
                raise CliError(f"option {token} given twice")
            if index + 1 >= len(tokens):
                raise CliError(f"option {token} requires a value")
            options[token] = tokens[index + 1]
            index += 2
        elif token in flag_options:
            if token in flags:
                raise CliError(f"option {token} given twice")
            flags.add(token)
            index += 1
        else:
            raise CliError(f"unknown option {token}")
    return options, flags, positionals


def _cmd_hash(options: dict[str, str], positionals: list[str]) -> int:
    """Run ``hash KIND [FILE|-] [--hmac-key-file F]``."""
    if not positionals:
        raise CliError("missing argument KIND")
    kind = positionals[0]
    if kind not in _HASH_KINDS:
        raise CliError(f"unknown hash kind {kind}")
    file_arg = positionals[1] if len(positionals) > 1 else None
    if "--hmac-key-file" in options and kind != "prompt":
        raise CliError("option --hmac-key-file is valid only with kind prompt")
    hmac_key: bytes | None = None
    if "--hmac-key-file" in options:
        hmac_key = _read_hmac_key(options["--hmac-key-file"])
    data = _read_file(file_arg) if file_arg is not None else sys.stdin.buffer.read()
    if kind == "content":
        _stdout(content_hash(data).encode("ascii") + b"\n")
    elif kind == "prompt":
        _stdout(prompt_hash(data, hmac_key).encode("ascii") + b"\n")
    elif kind == "parameters":
        _stdout(
            parameters_hash(_strict_object(data, "invalid JSON", "not a JSON object")).encode(
                "ascii"
            )
            + b"\n"
        )
    else:
        record = _strict_object(data, "invalid JSON", "not a JSON object")
        if "integrity" in record and not isinstance(record["integrity"], dict):
            raise CliError("integrity is not an object")
        _stdout(record_hash(record).encode("ascii") + b"\n")
    return 0


def _cmd_keygen(options: dict[str, str]) -> int:
    """Run ``keygen`` after the argument scan."""
    if "--out-private" not in options:
        raise CliError("missing option --out-private")
    if "--out-key-file" not in options:
        raise CliError("missing option --out-key-file")
    out_private = options["--out-private"]
    out_key_file = options["--out-key-file"]
    if not out_private or out_private == "-":
        raise CliError("invalid value for --out-private")
    if not out_key_file or out_key_file == "-":
        raise CliError("invalid value for --out-key-file")
    if out_private == out_key_file:
        raise CliError("--out-private and --out-key-file must differ")
    signer_id = options.get("--signer-id")
    if signer_id is not None and not signer_id:
        raise CliError("invalid value for --signer-id")
    not_before = options.get("--not-before")
    if not_before is not None and not _is_valid_timestamp(not_before):
        raise CliError("invalid value for --not-before")
    not_after = options.get("--not-after")
    if not_after is not None and not _is_valid_timestamp(not_after):
        raise CliError("invalid value for --not-after")
    if not_before is not None and not_after is not None and not_before > not_after:
        raise CliError("--not-before is later than --not-after")
    for path in (out_private, out_key_file):
        if os.path.lexists(path):
            raise CliError(f"{path} already exists")
    _require_signing()
    private_key_b64url, public_key_b64url = signing.generate_keypair()
    entry: dict[str, Any] = OrderedDict()
    entry["key_id"] = signing.key_id_for(public_key_b64url)
    entry["algorithm"] = "ed25519"
    entry["public_key"] = public_key_b64url
    if signer_id is not None:
        entry["signer_id"] = signer_id
    if not_before is not None:
        entry["not_before"] = not_before
    if not_after is not None:
        entry["not_after"] = not_after
    private_created = False
    try:
        fd = os.open(out_private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        private_created = True
        with os.fdopen(fd, "wb") as handle:
            handle.write(private_key_b64url.encode("ascii") + b"\n")
        os.chmod(out_private, 0o600)
    except OSError:
        if private_created:
            try:
                os.unlink(out_private)
            except OSError:
                pass
        raise CliError(f"cannot write {out_private}") from None
    try:
        fd = os.open(out_key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(canonicalize([entry]) + b"\n")
    except OSError:
        try:
            os.unlink(out_private)
        except OSError:
            pass
        raise CliError(f"cannot write {out_key_file}") from None
    _stdout(f'key_id: {canonicalize(entry["key_id"]).decode("utf-8")}\n'.encode())
    _stdout(f'private_key_file: {canonicalize(out_private).decode("utf-8")}\n'.encode())
    _stdout(f'key_file: {canonicalize(out_key_file).decode("utf-8")}\n'.encode())
    return 0


def _cmd_key_id(options: dict[str, str], flags: set[str]) -> int:
    """Run ``key-id --public-key PK [--legacy-compat]`` (PEL 4.2)."""
    if "--public-key" not in options:
        raise CliError("missing option --public-key")
    try:
        key_id = signing.key_id_for(options["--public-key"])
    except (TypeError, ValueError):
        raise CliError("invalid value for --public-key") from None
    text = f"key_id: {_jcs(key_id)}\n"
    if "--legacy-compat" in flags:
        text += f"legacy_key_id: {_jcs(signing.legacy_key_id(options['--public-key']))}\n"
    _stdout(text.encode("utf-8"))
    return 0


def _build_line() -> str:
    """Return ``build: <implementation> <commit or unknown>``."""
    info = build_info()
    return f"build: {info['implementation']} {info['commit'] or 'unknown'}"


def _cmd_emit(options: dict[str, str]) -> int:
    """Run ``emit --spec F|- ...``."""
    if "--spec" not in options:
        raise CliError("missing option --spec")
    if "--sign-key" in options and "--signer-id" not in options:
        raise CliError("option --sign-key requires --signer-id")
    if "--signer-id" in options and "--sign-key" not in options:
        raise CliError("option --signer-id requires --sign-key")
    if "--signed-at" in options and "--sign-key" not in options:
        raise CliError("option --signed-at requires --sign-key")
    signer_id = options.get("--signer-id")
    if signer_id is not None and not signer_id:
        raise CliError("invalid value for --signer-id")
    signed_at = options.get("--signed-at")
    if signed_at is not None and not _is_valid_timestamp(signed_at):
        raise CliError("invalid value for --signed-at")

    # Step 1: the signing key (cryptography is required from here on).
    seed: str | None = None
    signer: str | None = None
    if "--sign-key" in options:
        sign_key = options["--sign-key"]
        _require_signing()
        try:
            seed = signing.load_private_key(sign_key)
        except OSError:
            raise CliError(f"cannot read {sign_key}") from None
        except Exception:  # noqa: BLE001 - every load failure is an input error
            raise CliError(f"invalid private key file {sign_key}") from None
        signer = signer_id

    # Step 2: the HMAC key file.
    hmac_key: bytes | None = None
    if "--hmac-key-file" in options:
        hmac_key = _read_hmac_key(options["--hmac-key-file"])

    # Step 3: read and validate the spec.
    spec = _parse_spec(_read_file(options["--spec"]), hmac_key is not None)

    # Step 4: the output content bytes.
    content: bytes
    if "content" in spec:
        content = spec["content"].encode("utf-8")
    else:
        content = _read_file(spec["content_file"])

    # Step 5: resolve the input references, in order.
    input_refs: list[Any] = []
    for index, entry in enumerate(spec.get("input_refs", [])):
        if "content" in entry:
            resolved = dict(entry)
            del resolved["content"]
            resolved["hash"] = content_hash(entry["content"].encode("utf-8"))
        elif "content_file" in entry:
            resolved = dict(entry)
            del resolved["content_file"]
            resolved["hash"] = content_hash(_read_file(entry["content_file"]))
        elif "record_file" in entry:
            try:
                referenced = _strict_object(
                    _read_file(entry["record_file"]), "invalid spec", "invalid spec: not an object"
                )
            except CliError as exc:
                if str(exc).startswith("cannot read"):
                    raise
                raise CliError(f"invalid spec: input_refs/{index}") from None
            record_id = referenced.get("record_id")
            ref_integrity = referenced.get("integrity")
            if (
                not isinstance(record_id, str)
                or not isinstance(ref_integrity, dict)
                or ref_integrity.get("record_hash") != record_hash(referenced)
            ):
                raise CliError(f"invalid spec: input_refs/{index}")
            resolved = {
                "ref_type": "cpl_record",
                "ref_id": record_id,
                "hash": ref_integrity["record_hash"],
            }
        else:
            resolved = dict(entry)
        input_refs.append(resolved)

    # Step 6: build the record.
    record: dict[str, Any] = OrderedDict()
    record["cpl_version"] = "0.2"
    record["record_id"] = spec.get("record_id", f"cpl:{uuid.uuid4()}")
    record["timestamp_utc"] = spec.get("timestamp_utc", _utc_now())
    for member in ("origin", "context", "extensions"):
        if member in spec:
            record[member] = spec[member]
    record["input_refs"] = input_refs
    transformation: dict[str, Any] = dict(spec.get("transformation", {}))
    transformation["parameters_hash"] = (
        parameters_hash(transformation["parameters"])
        if "parameters" in transformation
        else EMPTY_HASH
    )
    if hmac_key is not None:
        transformation["hash_alg"] = "hmac-sha256"
    if "system_prompt" in spec:
        transformation["system_prompt_hash"] = prompt_hash(spec["system_prompt"], hmac_key)
    if "input_prompt" in spec:
        transformation["input_hash"] = prompt_hash(spec["input_prompt"], hmac_key)
    record["transformation"] = transformation
    integrity: dict[str, Any] = OrderedDict()
    integrity["content_hash"] = content_hash(content)
    record["integrity"] = integrity
    integrity["record_hash"] = record_hash(record)

    # Step 7: validate the record we are about to print.
    report = validate_record_bytes(canonicalize(record))
    if not report.valid:
        raise CliError(
            f"invalid record: {report.error_code} {canonicalize(report.error_path).decode('utf-8')}"
        )

    # Step 8: sign it.
    if seed is not None and signer is not None:
        record = signing.sign_record(record, seed, signer, signed_at)

    # Step 9: print it.
    _stdout(canonicalize(record) + b"\n")
    return 0


def _cmd_verify(options: dict[str, str], flags: set[str], positionals: list[str]) -> int:
    """Run ``verify RECORD|- [--keys F|-] [--content F|-] ...``."""
    if not positionals:
        raise CliError("missing argument RECORD")
    record_arg = positionals[0]
    keys_arg = options.get("--keys")
    content_arg = options.get("--content")
    dash_count = sum(1 for arg in (record_arg, keys_arg, content_arg) if arg == "-")
    if dash_count > 1:
        raise CliError("stdin (-) used more than once")
    record_bytes = _read_file(record_arg)
    keys_bytes = _read_file(keys_arg) if keys_arg is not None else None
    content_bytes = _read_file(content_arg) if content_arg is not None else None
    report = validate_record_bytes(
        record_bytes,
        keys_bytes,
        content=content_bytes,
        require_signature="--require-signature" in flags,
    ).to_dict()
    if "--json" in flags:
        _stdout(canonicalize(report) + b"\n")
    else:
        text = "".join(
            f"{key}: {canonicalize(value).decode('utf-8')}\n" for key, value in report.items()
        )
        _stdout(text.encode("utf-8"))
    if report["error_code"] == "invalid_key_file":
        _stderr(f"hornet-cpl: error: invalid key file {keys_arg}\n".encode())
        return 2
    return 0 if report["valid"] else 1


def _jcs(value: Any) -> str:
    """Return the JCS text of *value*."""
    return canonicalize(value).decode("utf-8")


def _cmd_bundle(options: dict[str, str]) -> int:
    """Run ``bundle --subject F|- --store DIR (-o|--out) F [--name N] [--keys F|-]``."""
    for option in ("--subject", "--store", "--out"):
        if option not in options:
            raise CliError(f"missing option {option}")
    out = options["--out"]
    if out in ("", "-") or out.endswith("/"):
        raise CliError("invalid value for --out")
    if options.get("--name") == "":
        raise CliError("invalid value for --name")
    if options["--subject"] == "-" and options.get("--keys") == "-":
        raise CliError("stdin (-) used more than once")
    if os.path.lexists(out):
        raise CliError(f"{out} already exists")
    store = options["--store"]
    if not os.path.isdir(store):
        raise CliError(f"cannot read {store}")
    subject = _strict_object(
        _read_file(options["--subject"]), "invalid subject", "invalid subject: not an object"
    )
    if not isinstance(subject.get("record_id"), str):
        raise CliError("invalid subject: record_id")
    integrity = subject.get("integrity")
    if not isinstance(integrity, dict) or not isinstance(integrity.get("content_hash"), str):
        raise CliError("invalid subject: integrity")
    keys: Any = None
    if "--keys" in options:
        data = _read_file(options["--keys"])
        try:
            load_key_file(data)
        except Exception:  # noqa: BLE001 - any failure is a bad key file
            raise CliError(f"invalid key file {options['--keys']}") from None
        keys = parse_strict(data)
    name = options.get("--name")
    if name is None:
        name = os.path.basename(out)
        if name.endswith(_BUNDLE_SUFFIX) and len(name) > len(_BUNDLE_SUFFIX):
            name = name[: -len(_BUNDLE_SUFFIX)]
    try:
        bundle = collect(subject, DirectoryRecordStore(store), name, keys)
    except CollectError as exc:
        raise CliError(f"cannot collect: {exc.code} {_jcs(exc.record_id)}") from None
    try:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as handle:
            if os.name != "nt":
                os.fchmod(handle.fileno(), 0o644)
            handle.write(canonicalize(bundle) + b"\n")
    except OSError:
        raise CliError(f"cannot write {out}") from None
    text = (
        f"bundle_file: {_jcs(out)}\n"
        f"name: {_jcs(name)}\n"
        f"content_hash: {_jcs(bundle['subject']['content_hash'])}\n"
        f"records: {len(bundle['records'])}\n"
    )
    _stdout(text.encode("utf-8"))
    return 0


def _cmd_verify_chain(options: dict[str, str], flags: set[str]) -> int:
    """Run ``verify-chain --bundle F|- --keys F|- [--artifact F|-] [--max-LIMIT N]...
    [--accept-profile chained-only] [--json]``."""
    for option in ("--bundle", "--keys"):
        if option not in options:
            raise CliError(f"missing option {option}")
    limits: dict[str, int] = {}
    for option, limit in _LIMIT_OPTIONS:
        if option in options:
            text = options[option]
            if not (1 <= len(text) <= 15 and text.isascii() and text.isdigit() and text[0] != "0"):
                raise CliError(f"invalid value for {option}")
            limits[limit] = int(text)
    if limits.get("max_nesting_depth", 0) > 256:
        raise CliError("--max-nesting-depth must not exceed 256")
    accept: list[str] | None = None
    if "--accept-profile" in options:
        if options["--accept-profile"] != "chained-only":
            raise CliError("invalid value for --accept-profile")
        accept = ["chained-only"]
    scope = None
    scope_options = ("--scope-extension", "--scope-field", "--scope-value")
    extension_requested = any(option in options for option in scope_options)
    if extension_requested and not all(option in options for option in scope_options):
        raise CliError("scope policy requires --scope-extension, --scope-field and --scope-value")
    if extension_requested or "--required-signer" in options:
        try:
            scope = BundleScopePolicy(
                extension=options.get("--scope-extension"),
                field=options.get("--scope-field"),
                expected_value=options.get("--scope-value"),
                signer_id=options.get("--required-signer"),
            )
        except ValueError as exc:
            raise CliError(str(exc)) from None
    terminal_id = options.get("--expected-terminal-id")
    terminal_hash = options.get("--expected-terminal-hash")
    if (terminal_id is None) != (terminal_hash is None):
        raise CliError(
            "expected terminal requires --expected-terminal-id and --expected-terminal-hash"
        )
    if terminal_id is not None and (
        _RECORD_ID_RE.fullmatch(terminal_id) is None or not _is_hash(terminal_hash)
    ):
        raise CliError("expected terminal requires a record ID and SHA-256 record hash")
    inventory_requested = "--verify-export-inventory" in flags
    export_requested = inventory_requested or terminal_id is not None
    if export_requested and accept is not None:
        raise CliError("export policy cannot be combined with --accept-profile")
    strict = "--require-checked-content" in flags
    coverage = strict or "--include-unchecked-inputs" in flags
    if "--build-info" in flags:
        _stderr(f"hornet-cpl: {_build_line()}\n".encode("utf-8"))
    keys_arg = options["--keys"]
    artifact_arg = options.get("--artifact")
    sources = (options["--bundle"], keys_arg, artifact_arg)
    if sum(1 for arg in sources if arg == "-") > 1:
        raise CliError("stdin (-) used more than once")
    bundle_bytes = _read_file(options["--bundle"])
    keys_bytes = _read_file(keys_arg)
    artifact_bytes = _read_file(artifact_arg) if artifact_arg is not None else None
    if export_requested:
        checked = verify_export_inventory(
            bundle_bytes,
            keys_bytes,
            artifact=artifact_bytes,
            limits=limits or None,
            scope_policy=scope,
            include_unchecked_inputs=coverage,
            expected_terminal=(
                (terminal_id, terminal_hash)
                if terminal_id is not None and terminal_hash is not None
                else None
            ),
            require_inventory=inventory_requested,
        )
        chain = checked.chain
        outcome = checked.to_dict()
        if scope is not None:
            outcome["scopePolicy"] = chain.scope_policy.to_dict() if chain.scope_policy else None
    elif scope is not None:
        checked_scope = verify_scoped_bundle(
            bundle_bytes,
            keys_bytes,
            artifact_bytes,
            limits or None,
            accept,
            scope_policy=scope,
            include_unchecked_inputs=coverage,
        )
        chain = checked_scope.chain
        outcome = checked_scope.to_dict()
    else:
        chain = verify_bundle(
            bundle_bytes,
            keys_bytes,
            artifact_bytes,
            limits or None,
            accept,
            include_unchecked_inputs=coverage,
        )
        outcome = chain.to_dict()
    report = chain.to_dict()
    if coverage:
        outcome["unchecked_inputs"] = (
            [asdict(item) for item in chain.unchecked_inputs]
            if chain.unchecked_inputs is not None
            else None
        )
    if strict and outcome["valid"] and (not chain.artifact_checked or chain.unchecked_inputs):
        outcome["valid"] = False
        outcome["coverage_error"] = (
            "unchecked_artifact" if not chain.artifact_checked else "unchecked_inputs"
        )
        outcome["error_code"] = outcome["coverage_error"]
    members = (
        tuple(outcome)
        if "chain" in outcome
        else (
            *_CHAIN_SUMMARY,
            *(key for key in ("unchecked_inputs", "coverage_error") if key in outcome),
        )
    )
    summary = dict(outcome)
    if "chain" in outcome:
        summary["chain"] = dict(report, records=len(chain.records))
    else:
        summary["records"] = len(chain.records)
    if "--json" in flags:
        _stdout(canonicalize(outcome) + b"\n")
    else:
        text = "".join(f"{member}: {_jcs(summary[member])}\n" for member in members)
        _stdout(text.encode("utf-8"))
    if outcome["valid"] is True:
        return 0
    if report["error_code"] == "invalid_key_file":
        _stderr(f"hornet-cpl: error: invalid key file {keys_arg}\n".encode())
        return 2
    return 1


def _run(argv: Sequence[str]) -> int:
    """Dispatch *argv* to a command and return the exit status."""
    if not argv:
        raise CliError("missing command")
    command = argv[0]
    if command in ("-h", "--help"):
        _stdout(HELP.encode("utf-8"))
        return 0
    if command in ("--version", "version"):
        build = len(argv) > 1 and argv[1] == "--build"
        if len(argv) > (2 if build else 1):
            raise CliError(f"unexpected argument {argv[2 if build else 1]}")
        text = f"hornet-cpl {__version__} (cpl {CPL_VERSION})\n"
        if build:
            text += _build_line() + "\n"
        _stdout(text.encode("utf-8"))
        return 0
    if command not in _COMMANDS:
        raise CliError(f"unknown command {command}")
    try:
        options, flags, positionals = _scan(command, argv[1:])
    except _Help:
        _stdout(HELP.encode("utf-8"))
        return 0
    if command == "hash":
        return _cmd_hash(options, positionals)
    if command == "keygen":
        return _cmd_keygen(options)
    if command == "key-id":
        return _cmd_key_id(options, flags)
    if command == "emit":
        return _cmd_emit(options)
    if command == "verify":
        return _cmd_verify(options, flags, positionals)
    if command == "bundle":
        return _cmd_bundle(options)
    return _cmd_verify_chain(options, flags)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the ``hornet-cpl`` console script.

    Args:
        argv: The argument list, defaulting to ``sys.argv[1:]``.

    Returns:
        The exit status: 0 for success or a valid record or bundle, 1 when
        verify or verify-chain ran and its report says ``valid = false``, 2 for a usage, input, I/O or
        configuration error. This function never raises and never calls
        ``sys.exit``.
    """
    if argv is None:
        argv = sys.argv[1:]
    try:
        return _run(argv)
    except CliError as exc:
        _stderr(f"hornet-cpl: error: {exc}\n".encode())
        return 2
    except Exception:  # noqa: BLE001 - no traceback ever; the run must not raise
        _stderr(b"hornet-cpl: error: internal error\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
