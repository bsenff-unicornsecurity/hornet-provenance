"""Shared helpers for the release provenance scripts (provenance/DESIGN.md).

This module builds, signs and stores the records of the release chain with
the ``hornet_cpl`` SDK (record, signing, pel, chain); it does not use the
CLI's internals. The command-line scripts next to it are thin wrappers:

- ``genesis.py``            genesis and decision records (operator)
- ``emit_card_record.py``   run, card-work, review and verify records
- ``emit_merge_record.py``  merge records (operator)
- ``compose_release.py``    build and release records, one bundle per artifact

Rules this module keeps (DESIGN.md sections 4 to 6 and 10):

- every content and non-record input is hashed over its exact bytes;
- records are written one per file as ``<out_dir>/<uuid>.json`` (the
  record_id without its ``cpl:`` prefix), JCS bytes plus LF, never
  overwritten;
- emission is idempotent: a record whose step, key, content hash and
  input references equal an existing record's is not emitted again;
- private keys are read from the path the operator passes and are never
  printed, and neither is the path.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from hornet_cpl import pel
from hornet_cpl.record import CPLRecord
from hornet_cpl.signing import Signer, load_private_key
from hornet_cpl.types import (
    Context,
    ExecutionEnvironment,
    InputRef,
    Origin,
    ProviderRef,
    RefType,
    Transformation,
)

#: The one repository extension every release-chain record carries.
RELEASE_EXT = "x-hornet-release"
#: The retroactive-record extension of CPL 3.9.
RETRO_EXT = "x-hcpl-retroactive"
#: The steps of DESIGN.md section 2.
STEPS = (
    "genesis",
    "decision",
    "run",
    "work",
    "review",
    "verify",
    "merge",
    "build",
    "release",
)
#: Steps a key may carry more than one record of (one per graph run / test run).
MULTI_STEPS = frozenset({"run", "verify"})
#: The directory excluded from tree manifests and patches (DESIGN.md section 4).
PROVENANCE_DIR = "provenance"

_COMMIT_RE = re.compile(r"[0-9a-f]{40}")


class ChainError(Exception):
    """A usage, input or chain-linkage error; the message is safe to print."""


# ----------------------------------------------------------------------
# Time
# ----------------------------------------------------------------------


def utc_now() -> str:
    """The current UTC time as a CPL 3.1 timestamp (millisecond precision)."""
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def epoch_to_ts(seconds: int) -> str:
    """A POSIX time in whole seconds as a CPL 3.1 timestamp."""
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


# ----------------------------------------------------------------------
# Git (DESIGN.md section 4 recipes)
# ----------------------------------------------------------------------


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["LC_ALL"] = "C"
    return env


def git(repo: str, *args: str, input_bytes: bytes | None = None) -> bytes:
    """Run ``git -C repo args`` with the pinned config and return stdout bytes."""
    result = subprocess.run(
        ["git", "-C", repo, *args],
        input=input_bytes,
        capture_output=True,
        env=_git_env(),
        check=False,
    )
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ChainError(f"git {args[0]} failed: {message[-1] if message else 'error'}")
    return result.stdout


def resolve_commit(repo: str, rev: str) -> str:
    """The full 40-hex commit id of *rev*."""
    out = git(repo, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}").decode().strip()
    if _COMMIT_RE.fullmatch(out) is None:
        raise ChainError(f"not a commit: {rev}")
    return out


def first_parent(repo: str, commit: str) -> str:
    """The first parent of *commit*."""
    return resolve_commit(repo, f"{commit}^1")


def commit_time(repo: str, commit: str) -> str:
    """The committer time of *commit* as a CPL 3.1 timestamp."""
    return epoch_to_ts(int(git(repo, "show", "-s", "--format=%ct", commit).decode().strip()))


class TreeManifester:
    """Computes tree manifests (DESIGN.md section 4), caching blob digests."""

    def __init__(self, repo: str) -> None:
        self._repo = repo
        self._blob_digest: dict[str, str] = {}
        self._manifest: dict[str, bytes] = {}

    def _digests(self, object_ids: Sequence[str]) -> None:
        missing = [oid for oid in dict.fromkeys(object_ids) if oid not in self._blob_digest]
        if not missing:
            return
        out = git(
            self._repo,
            "cat-file",
            "--batch",
            input_bytes=("\n".join(missing) + "\n").encode(),
        )
        pos = 0
        for oid in missing:
            header_end = out.index(b"\n", pos)
            header = out[pos:header_end].split(b" ")
            if len(header) != 3 or header[1] != b"blob":
                raise ChainError(f"object {oid} is not a blob")
            size = int(header[2])
            start = header_end + 1
            data = out[start : start + size]
            self._blob_digest[oid] = pel.hash_bytes(data).split(":", 1)[1]
            pos = start + size + 1  # the LF after the contents

    def manifest(self, commit: str) -> bytes:
        """The tree manifest bytes of *commit* (``provenance/`` excluded)."""
        if commit in self._manifest:
            return self._manifest[commit]
        raw = git(self._repo, "ls-tree", "-r", "-z", "--full-tree", commit)
        entries: list[tuple[bytes, str]] = []
        for item in raw.split(b"\0"):
            if not item:
                continue
            meta, path = item.split(b"\t", 1)
            _mode, otype, oid = meta.split(b" ")
            if otype != b"blob":
                continue  # submodule commits are not blobs
            if path == PROVENANCE_DIR.encode() or path.startswith(PROVENANCE_DIR.encode() + b"/"):
                continue
            entries.append((path, oid.decode()))
        self._digests([oid for _path, oid in entries])
        entries.sort(key=lambda entry: entry[0])
        lines = b"".join(
            self._blob_digest[oid].encode() + b"  " + path + b"\n" for path, oid in entries
        )
        self._manifest[commit] = lines
        return lines


def patch_bytes(repo: str, merge_commit: str) -> bytes:
    """The patch bytes of a squash merge (DESIGN.md section 4)."""
    parent = first_parent(repo, merge_commit)
    return git(
        repo,
        "diff",
        "--binary",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--full-index",
        "-U3",
        "--diff-algorithm=myers",
        parent,
        merge_commit,
        "--",
        ".",
        f":(exclude){PROVENANCE_DIR}",
    )


def only_adds(repo: str, merge_commit: str) -> bool:
    """True when the squash merge only creates files (operation generate)."""
    parent = first_parent(repo, merge_commit)
    out = git(
        repo,
        "diff",
        "--name-status",
        "--no-renames",
        parent,
        merge_commit,
        "--",
        ".",
        f":(exclude){PROVENANCE_DIR}",
    ).decode("utf-8", "replace")
    statuses = [line.split("\t", 1)[0] for line in out.splitlines() if line]
    return bool(statuses) and all(status == "A" for status in statuses)


def git_file_bytes(repo: str, commit: str, path: str) -> bytes:
    """The bytes of *path* at *commit*."""
    return git(repo, "show", f"{commit}:{path}")


# ----------------------------------------------------------------------
# Record store (provenance/records)
# ----------------------------------------------------------------------


def release_meta(record: dict[str, Any]) -> tuple[str, str] | None:
    """The (step, key) of a release-chain record, or None."""
    ext = record.get("extensions")
    if not isinstance(ext, dict):
        return None
    meta = ext.get(RELEASE_EXT)
    if not isinstance(meta, dict):
        return None
    step, key = meta.get("step"), meta.get("key")
    if isinstance(step, str) and isinstance(key, str):
        return step, key
    return None


def _identity(record: dict[str, Any]) -> tuple[Any, ...]:
    """What makes two records "the same inputs" for idempotency."""
    refs = tuple(
        (ref.get("ref_type"), ref.get("ref_id"), ref.get("hash"))
        for ref in record.get("input_refs", [])
    )
    signer = record.get("integrity", {}).get("signature", {}).get("signer_id")
    return (
        release_meta(record),
        record.get("origin", {}).get("producer_id"),
        record.get("transformation", {}).get("operation"),
        record.get("integrity", {}).get("content_hash"),
        refs,
        signer,
    )


class RecordDir:
    """The records of the chain in one directory, one ``<uuid>.json`` per record."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.records: dict[str, dict[str, Any]] = {}
        if os.path.isdir(path):
            for name in sorted(os.listdir(path)):
                if not name.endswith(".json"):
                    continue
                with open(os.path.join(path, name), "rb") as handle:
                    record = json.loads(handle.read())
                if isinstance(record, dict) and isinstance(record.get("record_id"), str):
                    self.records[record["record_id"]] = record

    def get(self, record_id: str) -> dict[str, Any] | None:
        """RecordStore protocol for :func:`hornet_cpl.chain.collect`."""
        record = self.records.get(record_id)
        return json.loads(json.dumps(record)) if record is not None else None

    def find(self, step: str, key: str | None = None) -> list[dict[str, Any]]:
        """Records with this step (and key), ordered by (timestamp_utc, record_id)."""
        found = [
            r
            for r in self.records.values()
            if (meta := release_meta(r)) is not None
            and meta[0] == step
            and (key is None or meta[1] == key)
        ]
        return sorted(found, key=lambda r: (r.get("timestamp_utc", ""), r["record_id"]))

    def one(self, step: str, key: str) -> dict[str, Any]:
        """The single record of (step, key); ChainError when absent."""
        found = self.find(step, key)
        if not found:
            raise ChainError(f"no {step} record for {key} in {self.path}")
        if len(found) > 1 and step not in MULTI_STEPS:
            raise ChainError(f"more than one {step} record for {key} in {self.path}")
        return found[-1]

    def by_content_hash(self, step: str, content_hash: str) -> dict[str, Any] | None:
        for record in self.find(step):
            if record.get("integrity", {}).get("content_hash") == content_hash:
                return record
        return None

    def genesis_for(self, commit: str) -> dict[str, Any] | None:
        """The genesis record grounded in *commit* (its tree:<commit> input)."""
        for record in self.find("genesis"):
            for ref in record.get("input_refs", []):
                if ref.get("ref_type") == "artifact" and ref.get("ref_id") == f"tree:{commit}":
                    return record
        return None

    def existing(self, candidate: dict[str, Any]) -> dict[str, Any] | None:
        """An existing record with the same identity as *candidate*."""
        want = _identity(candidate)
        for record in self.records.values():
            if _identity(record) == want:
                return record
        return None

    def write(self, record: dict[str, Any]) -> str:
        """Write a new record file (never overwriting); return its path."""
        os.makedirs(self.path, exist_ok=True)
        name = record["record_id"].split(":", 1)[1] + ".json"
        path = os.path.join(self.path, name)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as handle:
            handle.write(pel.canonicalize(record) + b"\n")
        self.records[record["record_id"]] = record
        return path


def ref_to(record: dict[str, Any]) -> InputRef:
    """A cpl_record input reference to a stored record (its record_hash)."""
    return InputRef(
        ref_type=RefType.CPL_RECORD,
        ref_id=record["record_id"],
        hash=record["integrity"]["record_hash"],
    )


def base_record(
    store: RecordDir,
    manifester: TreeManifester,
    repo: str,
    commit: str,
    allow_ancestor: bool = True,
) -> dict[str, Any]:
    """The record of the state at *commit* (DESIGN.md 3.4, 3.6 and 3.7).

    The merge record whose content is the tree manifest of *commit*, or the
    genesis record when *commit* is the baseline. When *commit* itself has
    no record (a commit made outside the card flow) and *allow_ancestor* is
    true, its first-parent ancestors are searched and a warning names the
    commit used.
    """
    current = commit
    for depth in range(500 if allow_ancestor else 1):
        genesis = store.genesis_for(current)
        if genesis is not None:
            record = genesis
        else:
            record = (
                store.by_content_hash("merge", pel.content_hash(manifester.manifest(current))) or {}
            )
        if record:
            if depth:
                warn(f"base {commit[:12]} has no record; using ancestor {current[:12]}")
            return record
        try:
            current = first_parent(repo, current)
        except ChainError:
            break
    raise ChainError(f"no merge or genesis record for {commit} or its first-parent ancestors")


# ----------------------------------------------------------------------
# Building, signing, emitting
# ----------------------------------------------------------------------


def load_signer(key_path: str, signer_id: str) -> Signer:
    """Load the Ed25519 private key file (mode 0600) into a Signer.

    Errors never repeat the key material or the path.
    """
    if not key_path:
        raise ChainError("a signing key file is required (--key)")
    try:
        seed = load_private_key(key_path)
        return Signer(seed, signer_id)
    except OSError:
        raise ChainError("cannot read the signing key file") from None
    except Exception:  # noqa: BLE001 - never echo key details
        raise ChainError(
            "the signing key file is invalid (one line of base64url, mode 0600)"
        ) from None


@dataclass
class Emitted:
    """The outcome of :func:`emit`."""

    record: dict[str, Any]
    created: bool
    path: str | None


def build_record(
    *,
    step: str,
    key: str,
    producer_type: str,
    producer_id: str,
    producer_version: str,
    operation: str,
    description: str,
    content: bytes,
    inputs: Sequence[InputRef],
    context: Context | None = None,
    execution_environment: str = "local",
    timestamp_utc: str | None = None,
    retroactive: bool = False,
    recorded_at: str | None = None,
) -> CPLRecord:
    """Build one unsigned release-chain record (CPL v0.2)."""
    if step not in STEPS:
        raise ChainError(f"unknown step {step}")
    if not key:
        raise ChainError("the x-hornet-release key must be non-empty")
    extensions: dict[str, Any] = {RELEASE_EXT: {"step": step, "key": key}}
    if retroactive:
        extensions[RETRO_EXT] = {
            "source": "git+board",
            "recorded_at": recorded_at or utc_now(),
        }
    return CPLRecord.create(
        origin=Origin(
            producer_type=producer_type,
            producer_id=producer_id,
            producer_version=producer_version,
            execution_environment=ExecutionEnvironment(execution_environment),
        ),
        transformation=Transformation(
            operation=operation,
            parameters_hash=pel.parameters_hash(None),
            description=description,
        ),
        content=content,
        input_refs=tuple(inputs),
        context=context,
        extensions=extensions,
        timestamp_utc=timestamp_utc,
    )


def emit(store: RecordDir, signer: Signer, record: CPLRecord) -> Emitted:
    """Sign and write *record* unless an identical one is already stored.

    Identical means the same step and key, producer, operation, content
    hash, input references (in order) and signer_id. A record of a step
    that allows one record per key (all but run and verify) whose key is
    already taken by a different record is a ChainError: the chain would
    otherwise hold two conflicting records for one card or decision.
    """
    unsigned = record.to_dict()
    probe = json.loads(json.dumps(unsigned))
    probe["integrity"]["signature"] = {"signer_id": signer.signer_id}
    found = store.existing(probe)
    if found is not None:
        return Emitted(found, False, None)
    meta = release_meta(unsigned)
    assert meta is not None
    if meta[0] not in MULTI_STEPS and store.find(*meta):
        raise ChainError(
            f"a different {meta[0]} record for {meta[1]} already exists; "
            "remove it deliberately before emitting a replacement"
        )
    retro = (unsigned.get("extensions") or {}).get(RETRO_EXT)
    signed_at = utc_now()
    if isinstance(retro, dict) and isinstance(retro.get("recorded_at"), str):
        signed_at = max(signed_at, retro["recorded_at"])
    signed = signer.sign_record(unsigned, signed_at=signed_at)
    path = store.write(signed)
    return Emitted(signed, True, path)


def document_ref(ref_id: str, data: bytes) -> InputRef:
    return InputRef(ref_type=RefType.DOCUMENT, ref_id=ref_id, hash=pel.content_hash(data))


def provider_context(run_id: str | None) -> Context | None:
    if not run_id:
        return None
    return Context(provider_refs=(ProviderRef(provider="build-orchestrator", request_id=run_id),))


# ----------------------------------------------------------------------
# Board metadata
# ----------------------------------------------------------------------


def load_card(board_json: str, card_key: str) -> dict[str, Any]:
    """The card object for *card_key* from a board JSON file.

    The file holds one card object, a list of cards, or an object with a
    ``cards`` list; a card has ``card_key``, ``ask``, ``after`` and a
    ``metadata`` object (see scripts/provenance/README.md).
    """
    with open(board_json, "rb") as handle:
        data = json.loads(handle.read())
    cards: Iterable[Any]
    if isinstance(data, dict) and "cards" in data:
        cards = data["cards"]
    elif isinstance(data, list):
        cards = data
    else:
        cards = [data]
    for card in cards:
        if isinstance(card, dict) and card.get("card_key") == card_key:
            return card
    raise ChainError(f"card {card_key} not found in the board JSON")


def meta_str(card: dict[str, Any], name: str, required: bool = True) -> str | None:
    value = (card.get("metadata") or {}).get(name)
    if value is None:
        if required:
            raise ChainError(f"card {card.get('card_key')} metadata has no {name}")
        return None
    if not isinstance(value, str) or not value:
        raise ChainError(f"card {card.get('card_key')} metadata {name} must be a non-empty string")
    return value


def ask_bytes(card: dict[str, Any]) -> bytes:
    """The ask exactly as submitted, UTF-8, no newline added."""
    ask = card.get("ask")
    if not isinstance(ask, str) or not ask:
        raise ChainError(f"card {card.get('card_key')} has no ask")
    return ask.encode("utf-8")


# ----------------------------------------------------------------------
# Output
# ----------------------------------------------------------------------


def report(emitted: Emitted, label: str) -> None:
    """One stdout line per record: created or unchanged, the id and its step."""
    state = "created" if emitted.created else "unchanged"
    meta = release_meta(emitted.record) or ("?", "?")
    sys.stdout.write(f"{state} {label} {meta[0]}:{meta[1]} {emitted.record['record_id']}\n")


def warn(message: str) -> None:
    sys.stderr.write(f"warning: {message}\n")


def run_main(func: Any, argv: Sequence[str] | None) -> int:
    """Run a script body; ChainError becomes one stderr line and exit 2."""
    try:
        return int(func(argv))
    except ChainError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
