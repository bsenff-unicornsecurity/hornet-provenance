#!/usr/bin/env python3
"""
Cross-language emit parity: Python ``CPLEmitter.emit`` and TypeScript
``CPLEmitter.emit`` on the same inputs.

Both emitters check the record they build against the closed record model
(the first error finding of ``check_record_model`` / ``checkRecordModel``)
before hashing or signing. For every case in :data:`CASES` (valid and
invalid inputs) the runner checks that both languages either emit
byte-identical records (JCS of the record, signature included) or fail with
the same ``CPLRecordError`` code and path (or the same argument-error kind:
``TypeError`` in both, ``ValueError`` in Python and ``RangeError`` in
TypeScript). Every case also states the outcome the spec requires, so both
languages agreeing on a wrong answer fails too.

Requirements: the in-repo ``hornet_cpl`` with ``cryptography`` (the
``sign`` extra), ``node`` on PATH and the built TypeScript SDK (``npm run
build`` in src/typescript).

Usage::

    python tests/interop/run_emit_interop.py [--node NODE] [--ts-dist DIR] [-v]

Exit status 0 when every case agrees, 1 otherwise.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "src" / "python"))

from hornet_cpl import (  # noqa: E402
    CPLEmitter,
    InputRef,
    ProviderRef,
    Signer,
    pel,
)
from hornet_cpl.types import CPLRecordError  # noqa: E402

EMIT_SIDE = HERE / "emit_side.mjs"

RID = "cpl:0f8fad5b-d9cb-469f-a165-70867728950e"
TS = "2026-09-23T10:00:00.000Z"
H1 = pel.content_hash("input one")
H2 = pel.content_hash("input two")
SEED = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii").rstrip("=")
HMAC_KEY = base64.b64encode(b"k" * 32).decode("ascii")
BASE: dict[str, Any] = {
    "producer_type": "local_llm",
    "producer_id": "llm:demo",
    "operation": "generate",
    "content": "hello",
    "record_id": RID,
    "timestamp_utc": TS,
}
RETRO = {"x-hcpl-retroactive": {"source": "backfill", "recorded_at": TS}}


def case(name: str, expect: str | tuple[str, str], **overrides: Any) -> dict[str, Any]:
    """A case: BASE with *overrides* (a ``None`` value removes the key).

    *expect* is ``"ok"``, an argument-error kind (``"type_error"`` or
    ``"value_error"``), or the ``(code, path)`` of the CPLRecordError.
    """
    spec = {**BASE, **overrides}
    spec = {key: value for key, value in spec.items() if value is not None}
    return {"name": name, "expect": expect, "spec": spec}


CASES: list[dict[str, Any]] = [
    # --- valid ------------------------------------------------------------
    case("minimal", "ok"),
    case("every vocabulary producer_type", "ok", producer_type="orchestrator"),
    case("extension producer_type", "ok", producer_type="x-acme-bot"),
    case("extension operation", "ok", operation="x-acme-rerank"),
    case(
        "environment remote with version",
        "ok",
        execution_environment="remote",
        producer_version="1.2.3",
    ),
    case(
        "every known parameter",
        "ok",
        parameters={
            "temperature": 0.7,
            "top_p": 0.9,
            "top_k": 40,
            "max_tokens": 256,
            "seed": 42,
            "stop_sequences": ["\n\n", "END"],
            "provider_specific": {"anything": [1, {"goes": True}]},
        },
    ),
    case("empty parameters object", "ok", parameters={}),
    case("temperature zero", "ok", parameters={"temperature": 0}),
    case(
        "context lists and description",
        "ok",
        description="summarize the thread",
        models_used=["m1", "m2"],
        tools_invoked=["search"],
        memory_sources=["mem:1"],
        datasets=["ds:1"],
        planning_docs=["plan:1"],
    ),
    case("plain prompt hashes", "ok", system_prompt="be terse", input_prompt="hi"),
    case(
        "keyed prompt hashes",
        "ok",
        system_prompt="be terse",
        input_prompt="hi",
        prompt_hash_key_b64=HMAC_KEY,
        hash_key_id="hk-1",
    ),
    case(
        "provider refs",
        "ok",
        provider_refs=[{"provider": "openai", "request_id": "req-1"}],
    ),
    case(
        "input refs",
        "ok",
        input_refs=[
            {"ref_type": "user_input", "ref_id": "u:1", "hash": H1},
            {"ref_type": "document", "ref_id": "d:1", "hash": H2},
        ],
    ),
    case("registered extension", "ok", extensions=RETRO),
    case("unknown extension is a warning only", "ok", extensions={"x-acme-note": 1}),
    case("bytes content", "ok", content=None, content_b64=base64.b64encode(b"\x00\xff").decode()),
    case("empty content", "ok", content=""),
    case("unicode", "ok", content="résumé ✓ 😀", description="naïve café"),
    case(
        "signed",
        "ok",
        signer={"seed": SEED, "signer_id": "demo", "signed_at": "2026-09-23T10:00:01.000Z"},
    ),
    # --- invalid: parameters (CPL 3.4, closed) ------------------------------
    case(
        "unknown parameters member",
        ("unknown_field", "/transformation/parameters/frequency_penalty"),
        parameters={"temperature": 0.5, "frequency_penalty": 0.1},
    ),
    case(
        "temperature not a number",
        ("invalid_field", "/transformation/parameters/temperature"),
        parameters={"temperature": "hot"},
    ),
    case(
        "max_tokens not an integer",
        ("invalid_field", "/transformation/parameters/max_tokens"),
        parameters={"max_tokens": 1.5},
    ),
    case(
        "stop_sequences not an array",
        ("invalid_field", "/transformation/parameters/stop_sequences"),
        parameters={"stop_sequences": "END"},
    ),
    case(
        "stop_sequences member not a string",
        ("invalid_field", "/transformation/parameters/stop_sequences/1"),
        parameters={"stop_sequences": ["END", 7]},
    ),
    case("parameters not an object", "type_error", parameters=["temperature"]),
    # --- invalid: vocabulary ------------------------------------------------
    case("bad producer_type", ("invalid_field", "/origin/producer_type"), producer_type="LLM"),
    case("bad operation", ("invalid_field", "/transformation/operation"), operation="Generate"),
    case(
        "bad execution_environment",
        ("invalid_field", "/origin/execution_environment"),
        execution_environment="moon",
    ),
    case(
        "extension execution_environment is not allowed",
        ("invalid_field", "/origin/execution_environment"),
        execution_environment="x-acme-env",
    ),
    # --- invalid: record_id and timestamps -----------------------------------
    case("bad record_id", ("invalid_field", "/record_id"), record_id="abc"),
    case(
        "record_id not version 4",
        ("invalid_field", "/record_id"),
        record_id="cpl:0f8fad5b-d9cb-169f-a165-70867728950e",
    ),
    case(
        "timestamp without milliseconds",
        ("invalid_timestamp", "/timestamp_utc"),
        timestamp_utc="2026-09-23T10:00:00Z",
    ),
    case(
        "timestamp with an offset",
        ("invalid_timestamp", "/timestamp_utc"),
        timestamp_utc="2026-09-23T10:00:00.000+00:00",
    ),
    case(
        "timestamp not a calendar date",
        ("invalid_timestamp", "/timestamp_utc"),
        timestamp_utc="2026-02-30T10:00:00.000Z",
    ),
    case(
        "timestamp lower-case z",
        ("invalid_timestamp", "/timestamp_utc"),
        timestamp_utc="2026-09-23T10:00:00.000z",
    ),
    # --- invalid: extensions (CPL 3.9) --------------------------------------
    case("empty extensions", ("invalid_field", "/extensions"), extensions={}),
    case("malformed extension key", ("invalid_field", "/extensions/acme"), extensions={"acme": 1}),
    case(
        "two malformed keys: first in document order",
        ("invalid_field", "/extensions/Zeta"),
        extensions={"zeta": 1, "Zeta": 2},
    ),
    case(
        "malformed key needing escapes",
        ("invalid_field", "/extensions/a~1b~0c"),
        extensions={"a/b~c": 1},
    ),
    case(
        "registered extension with a bad value",
        ("invalid_timestamp", "/extensions/x-hcpl-retroactive/recorded_at"),
        extensions={"x-hcpl-retroactive": {"source": "backfill", "recorded_at": "yesterday"}},
    ),
    # --- invalid: references and context -------------------------------------
    case(
        "duplicate input refs",
        ("duplicate_input_ref", "/input_refs/1"),
        input_refs=[
            {"ref_type": "user_input", "ref_id": "u:1", "hash": H1},
            {"ref_type": "user_input", "ref_id": "u:1", "hash": H2},
        ],
    ),
    case(
        "bad ref_type",
        ("invalid_field", "/input_refs/0/ref_type"),
        input_refs=[{"ref_type": "webpage", "ref_id": "w:1", "hash": H1}],
    ),
    case(
        "bad input ref hash",
        ("invalid_field", "/input_refs/0/hash"),
        input_refs=[{"ref_type": "user_input", "ref_id": "u:1", "hash": "sha256:XYZ"}],
    ),
    case(
        "unknown input ref member",
        ("unknown_field", "/input_refs/0/note"),
        input_refs=[{"ref_type": "user_input", "ref_id": "u:1", "hash": H1, "note": "x"}],
    ),
    case(
        "empty provider",
        ("invalid_field", "/context/provider_refs/0/provider"),
        provider_refs=[{"provider": "", "request_id": "req-1"}],
    ),
    case("empty producer_id", ("invalid_field", "/origin/producer_id"), producer_id=""),
    case(
        "models_used entry not a string",
        ("invalid_field", "/context/models_used/1"),
        models_used=["m1", 7],
    ),
    case(
        "empty hash_key_id",
        ("invalid_field", "/transformation/hash_key_id"),
        system_prompt="s",
        prompt_hash_key_b64=HMAC_KEY,
        hash_key_id="",
    ),
    case("hash_key_id without a key", "value_error", system_prompt="s", hash_key_id="hk-1"),
]


# ---------------------------------------------------------------------------
# The Python side
# ---------------------------------------------------------------------------


class _FixedTimeSigner:
    def __init__(self, spec: dict[str, str]) -> None:
        self._signer = Signer(spec["seed"], spec["signer_id"])
        self._signed_at = spec["signed_at"]

    def signature_for(self, record: dict[str, Any]) -> dict[str, str]:
        return self._signer.signature_for(record, self._signed_at)


def _split_unknown(ref: dict[str, Any], known: tuple[str, ...]) -> dict[str, Any]:
    return {key: value for key, value in ref.items() if key not in known}


def python_emit(spec: dict[str, Any]) -> dict[str, Any]:
    """Emit *spec* with the Python SDK; the result in emit_side.mjs's form."""
    kwargs: dict[str, Any] = {}
    for key, value in spec.items():
        if key == "content_b64":
            kwargs["content"] = base64.b64decode(value)
        elif key == "prompt_hash_key_b64":
            kwargs["prompt_hash_key"] = base64.b64decode(value)
        elif key == "signer":
            kwargs["signer"] = _FixedTimeSigner(value)
        elif key == "input_refs":
            kwargs["input_refs"] = [
                InputRef(
                    ref_type=ref["ref_type"],
                    ref_id=ref["ref_id"],
                    hash=ref["hash"],
                    unknown_fields=_split_unknown(ref, ("ref_type", "ref_id", "hash")),
                )
                for ref in value
            ]
        elif key == "provider_refs":
            kwargs["provider_refs"] = [
                ProviderRef(
                    provider=ref["provider"],
                    request_id=ref["request_id"],
                    unknown_fields=_split_unknown(ref, ("provider", "request_id")),
                )
                for ref in value
            ]
        else:
            kwargs[key] = value
    try:
        record = CPLEmitter().emit(**kwargs)
    except CPLRecordError as exc:
        return {"error": "CPLRecordError", "code": exc.code, "path": exc.path}
    except TypeError:
        return {"error": "type_error"}
    except ValueError:
        return {"error": "value_error"}
    except Exception as exc:  # noqa: BLE001 - reported, not raised
        return {"error": "other", "detail": repr(exc)}
    return {"ok": base64.b64encode(pel.canonicalize(record.to_dict())).decode("ascii")}


def _expected(expect: str | tuple[str, str]) -> dict[str, Any] | None:
    if expect == "ok":
        return None
    if isinstance(expect, tuple):
        return {"error": "CPLRecordError", "code": expect[0], "path": expect[1]}
    return {"error": expect}


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def typescript_emit(node: str, ts_dist: Path, specs: list[dict[str, Any]]) -> list[Any]:
    proc = subprocess.run(
        [node, str(EMIT_SIDE)],
        input=json.dumps({"cases": specs}).encode("utf-8"),
        capture_output=True,
        env={**os.environ, "HCPL_TS_DIST": str(ts_dist)},
        check=False,
        timeout=300,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "emit_side.mjs failed (exit %d):\n%s"
            % (proc.returncode, proc.stderr.decode("utf-8", "replace"))
        )
    results: list[Any] = json.loads(proc.stdout.decode("utf-8"))["results"]
    return results


def run(node: str, ts_dist: Path, verbose: bool = False) -> list[str]:
    """Run every case; return the failure messages (empty when all agree)."""
    ts_results = typescript_emit(node, ts_dist, [c["spec"] for c in CASES])
    failures: list[str] = []
    for item, ts in zip(CASES, ts_results):
        py = python_emit(item["spec"])
        expected = _expected(item["expect"])
        problems = []
        if py != ts:
            problems.append("python and typescript differ")
        if expected is None:
            if "ok" not in py:
                problems.append("python did not emit")
        elif py != expected:
            problems.append(f"python gave {py}, expected {expected}")
        if problems:
            failures.append(f"{item['name']}: {'; '.join(problems)}\n  python: {py}\n  ts: {ts}")
        elif verbose:
            print(f"  ok  {item['name']}: {'emitted' if 'ok' in py else py}")
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cross-language emit parity.")
    parser.add_argument("--node", default=shutil.which("node") or "node", help="node binary")
    parser.add_argument(
        "--ts-dist",
        type=Path,
        default=REPO / "src" / "typescript" / "dist",
        help="the built TypeScript SDK",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="print every case")
    args = parser.parse_args(argv)
    failures = run(args.node, args.ts_dist, args.verbose)
    for failure in failures:
        print("FAIL " + failure)
    valid = sum(1 for c in CASES if c["expect"] == "ok")
    print(
        f"emit parity: {len(CASES) - len(failures)}/{len(CASES)} cases agree "
        f"({valid} valid, {len(CASES) - valid} invalid)"
    )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
