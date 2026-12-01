#!/usr/bin/env python3
"""
Cross-language chain interop: Python, TypeScript and Rust (HCPL-50-2).

The runner builds one 20-record diamond DAG in all three SDKs from the same
inputs and checks, through the SDK APIs only:

1. Python builds, signs and bundles the DAG; the TypeScript and Rust SDKs
   verify the bundle, and their CPL 4.6 reports equal Python's own
   ``verify_bundle`` report byte for byte (JCS of the report).
2. TypeScript and Rust build the same logical DAG from the same inputs;
   their bundle bytes (JCS) are byte-identical to Python's, and Python
   verifies them.
3. 30 corruptions are applied to each SDK's bundle; every SDK verifies every
   corrupted bundle and the reports are byte-identical (and carry the error
   code the spec requires).
4. Artifact binding with the terminal record's bytes verifies in every SDK;
   a wrong artifact is ``artifact_mismatch`` in every SDK.

Requirements: the in-repo ``hornet_cpl`` with ``cryptography`` (the
``sign`` extra), ``node`` on PATH, the built TypeScript SDK
(``npm run build`` in src/typescript), and ``cargo`` on PATH (pass
``--no-rust`` to run without the Rust SDK). Standard library only
otherwise.

Usage::

    python tests/interop/run_interop.py [--node NODE] [--ts-dist DIR]
        [--cargo CARGO] [--no-rust] [--out DIR] [-v]

Exit status 0 when every check passes, 1 otherwise (each failure is printed
with the input and the outputs).
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "src" / "python"))

from hornet_cpl import (
    CPLEmitter,
    ExecutionEnvironment,
    InputRef,
    Signer,
    build_info,
    derive_public_key,
    key_id_for,
    pel,
)
from hornet_cpl.chain import MemoryRecordStore, collect, verify_bundle

TS_SIDE = HERE / "ts_side.mjs"
DEFAULT_TS_DIST = REPO / "src" / "typescript" / "dist"
RUST_DIR = REPO / "src" / "rust"
RUST_EXAMPLE = RUST_DIR / "target" / "debug" / "examples" / "interop_side"

# ---------------------------------------------------------------------------
# The shared inputs
# ---------------------------------------------------------------------------

# Non-ASCII text used throughout: astral characters (mathematical fraktur,
# emoji, a ZWJ sequence, a flag), combining marks (NFD e + U+0301, stacked
# marks), CJK, Hangul jamo, right-to-left text and a U+FFFF-adjacent BMP
# character that sorts differently in UTF-16 and code point order.
TEXT = {
    "fraktur": "\U0001d573\U0001d594\U0001d597\U0001d593\U0001d58a\U0001d599",
    "bee": "\U0001f41d",
    "family": "\U0001f468\u200d\U0001f469\u200d\U0001f467",
    "flag": "\U0001f1f3\U0001f1ff",
    "nfd": "Cafe\u0301 cre\u0300me bru\u0302le\u0301e",
    "stacked": "a\u0301\u0302\u0303\u0304 Z\u0335\u0336",
    "cjk": "\u6e90\u306e\u8a18\u9332",
    "jamo": "\u1112\u1161\u11ab",
    "rtl": "\u05de\u05e7\u05d5\u05e8 \u0645\u0635\u062f\u0631",
    "high_bmp": "\uff21\ufb01\uffe0",
}

# Parameter values with float edge cases (JCS / ECMAScript number output).
FLOATS = {
    "tenth": 0.1,
    "big": 1e21,
    "negative_zero": -0.0,
    "denormal": 5e-324,
    "third": 1 / 3,
    "almost_one": 0.9999999999999999,
    "tiny": 1e-7,
    "max_safe": 9007199254740991,
}

# The signers' seeds are fixed (derived from a label) so every run and both
# languages produce the same signatures (Ed25519 is deterministic).
SIGNER_LABELS = {
    "alpha": "interop-signer-alpha",
    "beta": "interop-signer-beta",
}

SIGNER_WINDOWS = {
    "alpha": ("2026-01-01T00:00:00.000Z", "2026-06-30T23:59:59.999Z"),
    "beta": ("2026-04-01T00:00:00.000Z", "2026-12-31T23:59:59.999Z"),
}


def _seed(label: str) -> str:
    """The unpadded base64url Ed25519 seed for *label*."""
    digest = hashlib.sha256(label.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _record_id(name: str) -> str:
    """A deterministic version-4 UUID record id for *name*.

    The ids are hash-derived, so their ascending order is unrelated to the
    DAG order and the Kahn tie-break is exercised.
    """
    digest = bytearray(hashlib.sha256(("interop-record:" + name).encode("utf-8")).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    h = digest.hex()
    return f"cpl:{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


# The DAG: name -> parent names (in input_refs order). Two roots and eight
# merge points (r05, r08, r09, r12, r14, r16, r19 and r20; r19 is a
# three-way merge, and the terminal r20 also references a root directly).
DAG: list[tuple[str, list[str]]] = [
    ("r01", []),
    ("r02", []),
    ("r03", ["r01"]),
    ("r04", ["r01"]),
    ("r05", ["r03", "r04"]),
    ("r06", ["r02"]),
    ("r07", ["r02"]),
    ("r08", ["r06", "r07"]),
    ("r09", ["r05", "r08"]),
    ("r10", ["r09"]),
    ("r11", ["r09"]),
    ("r12", ["r10", "r11"]),
    ("r13", ["r05"]),
    ("r14", ["r12", "r13"]),
    ("r15", ["r08"]),
    ("r16", ["r14", "r15"]),
    ("r17", ["r16"]),
    ("r18", ["r16"]),
    ("r19", ["r17", "r18", "r03"]),
    ("r20", ["r19", "r01"]),
]

RETROACTIVE = "r07"
OPERATIONS = ["generate", "summarize", "translate", "plan", "route", "compose", "retrieve"]
PRODUCERS = [
    ("local_llm", "ollama:qwen3:30b", "q4_k_m", "local"),
    ("external_llm", "anthropic:claude", "2026-05", "remote"),
    ("tool", "mcp:search\u2192index", "1.4.2", "hybrid"),
    ("orchestrator", "hornet-orchestrator", "0.2.0", "local"),
]


def _month_day(index: int) -> tuple[int, int]:
    """Spread the records over February to August 2026."""
    return 2 + index * 6 // 20, 1 + (index * 7) % 27


def build_inputs() -> dict[str, Any]:
    """Return the inputs both languages build the DAG from (JSON-ready)."""
    signers = [
        {"name": name, "signer_id": f"interop-{name}-\u00e9quipe", "seed": _seed(label)}
        for name, label in SIGNER_LABELS.items()
    ]
    records: list[dict[str, Any]] = []
    names = list(TEXT)
    for index, (name, parents) in enumerate(DAG):
        month, day = _month_day(index)
        timestamp = f"2026-{month:02d}-{day:02d}T{index:02d}:{index * 3 % 60:02d}:07.{index:03d}Z"
        # alpha signs until the end of June, beta afterwards (both windows
        # overlap in April to June; the retroactive record is signed by beta).
        signer = "alpha" if month <= 6 else "beta"
        producer_type, producer_id, producer_version, environment = PRODUCERS[index % 4]
        text_a = TEXT[names[index % len(names)]]
        text_b = TEXT[names[(index + 3) % len(names)]]
        parameters: dict[str, Any] = {
            "temperature": [0.1, 0.7, 1.0, 0.0][index % 4],
            "top_p": 0.9,
            "max_tokens": 256 + index,
            "stop_sequences": ["\n\n", text_b],
            "provider_specific": {
                **FLOATS,
                "label " + text_a: text_b,
                # member names whose UTF-16 and code point orders differ
                "\uff21": 1,
                "\U0001f41d": 2,
                "e\u0301": 3,
                "\u00e9": 4,
                "nested": {"list": [FLOATS["denormal"], -FLOATS["big"], [0.1, 1e-7]]},
            },
        }
        if index % 5 == 0:
            parameters["seed"] = -(2**53 - 1) if index % 2 else 2**53 - 1
        external: list[dict[str, str]] = []
        if not parents:
            external.append(
                {"ref_type": "user_input", "ref_id": f"request:{index}", "content": text_a}
            )
            external.append(
                {
                    "ref_type": "document",
                    "ref_id": f"doc:{text_b}",
                    "content": text_b + "\n" + text_a,
                }
            )
        elif index % 6 == 0:
            external.append(
                {"ref_type": "tool_result", "ref_id": f"tool:{index}", "content": text_b}
            )
        extensions: dict[str, Any] | None = None
        if index % 3 == 1:
            extensions = {
                "x-acme-trace": {
                    "span": f"{index:04d}",
                    "note": text_a,
                    "weights": [FLOATS["tenth"], FLOATS["big"], FLOATS["negative_zero"]],
                }
            }
        signed_at = timestamp.replace(":07.", ":09.")
        if name == RETROACTIVE:
            extensions = {
                **(extensions or {}),
                "x-hcpl-retroactive": {
                    "source": "git+board " + TEXT["bee"],
                    "recorded_at": "2026-08-15T12:00:00.000Z",
                },
            }
            signer = "beta"
            signed_at = "2026-08-15T12:00:01.000Z"
        records.append(
            {
                "name": name,
                "record_id": _record_id(name),
                "timestamp_utc": timestamp,
                "producer_type": producer_type,
                "producer_id": producer_id,
                "producer_version": producer_version,
                "execution_environment": environment,
                "operation": OPERATIONS[index % len(OPERATIONS)],
                "content": f"{name}: {text_a} / {text_b} / {TEXT['family']} / {TEXT['nfd']}",
                "parameters": parameters,
                "description": None if index % 4 == 3 else f"step {name} {text_b}",
                "parents": parents,
                "external_inputs": external,
                "models_used": [producer_id, "m\u00f6del-" + TEXT["cjk"]] if index % 2 else None,
                "tools_invoked": ["search", TEXT["rtl"]] if index % 4 == 2 else None,
                "extensions": extensions,
                "signer": signer,
                "signed_at": signed_at,
            }
        )
    return {
        "subject_name": f"report-{TEXT['bee']}-{TEXT['nfd']}.txt",
        "terminal": DAG[-1][0],
        "signers": signers,
        "records": records,
    }


def build_key_file(inputs: dict[str, Any]) -> str:
    """The verifier's key file (PEL 5.1): both signers, with validity windows."""
    entries = []
    for spec in inputs["signers"]:
        public_key = derive_public_key(spec["seed"])
        not_before, not_after = SIGNER_WINDOWS[spec["name"]]
        entries.append(
            {
                "key_id": key_id_for(public_key),
                "algorithm": "ed25519",
                "public_key": public_key,
                "signer_id": spec["signer_id"],
                "not_before": not_before,
                "not_after": not_after,
            }
        )
    return json.dumps(entries, indent=2, ensure_ascii=False) + "\n"


def _signers(inputs: dict[str, Any]) -> dict[str, Signer]:
    return {spec["name"]: Signer(spec["seed"], spec["signer_id"]) for spec in inputs["signers"]}


def build_python(inputs: dict[str, Any], key_file: str) -> tuple[bytes, dict[str, dict[str, Any]]]:
    """Build, sign and bundle the DAG with the Python SDK.

    Returns the JCS bundle bytes and the signed records by name.
    """
    signers = _signers(inputs)
    emitter = CPLEmitter(ExecutionEnvironment.LOCAL)
    built: dict[str, Any] = {}
    for spec in inputs["records"]:
        record = emitter.emit(
            producer_type=spec["producer_type"],
            producer_id=spec["producer_id"],
            producer_version=spec["producer_version"],
            execution_environment=spec["execution_environment"],
            operation=spec["operation"],
            content=spec["content"],
            parameters=spec["parameters"],
            description=spec["description"],
            parent_records=[built[name] for name in spec["parents"]],
            input_refs=[
                InputRef.for_content(ref["ref_type"], ref["ref_id"], ref["content"])
                for ref in spec["external_inputs"]
            ],
            models_used=spec["models_used"],
            tools_invoked=spec["tools_invoked"],
            extensions=spec["extensions"],
            record_id=spec["record_id"],
            timestamp_utc=spec["timestamp_utc"],
        )
        signature = signers[spec["signer"]].signature_for(record.to_dict(), spec["signed_at"])
        built[spec["name"]] = record.with_signature(signature)
    store = MemoryRecordStore(built.values())
    bundle = collect(built[inputs["terminal"]], store, inputs["subject_name"], json.loads(key_file))
    return pel.canonicalize(bundle), {name: rec.to_dict() for name, rec in built.items()}


# ---------------------------------------------------------------------------
# The TypeScript side
# ---------------------------------------------------------------------------


class TypeScriptSide:
    """Runs tests/interop/ts_side.mjs with one JSON request per call."""

    def __init__(self, node: str, ts_dist: Path) -> None:
        self.command = [node, str(TS_SIDE)]
        self.env = {**os.environ, "HCPL_TS_DIST": str(ts_dist)}

    def call(self, request: dict[str, Any]) -> dict[str, Any]:
        proc = subprocess.run(
            self.command,
            input=json.dumps(request).encode("utf-8"),
            capture_output=True,
            env=self.env,
            check=False,
            timeout=600,
        )
        if proc.returncode != 0:
            command = " ".join(self.command)
            raise RuntimeError(
                f"{command} failed (exit {proc.returncode}):\n"
                f"{proc.stderr.decode('utf-8', 'replace')}"
            )
        result: dict[str, Any] = json.loads(proc.stdout.decode("utf-8"))
        return result

    def info(self) -> dict[str, Any]:
        """The SDK's build information (docs/FORMATS.md, "Build information")."""
        return self.call({"op": "info"})

    def build(self, inputs: dict[str, Any], key_file: str) -> bytes:
        result = self.call({"op": "build", "inputs": inputs, "keys": key_file})
        return base64.b64decode(result["bundle_b64"])

    def verify(self, key_file: str, cases: list[tuple[bytes, bytes | None]]) -> list[bytes]:
        request = {
            "op": "verify",
            "keys": key_file,
            "cases": [
                {
                    "bundle_b64": base64.b64encode(bundle).decode("ascii"),
                    "artifact_b64": (
                        None if artifact is None else base64.b64encode(artifact).decode("ascii")
                    ),
                }
                for bundle, artifact in cases
            ],
        }
        return [text.encode("utf-8") for text in self.call(request)["reports"]]


class RustSide(TypeScriptSide):
    """Runs src/rust/examples/interop_side.rs (built with cargo) with one JSON
    request per call."""

    def __init__(self, cargo: str) -> None:
        self.command = [str(RUST_EXAMPLE)]
        self.env = {**os.environ}
        proc = subprocess.run(
            [cargo, "build", "--quiet", "--example", "interop_side"],
            cwd=RUST_DIR,
            capture_output=True,
            env=self.env,
            check=False,
            timeout=900,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"cargo build --example interop_side failed (exit {proc.returncode}):\n"
                f"{proc.stderr.decode('utf-8', 'replace')}"
            )


def py_verify(bundle: bytes, key_file: str, artifact: bytes | None = None) -> bytes:
    """Python's report for *bundle*, as JCS bytes."""
    report = verify_bundle(bundle, key_file.encode("utf-8"), artifact=artifact)
    return pel.canonicalize(report.to_dict())


# ---------------------------------------------------------------------------
# Corruptions
# ---------------------------------------------------------------------------


def _load(bundle: bytes) -> dict[str, Any]:
    value: dict[str, Any] = json.loads(bundle.decode("utf-8"))
    return value


def _dump(value: Any) -> bytes:
    return pel.canonicalize(value)


def _index(bundle: dict[str, Any], record_id: str) -> int:
    for index, record in enumerate(bundle["records"]):
        if record["record_id"] == record_id:
            return index
    raise KeyError(record_id)


def _resign(record: dict[str, Any], signers: dict[str, Signer]) -> dict[str, Any]:
    """Recompute ``record_hash`` and re-sign *record* with its own signer and
    ``signed_at`` (so the record verifies on its own after a change)."""
    record = copy.deepcopy(record)
    old = record["integrity"].pop("signature")
    record["integrity"].pop("record_hash", None)
    record["integrity"]["record_hash"] = pel.record_hash(record)
    signer = next(s for s in signers.values() if s.key_id == old["key_id"])
    record["integrity"]["signature"] = signer.signature_for(record, old["signed_at"])
    return record


Corruption = tuple[str, str | None, Callable[[bytes], bytes]]


def corruptions(
    inputs: dict[str, Any], orphan: dict[str, Any]
) -> tuple[list[Corruption], list[Corruption]]:
    """The 30 corruptions and 4 equivalent re-encodings.

    Each entry is (name, expected error_code or None for valid, fn); fn maps
    pristine bundle bytes to the changed bundle bytes. The expected codes are
    the ones CPL 4.5 / 5.4 and PEL 2.2 / 5.2 require for the change.
    """
    signers = _signers(inputs)
    ids = {spec["name"]: spec["record_id"] for spec in inputs["records"]}

    def edit(fn: Callable[[dict[str, Any]], None]) -> Callable[[bytes], bytes]:
        def apply(bundle: bytes) -> bytes:
            value = _load(bundle)
            fn(value)
            return _dump(value)

        return apply

    def record(value: dict[str, Any], name: str) -> dict[str, Any]:
        rec: dict[str, Any] = value["records"][_index(value, ids[name])]
        return rec

    def drop_ancestor(v: dict[str, Any]) -> None:
        v["records"].pop(_index(v, ids["r11"]))

    def child_first(v: dict[str, Any]) -> None:
        records = v["records"]
        i, j = _index(v, ids["r05"]), _index(v, ids["r09"])
        records[i], records[j] = records[j], records[i]

    def other_topological_order(v: dict[str, Any]) -> None:
        # r13 depends only on r05: moving it right after r05 keeps the order
        # topological, so the bundle stays valid.
        records = v["records"]
        moved = records.pop(_index(v, ids["r13"]))
        records.insert(_index(v, ids["r05"]) + 1, moved)

    def orphan_added(v: dict[str, Any]) -> None:
        v["records"].insert(0, copy.deepcopy(orphan))

    def duplicate_record(v: dict[str, Any]) -> None:
        v["records"].insert(len(v["records"]) - 1, copy.deepcopy(record(v, "r02")))

    def content_hash_edit(v: dict[str, Any]) -> None:
        record(v, "r09")["integrity"]["content_hash"] = pel.content_hash("tampered")

    def float_edit(v: dict[str, Any]) -> None:
        # The float changed and parameters_hash recomputed, but record_hash
        # (and the signature) left stale.
        transformation = record(v, "r04")["transformation"]
        transformation["parameters"]["provider_specific"]["tenth"] = 0.2
        transformation["parameters_hash"] = pel.parameters_hash(transformation["parameters"])

    def resigned_float_edit(v: dict[str, Any]) -> None:
        # The float changed and the record re-hashed and re-signed, but
        # parameters_hash left stale.
        idx = _index(v, ids["r06"])
        rec = v["records"][idx]
        rec["transformation"]["parameters"]["provider_specific"]["denormal"] = 1e-323
        v["records"][idx] = _resign(rec, signers)

    def signature_flip(v: dict[str, Any]) -> None:
        sig = record(v, "r12")["integrity"]["signature"]
        value = sig["value"]
        sig["value"] = ("B" if value[0] == "A" else "A") + value[1:]

    def signature_removed(v: dict[str, Any]) -> None:
        del record(v, "r15")["integrity"]["signature"]

    def unknown_key(v: dict[str, Any]) -> None:
        public_key = derive_public_key(_seed("interop-signer-unknown"))
        record(v, "r10")["integrity"]["signature"]["key_id"] = key_id_for(public_key)

    def signer_changed(v: dict[str, Any]) -> None:
        # r03 is signed by alpha; claim beta's signer_id and re-sign with
        # alpha's key, so only the key file's signer binding fails.
        idx = _index(v, ids["r03"])
        rec = copy.deepcopy(v["records"][idx])
        rec["integrity"].pop("signature")
        rec["integrity"]["record_hash"] = pel.record_hash(rec)
        alpha = signers["alpha"]
        beta_id = next(s["signer_id"] for s in inputs["signers"] if s["name"] == "beta")
        impostor = Signer(
            next(s["seed"] for s in inputs["signers"] if s["name"] == "alpha"), beta_id
        )
        assert impostor.key_id == alpha.key_id
        rec["integrity"]["signature"] = impostor.signature_for(rec, "2026-02-10T00:00:00.000Z")
        v["records"][idx] = rec

    def outside_window(v: dict[str, Any]) -> None:
        # r17 re-signed by alpha after alpha's window closed.
        idx = _index(v, ids["r17"])
        rec = copy.deepcopy(v["records"][idx])
        rec["integrity"].pop("signature")
        rec["integrity"]["signature"] = signers["alpha"].signature_for(
            rec, "2026-07-01T00:00:00.000Z"
        )
        v["records"][idx] = rec

    def substituted_parent(v: dict[str, Any]) -> None:
        # r14 rewritten and validly re-signed: its child r16 still holds the
        # old record_hash.
        idx = _index(v, ids["r14"])
        rec = copy.deepcopy(v["records"][idx])
        rec["integrity"]["content_hash"] = pel.content_hash("substituted " + TEXT["fraktur"])
        v["records"][idx] = _resign(rec, signers)

    def cycle(v: dict[str, Any]) -> None:
        # The root r02 re-signed with a cpl_record reference to r08 (a
        # descendant): a cycle on ref_id edges.
        idx = _index(v, ids["r02"])
        rec = copy.deepcopy(v["records"][idx])
        rec["input_refs"].append(
            {
                "ref_type": "cpl_record",
                "ref_id": ids["r08"],
                "hash": record(v, "r08")["integrity"]["record_hash"],
            }
        )
        v["records"][idx] = _resign(rec, signers)

    def retroactive_removed(v: dict[str, Any]) -> None:
        # Hiding that a record is retroactive changes its bytes.
        del record(v, RETROACTIVE)["extensions"]

    def astral_edit(v: dict[str, Any]) -> None:
        rec = record(v, "r05")
        rec["transformation"]["description"] = (
            rec["transformation"]["description"].replace(TEXT["bee"], "\U0001f41e") + TEXT["bee"]
        )

    def subject_hash_edit(v: dict[str, Any]) -> None:
        v["subject"]["content_hash"] = pel.content_hash("another artifact")

    def drop_terminal(v: dict[str, Any]) -> None:
        v["records"].pop()

    def keys_removed(v: dict[str, Any]) -> None:
        del v["keys"]

    def keys_duplicated(v: dict[str, Any]) -> None:
        v["keys"].append(copy.deepcopy(v["keys"][0]))

    def unknown_member(v: dict[str, Any]) -> None:
        v["x-extra"] = TEXT["flag"]

    def empty_name(v: dict[str, Any]) -> None:
        v["subject"]["name"] = ""

    def old_version(v: dict[str, Any]) -> None:
        v["bundle_version"] = "0.1"

    def escape_first_non_ascii(bundle: bytes) -> bytes:
        # Re-encode the subject name's bee as a \\u surrogate-pair escape:
        # the same JSON value, so the bundle stays valid.
        return bundle.replace("\U0001f41d".encode("utf-8"), b"\\ud83d\\udc1d", 1)

    def lone_surrogate(bundle: bytes) -> bytes:
        return bundle.replace("\U0001f41d".encode("utf-8"), b"\\ud83d", 1)

    def invalid_utf8(bundle: bytes) -> bytes:
        return bundle.replace("\U0001f41d".encode("utf-8"), b"\xf0\x9f\x90", 1)

    def duplicate_subject_key(bundle: bytes) -> bytes:
        return bundle.replace(b'"subject":{', b'"subject":{"name":"dup",', 1)

    def bom(bundle: bytes) -> bytes:
        return b"\xef\xbb\xbf" + bundle

    def negative_zero_literal(bundle: bytes) -> bytes:
        # JCS wrote -0.0 as 0; a "-0" literal is the same number, so the
        # recomputed hashes are unchanged and the bundle stays valid.
        return bundle.replace(b'"negative_zero":0,', b'"negative_zero":-0.0,', 1)

    def big_exponent(bundle: bytes) -> bytes:
        return bundle.replace(b'"big":1e+21', b'"big":1e+22', 1)

    def out_of_range_integer(bundle: bytes) -> bytes:
        return bundle.replace(b'"max_safe":9007199254740991', b'"max_safe":9007199254740993', 1)

    def too_deep(bundle: bytes) -> bytes:
        return bundle.replace(
            b'"x-acme-trace":{', b'"x-acme-trace":{"deep":' + b"[" * 300 + b"]" * 300 + b",", 1
        )

    def nan(bundle: bytes) -> bytes:
        return bundle.replace(b'"big":1e+21', b'"big":NaN', 1)

    corrupt: list[Corruption] = [
        ("missing-ancestor-dropped", "missing_ancestor", edit(drop_ancestor)),
        ("not-topological-child-first", "not_topological", edit(child_first)),
        ("orphan-record-added", "orphan_record", edit(orphan_added)),
        ("duplicate-record-id", "duplicate_record_id", edit(duplicate_record)),
        ("content-hash-edited", "record_hash_mismatch", edit(content_hash_edit)),
        ("float-parameter-edited", "record_hash_mismatch", edit(float_edit)),
        ("float-parameter-resigned", "parameters_hash_mismatch", edit(resigned_float_edit)),
        ("float-exponent-edited", "parameters_hash_mismatch", big_exponent),
        ("signature-value-flipped", "signature_invalid", edit(signature_flip)),
        ("signature-removed", "signature_missing", edit(signature_removed)),
        ("unknown-key-id", "unknown_key", edit(unknown_key)),
        ("signer-id-changed", "signer_mismatch", edit(signer_changed)),
        ("signed-outside-validity", "key_outside_validity", edit(outside_window)),
        ("substituted-parent", "input_hash_mismatch", edit(substituted_parent)),
        ("cycle-resigned", "cycle_detected", edit(cycle)),
        ("retroactive-marker-removed", "record_hash_mismatch", edit(retroactive_removed)),
        ("astral-character-swapped", "record_hash_mismatch", edit(astral_edit)),
        ("subject-hash-edited", "subject_mismatch", edit(subject_hash_edit)),
        ("terminal-dropped", "subject_mismatch", edit(drop_terminal)),
        ("keys-entry-duplicated", "invalid_bundle", edit(keys_duplicated)),
        ("unknown-bundle-member", "invalid_bundle", edit(unknown_member)),
        ("subject-name-empty", "invalid_bundle", edit(empty_name)),
        ("bundle-version-0.1", "unsupported_bundle_version", edit(old_version)),
        ("bom-prefixed", "invalid_json", bom),
        ("invalid-utf8", "invalid_json", invalid_utf8),
        ("nesting-too-deep", "limit_exceeded", too_deep),
        ("duplicate-subject-key", "duplicate_key", duplicate_subject_key),
        ("nan-literal", "number_not_finite", nan),
        ("integer-out-of-range", "integer_out_of_range", out_of_range_integer),
        ("lone-surrogate-escape", "lone_surrogate", lone_surrogate),
    ]
    # Re-encodings that change the bytes but not the verified meaning.
    equivalent: list[Corruption] = [
        ("equivalent-other-topological-order", None, edit(other_topological_order)),
        ("equivalent-keys-member-removed", None, edit(keys_removed)),
        ("equivalent-surrogate-pair-escape", None, escape_first_non_ascii),
        ("equivalent-negative-zero-literal", None, negative_zero_literal),
    ]
    return corrupt, equivalent


# ---------------------------------------------------------------------------
# The runner
# ---------------------------------------------------------------------------


def build_orphan(inputs: dict[str, Any]) -> dict[str, Any]:
    """A valid, signed record that is not an ancestor of the terminal record."""
    record = CPLEmitter().emit(
        producer_type="tool",
        producer_id="orphan-tool",
        operation="retrieve",
        content="orphan " + TEXT["flag"],
        input_refs=[InputRef.for_content("memory", "mem:orphan", TEXT["jamo"])],
        record_id=_record_id("orphan"),
        timestamp_utc="2026-03-03T03:03:03.003Z",
    )
    signer = _signers(inputs)["alpha"]
    signed: dict[str, Any] = record.with_signature(
        signer.signature_for(record.to_dict(), "2026-03-03T03:03:04.000Z")
    ).to_dict()
    return signed


def _first_difference(a: bytes, b: bytes, side: str = "typescript") -> str:
    """Describe where *a* (Python's bytes) and *b* (*side*'s bytes) differ."""
    for index, (x, y) in enumerate(zip(a, b)):
        if x != y:
            lo = max(0, index - 60)
            return (
                f"first difference at byte {index}:\n"
                f"  python:     {a[lo:index + 60]!r}\n"
                f"  {side:10} {b[lo:index + 60]!r}"
            )
    return f"one is a prefix of the other (lengths {len(a)} and {len(b)})"


class Results:
    """Collects check outcomes and failure details."""

    def __init__(self, verbose: bool) -> None:
        self.verbose = verbose
        self.passed = 0
        self.failures: list[str] = []

    def check(self, ok: bool, label: str, detail: str = "") -> None:
        if ok:
            self.passed += 1
            if self.verbose:
                print(f"  ok   {label}")
        else:
            self.failures.append(f"{label}\n{detail}".rstrip())
            print(f"  FAIL {label}")
            if detail:
                print("       " + detail.replace("\n", "\n       "))


def _report_code(report: bytes) -> tuple[bool, str | None, str | None, bool]:
    value = json.loads(report.decode("utf-8"))
    return value["valid"], value["error_code"], value["error_path"], value["artifact_checked"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cross-language chain interop (HCPL-50-2).")
    parser.add_argument("--node", default=shutil.which("node") or "node", help="node binary")
    parser.add_argument(
        "--ts-dist", type=Path, default=DEFAULT_TS_DIST, help="built TypeScript SDK (dist/)"
    )
    parser.add_argument("--cargo", default=shutil.which("cargo") or "cargo", help="cargo binary")
    parser.add_argument("--no-rust", action="store_true", help="skip the Rust SDK")
    parser.add_argument("--out", type=Path, help="write the inputs, bundles and reports here")
    parser.add_argument("-v", "--verbose", action="store_true", help="print every check")
    args = parser.parse_args(argv)

    if not (args.ts_dist / "index.js").is_file():
        print(f"error: no built TypeScript SDK at {args.ts_dist} (run npm run build)")
        return 2

    results = Results(args.verbose)
    sides: dict[str, TypeScriptSide] = {"typescript": TypeScriptSide(args.node, args.ts_dist)}
    if not args.no_rust:
        sides["rust"] = RustSide(args.cargo)
    names = ["python", *sides]

    # The inputs go through JSON once, so every SDK builds from exactly the
    # same parsed values.
    inputs: dict[str, Any] = json.loads(json.dumps(build_inputs()))
    key_file = build_key_file(inputs)
    terminal = next(spec for spec in inputs["records"] if spec["name"] == inputs["terminal"])
    artifact = terminal["content"].encode("utf-8")
    # The NFC form of the same text: different bytes (CPL never normalizes).
    wrong_artifact = unicodedata.normalize("NFC", terminal["content"]).encode("utf-8")
    assert wrong_artifact != artifact
    retro_id = next(spec["record_id"] for spec in inputs["records"] if spec["name"] == RETROACTIVE)

    # A dist/ or target/ built before the last commit would verify with old
    # code: every built SDK must report the commit the Python SDK runs from.
    py_commit = build_info()["commit"]
    print(f"[0] builds: python {py_commit or 'unknown'}")
    for name, side in sides.items():
        commit = side.info()["commit"]
        fresh = py_commit is None or commit == py_commit
        results.check(
            fresh,
            f"{name} build is from the checked-out commit ({commit or 'unknown'})",
            "" if fresh else f"rebuild the {name} SDK: it was built from {commit or 'unknown'}",
        )

    print(f"[1] build: {', '.join(names)}, same inputs")
    py_bundle, _ = build_python(inputs, key_file)
    bundles: dict[str, bytes] = {"python": py_bundle}
    for name, side in sides.items():
        bundles[name] = side.build(inputs, key_file)
        results.check(
            py_bundle == bundles[name],
            f"python and {name}: bundle bytes identical ({len(py_bundle)} bytes)",
            "" if py_bundle == bundles[name] else _first_difference(py_bundle, bundles[name], name),
        )
    parsed = _load(py_bundle)
    results.check(len(parsed["records"]) == 20, "the bundle holds the 20 records")
    results.check(
        parsed["records"][-1]["record_id"] == terminal["record_id"], "the terminal record is last"
    )

    sources = bundles
    corrupt, equivalent = corruptions(inputs, build_orphan(inputs))
    assert len(corrupt) == 30, len(corrupt)

    # Every case: (label, bundle bytes, artifact, expected error_code or None,
    # expected artifact_checked).
    cases: list[tuple[str, bytes, bytes | None, str | None, bool]] = []
    for source, bundle in sources.items():
        cases.append((f"{source} bundle", bundle, None, None, False))
        cases.append((f"{source} bundle + artifact", bundle, artifact, None, True))
        cases.append(
            (f"{source} bundle + wrong artifact", bundle, wrong_artifact, "artifact_mismatch", True)
        )
    for source, bundle in sources.items():
        for name, code, fn in corrupt + equivalent:
            changed = fn(bundle)
            if changed == bundle:
                results.check(False, f"{source} bundle / {name}: the change applies")
                continue
            cases.append((f"{source} bundle / {name}", changed, None, code, False))

    print(f"[2] verify: {len(cases)} cases, each verified by {', '.join(names)}")
    reports: dict[str, list[bytes]] = {
        "python": [py_verify(bundle, key_file, art) for _, bundle, art, _, _ in cases]
    }
    for name, side in sides.items():
        reports[name] = side.verify(key_file, [(bundle, art) for _, bundle, art, _, _ in cases])

    for (label, _, _, code, checked), *rs in zip(cases, *reports.values()):
        detail = ""
        if len(set(rs)) > 1:
            detail = "\n".join(f"{name} report: {r.decode('utf-8')}" for name, r in zip(names, rs))
        results.check(len(set(rs)) == 1, f"{label}: identical reports", detail)
        for who, report in zip(names, rs):
            valid, error_code, error_path, artifact_checked = _report_code(report)
            ok = valid == (code is None) and error_code == code and artifact_checked == checked
            results.check(
                ok,
                f"{label}: {who} reports {code or 'valid'}",
                "" if ok else f"got valid={valid} error_code={error_code} path={error_path}",
            )

    # The pristine report in detail: every record signed and valid, the
    # retroactive record reported distinctly, both signers used.
    pristine = json.loads(reports["python"][0].decode("utf-8"))
    results.check(
        len(pristine["records"]) == 20
        and all(entry["valid"] and entry["signed"] for entry in pristine["records"]),
        "pristine report: 20 records, all valid and signed",
    )
    results.check(
        pristine["retroactive_records"] == [retro_id]
        and [e["record_id"] for e in pristine["records"] if e["retroactive"]] == [retro_id],
        "pristine report: the retroactive record is reported distinctly",
    )
    key_ids = {entry["key_id"] for entry in pristine["records"]}
    results.check(len(key_ids) == 2, "pristine report: two signers")

    if args.out is not None:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "inputs.json").write_text(
            json.dumps(inputs, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        (args.out / "keys.json").write_text(key_file, encoding="utf-8")
        for name, bundle in bundles.items():
            (args.out / f"bundle.{name}.provenance.json").write_bytes(bundle)
        (args.out / "artifact.txt").write_bytes(artifact)
        reports_json = [
            {
                "case": label,
                **{name: json.loads(r.decode("utf-8")) for name, r in zip(names, row)},
            }
            for (label, *_), row in zip(cases, zip(*reports.values()))
        ]
        (args.out / "reports.json").write_text(
            json.dumps(reports_json, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    total = results.passed + len(results.failures)
    print(f"interop: {results.passed}/{total} checks passed")
    if results.failures:
        print(f"interop: {len(results.failures)} FAILED")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
