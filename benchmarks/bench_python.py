#!/usr/bin/env python3
"""
HORNET CPL overhead benchmarks, Python SDK (HCPL-05-6, evidence for claim K6).

Measures, for linear chains of N records (default N = 1000, 10000, 100000):

- emit+sign throughput: records/s for ``CPLEmitter.emit`` with a ``Signer``
  (record construction, JCS, SHA-256 record hash, Ed25519 signature), and
  emit alone without signing for comparison
- bytes per record: the JCS (canonical) size of each signed record
- bundle size: the JCS size of the bundle ``collect`` builds for the last record
- collect time, and ``verify_bundle`` time on the bundle bytes (strict
  parse, per-record hashes and signatures, chain checks and the artifact)

Every record is a realistic model step: a ``generate`` by a local LLM with
parameters, a hashed system prompt and input prompt, a ``models_used`` entry,
one ``user_input`` reference and one ``cpl_record`` reference to the
previous step. The content is 1 KiB of text (hashed, not stored, so its size
does not change the record size).

Usage::

    python benchmarks/bench_python.py [--sizes 1000,10000,100000] [--repeat 3]
                                      [--json PATH] [--markdown PATH]

The raw results are written as JSON (``--json``) and rendered into a
markdown report (``--markdown``) with the machine information.
"""

from __future__ import annotations

import argparse
import gc
import json
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
SDK_DIR = REPO_ROOT / "src" / "python"
if (SDK_DIR / "hornet_cpl").is_dir() and str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

from hornet_cpl import CPLEmitter, InputRef, RefType, Signer, generate_keypair  # noqa: E402
from hornet_cpl import pel  # noqa: E402
from hornet_cpl.chain import MemoryRecordStore, collect, verify_bundle  # noqa: E402

CONTENT = ("The quick brown fox jumps over the lazy dog. " * 24)[:1024]
SYSTEM_PROMPT = "You are a careful assistant. Answer using only the provided context."
PARAMETERS = {"temperature": 0.2, "top_p": 0.95, "max_tokens": 1024, "seed": 7}


def _emit(emitter: CPLEmitter, index: int, parent: Any, signer: Signer | None) -> Any:
    content = f"{index}:{CONTENT}"
    return emitter.emit(
        producer_type="local_llm",
        producer_id="ollama/qwen3:8b",
        producer_version="0.9.0",
        operation="generate",
        content=content,
        parameters=PARAMETERS,
        description="benchmark step",
        parent_records=[parent] if parent is not None else None,
        input_refs=[InputRef.for_content(RefType.USER_INPUT, f"user:msg-{index}", content)],
        models_used=["qwen3:8b"],
        system_prompt=SYSTEM_PROMPT,
        input_prompt=f"step {index}",
        signer=signer,
    )


def build_chain(size: int, signer: Signer | None) -> tuple[list[Any], float]:
    """Emit a linear chain of *size* records; return them and the elapsed seconds."""
    emitter = CPLEmitter()
    records: list[Any] = []
    parent = None
    gc.collect()
    start = time.perf_counter()
    for index in range(size):
        parent = _emit(emitter, index, parent, signer)
        records.append(parent)
    elapsed = time.perf_counter() - start
    return records, elapsed


def key_file(signer: Signer) -> bytes:
    return pel.canonicalize(
        [
            {
                "key_id": signer.key_id,
                "algorithm": "ed25519",
                "public_key": signer.public_key_b64url,
                "signer_id": signer.signer_id,
            }
        ]
    )


def bench_size(size: int, repeat: int, signer: Signer) -> dict[str, Any]:
    """Run every measurement for one chain size."""
    records, emit_sign_s = build_chain(size, signer)
    dicts = [record.to_dict() for record in records]
    record_bytes = [len(pel.canonicalize(d)) for d in dicts]

    store = MemoryRecordStore()
    for d in dicts:
        store.put(d)
    start = time.perf_counter()
    bundle = collect(dicts[-1], store, "artifact.txt")
    collect_s = time.perf_counter() - start
    bundle_bytes = pel.canonicalize(bundle)
    artifact = f"{size - 1}:{CONTENT}".encode("utf-8")
    keys = key_file(signer)
    del records, dicts, store, bundle

    verify_times = []
    for _ in range(repeat):
        gc.collect()
        start = time.perf_counter()
        report = verify_bundle(bundle_bytes, keys, artifact=artifact)
        verify_times.append(time.perf_counter() - start)
        if not report.valid:
            raise RuntimeError(f"benchmark bundle did not verify: {report.error_code}")
    verify_s = statistics.median(verify_times)
    return {
        "records": size,
        "emit_sign_seconds": emit_sign_s,
        "emit_sign_records_per_s": size / emit_sign_s,
        "record_bytes_mean": statistics.fmean(record_bytes),
        "record_bytes_min": min(record_bytes),
        "record_bytes_max": max(record_bytes),
        "collect_seconds": collect_s,
        "bundle_bytes": len(bundle_bytes),
        "verify_bundle_seconds_median": verify_s,
        "verify_bundle_seconds_all": verify_times,
        "verify_records_per_s": size / verify_s,
        "verify_us_per_record": 1e6 * verify_s / size,
    }


def machine_info() -> dict[str, Any]:
    cpu = platform.processor() or platform.machine()
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("model name"):
                    cpu = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    memory = None
    try:
        with open("/proc/meminfo", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("MemTotal"):
                    memory = f"{int(line.split()[1]) / 1024 / 1024:.1f} GiB"
                    break
    except OSError:
        pass
    try:
        import cryptography

        crypto_version = cryptography.__version__
    except ImportError:  # pragma: no cover - signing needs it
        crypto_version = None
    return {
        "date_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "python": f"{platform.python_implementation()} {platform.python_version()}",
        "os": f"{platform.system()} {platform.release()}",
        "machine": platform.machine(),
        "cpu": cpu,
        "logical_cpus": os.cpu_count(),
        "memory": memory,
        "cryptography": crypto_version,
    }


def run(sizes: list[int], repeat: int) -> dict[str, Any]:
    private_key, _public = generate_keypair()
    signer = Signer(private_key, "bench-signer")
    # Emit without signing, for comparison (1000 records or the smallest size).
    unsigned_n = min(1000, min(sizes))
    _records, unsigned_s = build_chain(unsigned_n, None)
    results = {
        "machine": machine_info(),
        "method": {
            "chain": "linear; each record references the previous one and one user_input",
            "content_bytes": len(CONTENT) + 5,
            "verify_input": "bundle as JCS bytes + key file + artifact bytes",
            "repeat": repeat,
            "timer": "time.perf_counter, single process, single thread",
        },
        "emit_only_records_per_s": unsigned_n / unsigned_s,
        "sizes": [],
    }
    for size in sizes:
        print(f"  chain of {size} records ...", file=sys.stderr, flush=True)
        results["sizes"].append(bench_size(size, repeat, signer))
    return results


def _fmt_bytes(n: float) -> str:
    if n >= 1024 * 1024:
        return f"{n / 1024 / 1024:.1f} MiB"
    if n >= 1024:
        return f"{n / 1024:.1f} KiB"
    return f"{n:.0f} B"


def render_markdown(results: dict[str, Any]) -> str:
    m = results["machine"]
    sizes = results["sizes"]
    lines = [
        "# Overhead benchmarks",
        "",
        "Generated by `python benchmarks/bench_python.py` (HCPL-05-6, evidence for claim K6 in",
        "[docs/CLAIMS.md](../docs/CLAIMS.md)). Do not edit by hand; re-run the benchmark.",
        "The raw output is [results-python.json](results-python.json).",
        "",
        "## Machine",
        "",
        f"- date: {m['date_utc']}",
        f"- CPU: {m['cpu']} ({m['logical_cpus']} logical CPUs), {m['machine']}",
        f"- memory: {m['memory']}",
        f"- OS: {m['os']}",
        f"- {m['python']}, cryptography {m['cryptography']}",
        "",
        "## Python SDK",
        "",
        f"Emit without signing: **{results['emit_only_records_per_s']:,.0f} records/s**.",
        "",
        "| Chain length | Emit+sign (records/s) | Bytes per record (mean) | Bundle size "
        "| collect | verify_bundle | verify per record |",
        "|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for s in sizes:
        lines.append(
            f"| {s['records']:,} | {s['emit_sign_records_per_s']:,.0f} | "
            f"{s['record_bytes_mean']:,.0f} | {_fmt_bytes(s['bundle_bytes'])} | "
            f"{s['collect_seconds']:.2f} s | {s['verify_bundle_seconds_median']:.2f} s | "
            f"{s['verify_us_per_record']:,.0f} µs |"
        )
    lines += [
        "",
        "## Method",
        "",
        f"- Chain: {results['method']['chain']}.",
        "- Record: a `generate` step by a local LLM with parameters, a hashed system prompt and",
        "  input prompt, `models_used`, and an Ed25519 signature. Content is about 1 KiB and is",
        "  hashed, not stored.",
        "- Emit+sign: wall time of `CPLEmitter.emit(..., signer=Signer)` over the whole chain,",
        "  including record construction, JCS canonicalization, the record hash and signing.",
        "- Bytes per record: JCS size of each signed record. Bundle size: JCS size of the",
        "  bundle `collect` builds for the last record.",
        f"- verify_bundle: {results['method']['verify_input']}; median of "
        f"{results['method']['repeat']} runs. It",
        "  includes the strict parse, the per-record hash and signature checks and the chain",
        "  checks (CPL 4.5). 100,000 records is the default `max_records` limit (CPL 4.4).",
        f"- Timer: {results['method']['timer']}.",
        "",
        "## Reading the numbers",
        "",
        "A model call takes from hundreds of milliseconds to minutes. Per record, emitting and",
        f"signing took {1e3 / sizes[-1]['emit_sign_records_per_s']:.2f} ms and verifying took "
        f"{sizes[-1]['verify_us_per_record'] / 1e3:.2f} ms (at {sizes[-1]['records']:,} records),",
        "in pure Python. Most of the verification time is JCS canonicalization in pure Python;",
        "the Ed25519 checks are a small share.",
        "",
        "## Other SDKs",
        "",
        "The TypeScript SDK section is written by `node benchmarks/bench_typescript.mjs`",
        "(same method); re-running this script keeps it.",
    ]
    return "\n".join(lines) + "\n"


TS_SECTION_START = "<!-- typescript-sdk:start -->"
TS_SECTION_END = "<!-- typescript-sdk:end -->"


def keep_typescript_section(old_report: str, new_report: str) -> str:
    """Return *new_report* with the TypeScript SDK section of *old_report*
    (written by bench_typescript.mjs, between its markers) put back before
    "## Other SDKs"; *new_report* unchanged when there is none.
    """
    start = old_report.find(TS_SECTION_START)
    end = old_report.find(TS_SECTION_END)
    if start == -1 or end < start:
        return new_report
    section = old_report[start : end + len(TS_SECTION_END)] + "\n"
    anchor = new_report.find("## Other SDKs")
    if anchor == -1:
        return new_report + "\n" + section
    return new_report[:anchor] + section + "\n" + new_report[anchor:]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HORNET CPL Python overhead benchmarks")
    parser.add_argument("--sizes", default="1000,10000,100000", help="comma-separated chain sizes")
    parser.add_argument("--repeat", type=int, default=3, help="verify_bundle runs per size")
    parser.add_argument("--json", default=str(HERE / "results-python.json"), help="raw output")
    parser.add_argument("--markdown", default=str(HERE / "RESULTS.md"), help="report")
    parser.add_argument("--no-write", action="store_true", help="print only")
    args = parser.parse_args(argv)
    sizes = [int(part) for part in args.sizes.split(",") if part.strip()]
    results = run(sizes, args.repeat)
    report = render_markdown(results)
    if args.no_write:
        print(report)
    else:
        Path(args.json).write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        markdown = Path(args.markdown)
        if markdown.exists():
            report = keep_typescript_section(markdown.read_text(encoding="utf-8"), report)
        markdown.write_text(report, encoding="utf-8")
        print(report)
        print(f"wrote {args.json} and {args.markdown}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
