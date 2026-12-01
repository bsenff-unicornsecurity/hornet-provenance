#!/usr/bin/env python3
"""
HORNET CPL multi-agent demo: retrieve -> generate -> summarize -> review -> human approve.

Every step emits a signed CPL v0.2 record. Every input is bound by hash in
``input_refs``: the user question, the retrieved documents and the parent
records. Prompts are hashed into ``transformation.system_prompt_hash`` and
``transformation.input_hash`` and never stored. The run then:

1. collects the bundle for the final artifact (CPL 5.3),
2. verifies it with ``verify_bundle`` against a key file and the artifact bytes,
3. verifies every record on its own with the CLI (``hornet-cpl verify``),
4. checks that no prompt text appears anywhere in the bundle,

and prints a short summary.

Model calls are stubbed by default: a deterministic local function stands in
for the LLM, so the demo runs offline in well under a second. To use a real
model, point the demo at any OpenAI-compatible endpoint (OpenAI, vLLM,
Ollama, llama.cpp server, ...)::

    export HCPL_DEMO_LLM_BASE_URL=http://localhost:11434/v1   # Ollama
    export HCPL_DEMO_LLM_MODEL=qwen3:8b
    export HCPL_DEMO_LLM_API_KEY=...                          # optional
    python demos/multi-agent/pipeline.py

The signing keys are throwaway Ed25519 keys generated at run time and never
written to disk; only the public key file (``keys.json``) is written.

Usage::

    python demos/multi-agent/pipeline.py [--out DIR] [--stub] [--interactive] [--quiet]

Exit status: 0 when every verification passed, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Prefer the SDK in this repository over any installed copy, so the demo
# always exercises the code it ships with.
REPO_ROOT = Path(__file__).resolve().parents[2]
SDK_DIR = REPO_ROOT / "src" / "python"
if (SDK_DIR / "hornet_cpl").is_dir() and str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

from hornet_cpl import (  # noqa: E402
    CPLEmitter,
    CPLRecord,
    ExecutionEnvironment,
    InputRef,
    ProviderRef,
    RefType,
    Signer,
    generate_keypair,
    key_id_for,
)
from hornet_cpl import pel  # noqa: E402
from hornet_cpl.chain import MemoryRecordStore, collect, verify_bundle  # noqa: E402

ENV_BASE_URL = "HCPL_DEMO_LLM_BASE_URL"
ENV_MODEL = "HCPL_DEMO_LLM_MODEL"
ENV_API_KEY = "HCPL_DEMO_LLM_API_KEY"

PIPELINE_SIGNER_ID = "demo-pipeline"
APPROVER_SIGNER_ID = "demo-approver"
SUBJECT_NAME = "approved-summary.txt"

# ---------------------------------------------------------------------------
# The fixed demo inputs: a question and a small document corpus.
# ---------------------------------------------------------------------------

QUESTION = (
    "Why did the payments API return errors on 2026-09-01 between 14:02 and 14:31 UTC, "
    "and what fixed it?"
)

CORPUS: dict[str, str] = {
    "doc:incident-log-2026-09-01": (
        "14:02 UTC payments-api error rate rises to 38%. 14:04 alert fires: connection pool "
        "exhausted on payments-db-primary. 14:11 on-call finds a new batch export job holding "
        "long transactions. 14:19 export job paused. 14:24 pool recovers. 14:31 error rate "
        "back under 0.1%."
    ),
    "doc:runbook-payments-db": (
        "Connection pool exhaustion on payments-db-primary: identify long-running "
        "transactions, pause non-critical batch jobs, and only then consider raising the "
        "pool size. Batch jobs must use the read replica."
    ),
    "doc:change-log-2026-09": (
        "2026-09-01 13:55 UTC deploy of reporting-export v2.3 configured against the primary "
        "database instead of the read replica (config typo). Fixed in v2.3.1 on 2026-09-02."
    ),
    "doc:office-lunch-menu": "Tuesday: lentil soup. Wednesday: tacos. Thursday: pasta bake.",
}

SYSTEM_PROMPTS: dict[str, str] = {
    "generate": (
        "You are an incident analyst. Answer the question using only the provided passages. "
        "Cite the passage ids you rely on."
    ),
    "summarize": "Summarize the analysis in at most three sentences for an executive audience.",
    "review": (
        "You are a reviewer. Check the summary against the analysis. Reply 'APPROVE:' or "
        "'REJECT:' followed by one sentence of reasoning."
    ),
}


# ---------------------------------------------------------------------------
# Model backends: a deterministic stub and an optional OpenAI-compatible endpoint.
# ---------------------------------------------------------------------------


@dataclass
class Completion:
    """One model answer plus what the provenance record needs to know about it."""

    text: str
    model: str
    request_id: str | None = None


class StubLLM:
    """A deterministic stand-in for an LLM, so the demo runs offline."""

    model = "stub/deterministic-llm"
    producer_type = "local_llm"
    environment = ExecutionEnvironment.LOCAL
    provider = None

    def complete(self, step: str, system: str, user: str) -> Completion:
        del system  # the stub ignores it, a real model would not
        if step == "generate":
            text = (
                "The errors were caused by connection pool exhaustion on payments-db-primary. "
                "A reporting-export v2.3 deploy at 13:55 UTC was misconfigured to use the "
                "primary database, and its long transactions held connections "
                "[doc:change-log-2026-09, doc:incident-log-2026-09-01]. On-call paused the "
                "export job at 14:19, following the runbook [doc:runbook-payments-db]; the pool "
                "recovered by 14:24 and errors cleared at 14:31. The config was fixed in v2.3.1."
            )
        elif step == "summarize":
            text = (
                "A misconfigured reporting export pointed at the primary payments database "
                "exhausted its connection pool, causing payments API errors from 14:02 to 14:31 "
                "UTC on 2026-09-01. Pausing the export restored service, and a config fix "
                "(v2.3.1) shipped the next day."
            )
        elif step == "review":
            ok = "primary" in user and "export" in user
            text = (
                "APPROVE: the summary matches the analysis and cites no unsupported cause."
                if ok
                else "REJECT: the summary does not state the cause found in the analysis."
            )
        else:  # pragma: no cover - the pipeline only uses the steps above
            raise ValueError(step)
        return Completion(text=text, model=self.model)


class OpenAICompatibleLLM:
    """A chat-completions client for any OpenAI-compatible endpoint (stdlib only)."""

    def __init__(self, base_url: str, model: str, api_key: str | None) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        host = urllib.parse.urlparse(self.base_url).hostname or ""
        local = host in ("localhost", "127.0.0.1", "::1") or host.endswith(".local")
        self.producer_type = "local_llm" if local else "external_llm"
        self.environment = ExecutionEnvironment.LOCAL if local else ExecutionEnvironment.REMOTE
        self.provider = "openai-compatible:" + host

    def complete(self, step: str, system: str, user: str) -> Completion:
        del step
        body = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0.2,
            "max_tokens": 400,
        }
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        request = urllib.request.Request(
            self.base_url + "/chat/completions",
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
            data = json.loads(response.read().decode("utf-8"))
        text = data["choices"][0]["message"]["content"] or ""
        return Completion(
            text=text, model=data.get("model") or self.model, request_id=data.get("id")
        )


def llm_from_env(force_stub: bool = False) -> StubLLM | OpenAICompatibleLLM:
    """Return the OpenAI-compatible client when configured, else the stub."""
    base_url = os.environ.get(ENV_BASE_URL)
    model = os.environ.get(ENV_MODEL)
    if force_stub or not base_url or not model:
        return StubLLM()
    return OpenAICompatibleLLM(base_url, model, os.environ.get(ENV_API_KEY))


# ---------------------------------------------------------------------------
# The pipeline.
# ---------------------------------------------------------------------------


@dataclass
class Step:
    """One pipeline step as the summary prints it."""

    name: str
    record: CPLRecord
    content: str
    signer_id: str


@dataclass
class PipelineRun:
    """Everything a run produced; the tamper campaign reuses it."""

    steps: list[Step]
    bundle: dict[str, Any]
    key_file: bytes
    artifact: bytes
    signers: dict[str, Signer]
    prompts: list[str]
    llm_model: str
    out_dir: Path | None = None
    report: Any = None
    cli_results: list[tuple[str, int, dict[str, Any]]] = field(default_factory=list)


def make_signer(signer_id: str) -> Signer:
    """A throwaway Ed25519 signer; the private key lives only in memory."""
    private_key, _public_key = generate_keypair()
    return Signer(private_key, signer_id)


def key_file_for(signers: list[Signer]) -> bytes:
    """A PEL 5.1 key file pinning each signer's public key to its signer_id."""
    entries = [
        {
            "key_id": key_id_for(signer.public_key_b64url),
            "algorithm": "ed25519",
            "public_key": signer.public_key_b64url,
            "signer_id": signer.signer_id,
        }
        for signer in signers
    ]
    return pel.canonicalize(entries) + b"\n"


def _retrieve(question: str, corpus: dict[str, str], k: int = 3) -> list[str]:
    """A tiny keyword retriever: rank documents by shared words with the question."""
    words = {w.strip("?,.:").lower() for w in question.split() if len(w) > 3}
    scored = []
    for doc_id, text in corpus.items():
        doc_words = {w.strip("?,.:()[]").lower() for w in text.split()}
        scored.append((len(words & doc_words), doc_id))
    scored.sort(key=lambda item: (-item[0], item[1]))
    return [doc_id for score, doc_id in scored[:k] if score > 0]


def _ask(approver_interactive: bool, summary: str, review: str) -> bool:
    """The human approval step (automatic unless --interactive)."""
    if not approver_interactive:
        return review.startswith("APPROVE")
    print("\n--- summary for approval ---\n" + summary + "\n--- reviewer: " + review)
    return input("Approve and publish? [y/N] ").strip().lower() in ("y", "yes")


def run_pipeline(
    llm: StubLLM | OpenAICompatibleLLM | None = None,
    interactive: bool = False,
) -> PipelineRun:
    """Run the five steps and return the records, bundle, key file and artifact.

    Raises:
        RuntimeError: when the human approver rejects the summary.
    """
    llm = llm or StubLLM()
    pipeline_signer = make_signer(PIPELINE_SIGNER_ID)
    approver_signer = make_signer(APPROVER_SIGNER_ID)
    emitter = CPLEmitter()
    store = MemoryRecordStore()
    steps: list[Step] = []
    prompts: list[str] = [QUESTION]
    params = {"temperature": 0.2, "max_tokens": 400}
    question_ref = InputRef.for_content(RefType.USER_INPUT, "user:question-1", QUESTION)

    def model_step(name: str, operation: str, user: str, parents: list[CPLRecord]) -> Step:
        system = SYSTEM_PROMPTS[name]
        prompts.extend([system, user])
        answer = llm.complete(name, system, user)
        record = emitter.emit(
            producer_type="agent" if name == "review" else llm.producer_type,
            producer_id=("agent/reviewer:" + answer.model) if name == "review" else answer.model,
            producer_version="1.0.0",
            execution_environment=llm.environment,
            operation=operation,
            content=answer.text,
            parameters=params,
            description=f"{name} step of the multi-agent demo",
            parent_records=parents,
            input_refs=[question_ref] if name == "generate" else None,
            models_used=[answer.model],
            provider_refs=(
                [ProviderRef(llm.provider, answer.request_id)]
                if llm.provider and answer.request_id
                else None
            ),
            system_prompt=system,
            input_prompt=user,
            signer=pipeline_signer,
        )
        store.put(record)
        return Step(name, record, answer.text, PIPELINE_SIGNER_ID)

    # 1. retrieve (a tool): inputs are the question and the documents it returned.
    hits = _retrieve(QUESTION, CORPUS)
    passages = "\n".join(f"[{doc_id}] {CORPUS[doc_id]}" for doc_id in hits)
    retrieve = emitter.emit(
        producer_type="tool",
        producer_id="retriever/keyword-v1",
        producer_version="1.0.0",
        operation="retrieve",
        content=passages,
        parameters={"provider_specific": {"k": 3}},
        description="keyword retrieval over the incident corpus",
        input_refs=[question_ref]
        + [InputRef.for_content(RefType.DOCUMENT, doc_id, CORPUS[doc_id]) for doc_id in hits],
        tools_invoked=["retriever/keyword-v1"],
        datasets=["incident-corpus-2026-09"],
        signer=pipeline_signer,
    )
    store.put(retrieve)
    steps.append(Step("retrieve", retrieve, passages, PIPELINE_SIGNER_ID))

    # 2. generate, 3. summarize, 4. review (models and an agent).
    generate = model_step(
        "generate", "generate", f"Question: {QUESTION}\n\nPassages:\n{passages}", [retrieve]
    )
    steps.append(generate)
    summarize = model_step(
        "summarize", "summarize", f"Analysis:\n{generate.content}", [generate.record]
    )
    steps.append(summarize)
    review = model_step(
        "review",
        "review",
        f"Analysis:\n{generate.content}\n\nSummary:\n{summarize.content}",
        [generate.record, summarize.record],
    )
    steps.append(review)

    # 5. human approval: the approved summary is the published artifact.
    if not _ask(interactive, summarize.content, review.content):
        raise RuntimeError("the approver rejected the summary; nothing was published")
    artifact = summarize.content.encode("utf-8")
    approve = emitter.emit(
        producer_type="human",
        producer_id="human:demo-approver",
        producer_version="n/a",
        operation="decide",
        content=artifact,
        description="approved the summary for publication",
        parent_records=[summarize.record, review.record],
        signer=approver_signer,
    )
    store.put(approve)
    steps.append(Step("approve", approve, summarize.content, APPROVER_SIGNER_ID))

    key_file = key_file_for([pipeline_signer, approver_signer])
    bundle = collect(approve, store, SUBJECT_NAME)
    return PipelineRun(
        steps=steps,
        bundle=bundle,
        key_file=key_file,
        artifact=artifact,
        signers={PIPELINE_SIGNER_ID: pipeline_signer, APPROVER_SIGNER_ID: approver_signer},
        prompts=prompts,
        llm_model=llm.model,
    )


# ---------------------------------------------------------------------------
# Writing and verifying.
# ---------------------------------------------------------------------------


def write_outputs(run: PipelineRun, out_dir: Path) -> None:
    """Write the bundle, key file, artifact, records and step outputs to *out_dir*."""
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "records").mkdir(exist_ok=True)
    (out_dir / "contents").mkdir(exist_ok=True)
    (out_dir / "bundle.json").write_bytes(pel.canonicalize(run.bundle) + b"\n")
    (out_dir / "keys.json").write_bytes(run.key_file)
    (out_dir / SUBJECT_NAME).write_bytes(run.artifact)
    for index, step in enumerate(run.steps, start=1):
        stem = f"{index:02d}-{step.name}"
        (out_dir / "records" / f"{stem}.json").write_bytes(
            pel.canonicalize(step.record.to_dict()) + b"\n"
        )
        (out_dir / "contents" / f"{stem}.txt").write_bytes(step.content.encode("utf-8"))
    run.out_dir = out_dir


def cli_command() -> list[str]:
    """The ``hornet-cpl`` command, run from this repository's SDK."""
    return [sys.executable, "-m", "hornet_cpl.cli"]


def cli_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SDK_DIR) + os.pathsep + env.get("PYTHONPATH", "")
    return env


def verify_with_cli(run: PipelineRun) -> list[tuple[str, int, dict[str, Any]]]:
    """Run ``hornet-cpl verify --keys --content --require-signature --json`` per record."""
    assert run.out_dir is not None
    results = []
    for index, step in enumerate(run.steps, start=1):
        stem = f"{index:02d}-{step.name}"
        proc = subprocess.run(
            cli_command()
            + [
                "verify",
                str(run.out_dir / "records" / f"{stem}.json"),
                "--keys",
                str(run.out_dir / "keys.json"),
                "--content",
                str(run.out_dir / "contents" / f"{stem}.txt"),
                "--require-signature",
                "--json",
            ],
            capture_output=True,
            env=cli_env(),
            check=False,
        )
        report = json.loads(proc.stdout.decode("utf-8")) if proc.stdout else {}
        results.append((stem, proc.returncode, report))
    run.cli_results = results
    return results


def prompts_leaked(run: PipelineRun) -> list[str]:
    """Return every prompt whose text appears in the serialized bundle (should be none)."""
    text = json.dumps(run.bundle, ensure_ascii=False)
    return [prompt for prompt in run.prompts if prompt in text]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[1])
    parser.add_argument(
        "--out", default=str(Path(__file__).resolve().parent / "out"), help="output directory"
    )
    parser.add_argument("--stub", action="store_true", help="ignore the endpoint env vars")
    parser.add_argument("--interactive", action="store_true", help="ask before approving")
    parser.add_argument("--quiet", action="store_true", help="print only the verdict")
    args = parser.parse_args(argv)

    llm = llm_from_env(force_stub=args.stub)
    run = run_pipeline(llm, interactive=args.interactive)
    out_dir = Path(args.out)
    write_outputs(run, out_dir)
    run.report = verify_bundle(run.bundle, run.key_file, artifact=run.artifact)
    cli = verify_with_cli(run)
    leaked = prompts_leaked(run)
    cli_ok = all(code == 0 and report.get("valid") is True for _, code, report in cli)
    ok = run.report.valid and cli_ok and not leaked

    if not args.quiet:
        backend = "stubbed model" if isinstance(llm, StubLLM) else f"{llm.model} via {llm.provider}"
        print(f"HORNET CPL multi-agent demo ({backend})\n")
        print(f"  {'#':<2} {'step':<10} {'producer':<42} {'inputs':<28} signer")
        for index, step in enumerate(run.steps, start=1):
            data = step.record.to_dict()
            kinds: dict[str, int] = {}
            for ref in data["input_refs"]:
                kinds[ref["ref_type"]] = kinds.get(ref["ref_type"], 0) + 1
            inputs = ", ".join(f"{n} {k}" for k, n in kinds.items())
            producer = f"{data['origin']['producer_type']} {data['origin']['producer_id']}"
            print(f"  {index:<2} {step.name:<10} {producer[:42]:<42} {inputs:<28} {step.signer_id}")
        size = len(pel.canonicalize(run.bundle))
        print(f"\n  bundle:   {out_dir / 'bundle.json'} ({len(run.steps)} records, {size} bytes)")
        print(f"  artifact: {out_dir / SUBJECT_NAME} {pel.content_hash(run.artifact)}")
        print(f"  keys:     {out_dir / 'keys.json'} (2 throwaway keys, private halves not saved)")
        verdict = "VALID" if run.report.valid else f"INVALID ({run.report.error_code})"
        print(f"\n  verify_bundle (with artifact bytes): {verdict}")
        passed = sum(1 for _, code, report in cli if code == 0 and report.get("valid") is True)
        print(f"  hornet-cpl verify, per record:       {passed}/{len(cli)} valid")
        print(
            f"  prompts in the bundle:               {len(leaked)} of {len(run.prompts)} "
            "(only their hashes are recorded)"
        )
        print(
            "\n  Verify it yourself: the bundle, keys.json and the artifact are all you need,\n"
            "  no network and no access to the pipeline."
        )
    print("RESULT: " + ("all checks passed" if ok else "VERIFICATION FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
