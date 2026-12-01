"""
Tests for the proof demos, the tamper campaign, the benchmarks and the
integration examples (HCPL-05-5, 05-5b, 05-6, 05-7).

Everything runs offline: the multi-agent demo with its stubbed model, the
integration examples in ``--dry-run`` mode, the benchmark on a tiny chain.
The 100,000-record benchmark is not run here.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import sys
from pathlib import Path
from types import ModuleType

import pytest

pytest.importorskip("cryptography")

REPO = Path(__file__).resolve().parents[2]


def _load(name: str, path: Path) -> ModuleType:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def pipeline() -> ModuleType:
    # The campaign imports the pipeline under this name; share one module.
    return _load("hcpl_demo_pipeline", REPO / "demos" / "multi-agent" / "pipeline.py")


@pytest.fixture(scope="module")
def campaign(pipeline: ModuleType) -> ModuleType:
    return _load("hcpl_demo_campaign", REPO / "demos" / "tamper" / "campaign.py")


# ---------------------------------------------------------------------------
# Multi-agent demo
# ---------------------------------------------------------------------------


def test_multi_agent_demo_runs_and_verifies(
    pipeline: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    for name in (pipeline.ENV_BASE_URL, pipeline.ENV_MODEL, pipeline.ENV_API_KEY):
        monkeypatch.delenv(name, raising=False)
    assert pipeline.main(["--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "verify_bundle (with artifact bytes): VALID" in out
    assert "5/5 valid" in out
    for name in ("bundle.json", "keys.json", pipeline.SUBJECT_NAME):
        assert (tmp_path / name).is_file()
    assert len(list((tmp_path / "records").glob("*.json"))) == 5


def test_multi_agent_bundle_shape(pipeline: ModuleType) -> None:
    from hornet_cpl.chain import verify_bundle

    run = pipeline.run_pipeline()
    records = run.bundle["records"]
    assert [r["transformation"]["operation"] for r in records] == [
        "retrieve",
        "generate",
        "summarize",
        "review",
        "decide",
    ]
    assert records[-1]["origin"]["producer_type"] == "human"
    # every model step hashes its prompts, and no prompt text is stored
    for record in records[1:4]:
        assert record["transformation"]["system_prompt_hash"].startswith("sha256:")
        assert record["transformation"]["input_hash"].startswith("sha256:")
    assert pipeline.prompts_leaked(run) == []
    report = verify_bundle(run.bundle, run.key_file, artifact=run.artifact)
    assert report.valid and report.artifact_checked
    # the approval is signed by the approver's key, the rest by the pipeline's
    signers = [r["integrity"]["signature"]["signer_id"] for r in records]
    assert signers == ["demo-pipeline"] * 4 + ["demo-approver"]


def test_multi_agent_stub_is_default(pipeline: ModuleType, monkeypatch) -> None:
    monkeypatch.delenv(pipeline.ENV_BASE_URL, raising=False)
    assert isinstance(pipeline.llm_from_env(), pipeline.StubLLM)
    monkeypatch.setenv(pipeline.ENV_BASE_URL, "http://localhost:1/v1")
    monkeypatch.setenv(pipeline.ENV_MODEL, "m")
    llm = pipeline.llm_from_env()
    assert isinstance(llm, pipeline.OpenAICompatibleLLM)
    assert llm.producer_type == "local_llm"
    assert isinstance(pipeline.llm_from_env(force_stub=True), pipeline.StubLLM)


# ---------------------------------------------------------------------------
# Offline-verify demo
# ---------------------------------------------------------------------------


def test_offline_verify_demo(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    module = _load(
        "hcpl_demo_offline_verify", REPO / "demos" / "offline-verify" / "verify_offline.py"
    )
    sdks = ["python"]
    if shutil.which("node") and (REPO / "src" / "typescript" / "dist" / "cli.js").is_file():
        sdks.append("typescript")
    # Rust runs in the CI demos job, not here (cargo is not assumed in tests).
    assert module.main(["--sdk", ",".join(sdks), "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    for sdk in sdks:
        assert f"PASS {sdk}: bundle valid (exit 0), flipped artifact rejected (exit 1" in out
    assert f"offline verification: PASS ({', '.join(sdks)})" in out


# ---------------------------------------------------------------------------
# Tamper campaign
# ---------------------------------------------------------------------------


def test_tamper_campaign_detects_every_mutation(campaign: ModuleType) -> None:
    _run, outcomes = campaign.run_campaign()
    stats = campaign.summarize(outcomes)
    missed = [f"[{o.mutation.category}] {o.mutation.name}" for o in stats["missed"]]
    assert missed == [], "mutations that must be detected were accepted"
    mismatched = [o.mutation.name for o in stats["by_design_mismatch"]]
    assert mismatched == []
    assert stats["must_detect"] > 700
    assert stats["detected"] == stats["must_detect"]
    # every class of attack named in the card is present
    categories = {o.mutation.category for o in outcomes}
    for needed in (
        "field: remove",
        "field: flip value",
        "field: reorder array",
        "records: reorder",
        "records: drop",
        "graph: swap parent",
        "graph: add orphan",
        "artifact: substitute",
        "keys: untrusted re-sign",
        "keys: other trusted key",
    ):
        assert needed in categories
    # the by-design re-signing by another trusted key is caught by attribution
    for outcome in outcomes:
        if outcome.mutation.expected_signers:
            assert outcome.policy.startswith("caught"), outcome.mutation.name


def test_tamper_results_file_is_current_claim() -> None:
    text = (REPO / "demos" / "tamper" / "RESULTS.md").read_text(encoding="utf-8")
    match = re.search(r"must be detected: \*\*(\d+)\*\*, detected: \*\*(\d+)\*\* \(100\.0%\)", text)
    assert match and match.group(1) == match.group(2)


def test_tamper_campaign_main_writes_table(campaign: ModuleType, tmp_path: Path, capsys) -> None:
    results = tmp_path / "RESULTS.md"
    assert campaign.main(["--results", str(results)]) == 0
    assert "| # | Class | Mutation |" in results.read_text(encoding="utf-8")
    assert "RESULT: 100%" in capsys.readouterr().out


_FLIP_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_:x"


@pytest.mark.parametrize("ch", list(_FLIP_ALPHABET))
def test_flip_str_always_changes_the_value(campaign: ModuleType, ch: str) -> None:
    # Regression: an upper-case "B" at the flipped position was mapped to
    # itself, so the "field: flip value" mutation of a signature value or
    # key id was a no-op about 1 run in 5 (fresh demo keys every run) and
    # the unchanged record was reported as MISSED.
    for text in (ch, "A" * 43 + ch + "A" * 42, "0" * 8 + ch):
        flipped = campaign._flip_str(text)
        assert flipped != text
        assert len(flipped) == len(text)


def test_every_field_flip_changes_the_bundle(campaign: ModuleType, pipeline: ModuleType) -> None:
    # Every "field: flip value" mutation, of every field (the signature
    # values and key ids included), differs from the untouched bundle.
    run = pipeline.run_pipeline()
    flips = [
        m
        for m in campaign.field_mutations(run.bundle, run.artifact)
        if m.category == "field: flip value"
    ]
    assert flips
    assert all(m.bundle != run.bundle for m in flips)


def test_tamper_results_are_deterministic(
    campaign: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Two runs write byte-identical RESULTS.md files, identical to the
    # committed one; the machine information goes to stdout only.
    first, second = tmp_path / "first.md", tmp_path / "second.md"
    assert campaign.main(["--results", str(first)]) == 0
    assert campaign.main(["--results", str(second)]) == 0
    out = capsys.readouterr().out
    written = first.read_bytes()
    assert written == second.read_bytes()
    assert written == (REPO / "demos" / "tamper" / "RESULTS.md").read_bytes()
    info = campaign.machine_info()
    assert info in out
    assert info.encode() not in written
    assert b"Python 3." not in written


# ---------------------------------------------------------------------------
# Benchmarks
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def bench() -> ModuleType:
    return _load("hcpl_bench_python", REPO / "benchmarks" / "bench_python.py")


def test_benchmark_small_chain(bench: ModuleType) -> None:
    results = bench.run([20], repeat=1)
    (size,) = results["sizes"]
    assert size["records"] == 20
    assert size["emit_sign_records_per_s"] > 0
    assert size["bundle_bytes"] > 20 * 500
    assert "| 20 |" in bench.render_markdown(results)


@pytest.mark.skip(reason="the 100,000-record benchmark is not run in tests; see benchmarks/")
def test_benchmark_100k(bench: ModuleType) -> None:  # pragma: no cover
    bench.run([100000], repeat=1)


# ---------------------------------------------------------------------------
# Integration examples
# ---------------------------------------------------------------------------

INTEGRATIONS = REPO / "examples" / "integrations"


@pytest.mark.parametrize("name", ["openai_compatible", "anthropic_messages", "tool_call"])
def test_integration_example_dry_run(name: str, capsys) -> None:
    module = _load(f"hcpl_example_{name}", INTEGRATIONS / f"{name}.py")
    assert module.main(["--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "verified: True" in out
    assert re.search(r"stored in the records?: 0", out)


def test_integration_line_counts_match_readme() -> None:
    counter = _load("hcpl_example_count_lines", INTEGRATIONS / "count_lines.py")
    readme = (INTEGRATIONS / "README.md").read_text(encoding="utf-8")
    for name, count in counter.counts().items():
        assert re.search(rf"\| `{re.escape(name)}` \| [^|]+ \| {count} \|", readme), name
