"""Tests for the release provenance scripts in scripts/provenance/.

A throwaway git repository is built per test; records are signed with the
published RFC 8032 section 7.1 TEST 1 key (operator) and TEST 2 key
(harness), which are never used for the real chain.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")

from hornet_cpl import pel  # noqa: E402
from hornet_cpl.chain import verify_bundle  # noqa: E402
from hornet_cpl.signing import derive_public_key, key_id_for  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "scripts" / "provenance"
SRC_PYTHON = REPO_ROOT / "src" / "python"

sys.path.insert(0, str(SCRIPTS))
import genesis as genesis_script  # noqa: E402
import release_chain as rc  # noqa: E402

# RFC 8032 section 7.1, TEST 1 and TEST 2 secret keys.
OPERATOR_SEED_HEX = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
HARNESS_SEED_HEX = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"

DECISIONS_MD = """# DECISIONS

## D1–D18

| # | Decision | Detail |
|---|---|---|
| **D1** | Canonical form | RFC 8785 JCS. |
| **D9** | Vocabulary | The v0.2 vocabulary. |

## Amendments

**Nesting depth (refines D1).** D1 gains a nesting-depth limit.
It is 256 by default.

**Vocabulary note (refines D9).** One more line.
"""


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _key_file(path: Path, seed_hex: str) -> Path:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(_b64url(bytes.fromhex(seed_hex)) + "\n")
    return path


def _pinned(seed_hex: str, signer_id: str) -> dict[str, Any]:
    public = derive_public_key(_b64url(bytes.fromhex(seed_hex)))
    return {
        "key_id": key_id_for(public),
        "algorithm": "ed25519",
        "public_key": public,
        "signer_id": signer_id,
    }


def _env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_PYTHON) + os.pathsep + env.get("PYTHONPATH", "")
    env.update(
        GIT_AUTHOR_NAME="t",
        GIT_AUTHOR_EMAIL="t@example.invalid",
        GIT_COMMITTER_NAME="t",
        GIT_COMMITTER_EMAIL="t@example.invalid",
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_CONFIG_NOSYSTEM="1",
    )
    return env


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        env=_env(),
        text=True,
    ).stdout.strip()


def _commit(repo: Path, files: dict[str, str], message: str) -> str:
    for name, text in files.items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        _git(repo, "add", name)
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


class Chain:
    """A synthetic repository, key files and a transcript of script output."""

    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.repo = tmp / "repo"
        self.repo.mkdir()
        _git(self.repo, "init", "-q", "-b", "development")
        self.baseline = _commit(
            self.repo,
            {"README.md": "baseline\n", "docs/specs/DECISIONS.md": DECISIONS_MD},
            "baseline",
        )
        secrets = tmp / "secrets"
        secrets.mkdir()
        self.operator_key = _key_file(secrets / "operator.key", OPERATOR_SEED_HEX)
        self.harness_key = _key_file(secrets / "harness.key", HARNESS_SEED_HEX)
        self.keys = self.repo / "provenance" / "keys.json"
        self.keys.parent.mkdir(parents=True)
        self.keys.write_bytes(
            pel.canonicalize(
                [
                    _pinned(OPERATOR_SEED_HEX, "operator"),
                    _pinned(HARNESS_SEED_HEX, "harness"),
                ]
            )
            + b"\n"
        )
        self.records = self.repo / "provenance" / "records"
        self.bundles = self.repo / "provenance" / "bundles"
        self.inputs = tmp / "inputs"
        self.inputs.mkdir()
        self.board = self.inputs / "board.json"
        self.cards: list[dict[str, Any]] = []
        self.transcript: list[str] = []

    def write_input(self, name: str, data: bytes) -> Path:
        path = self.inputs / name
        path.write_bytes(data)
        return path

    def run(self, script: str, *args: str, expect: int = 0) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [sys.executable, str(SCRIPTS / script), *args],
            capture_output=True,
            env=_env(),
            text=True,
            cwd=str(self.repo),
            check=False,
        )
        self.transcript += [result.stdout, result.stderr]
        assert result.returncode == expect, (result.stdout, result.stderr)
        return result

    def genesis(self) -> subprocess.CompletedProcess[str]:
        return self.run(
            "genesis.py",
            "--baseline", self.baseline,
            "--recording-commit", self.baseline,
            "--review-report", str(self.write_input("review-report.md", b"review report\n")),
            "--plan", str(self.write_input("plan.md", b"program plan\n")),
            "--statement", "The release chain starts at the baseline commit.",
            "--git-repo", str(self.repo),
            "--key", str(self.operator_key),
            "--out-dir", str(self.records),
        )  # fmt: skip

    def add_card(self, key: str, files: dict[str, str], after: list[str]) -> str:
        merge = _commit(self.repo, files, f"{key}: work")
        self.cards.append(
            {
                "card_key": key,
                "ask": f"{key}: do the work described here.",
                "after": after,
                "metadata": {
                    "merge_commit": merge,
                    "model": "example-model-7b",
                    "model_version": "2026.09",
                    "graph_run_id": f"run-{key}-0001",
                    "decisions": ["D9"],
                    "review_model": "example-review-model",
                    "review_model_version": "2026.09",
                },
            }
        )
        self.board.write_text(json.dumps({"cards": self.cards}), encoding="utf-8")
        return merge

    def card_records(self, key: str, review: bytes = b"PASS\n") -> None:
        self.run(
            "emit_card_record.py", key,
            "--board-json", str(self.board),
            "--git-repo", str(self.repo),
            "--key", str(self.harness_key),
            "--signer-id", "harness",
            "--out-dir", str(self.records),
            "--run-payload", str(self.write_input(f"{key}.payload.json", b'{"status":"ok"}')),
            "--review-report", str(self.write_input(f"{key}.review.md", review)),
            "--verify-report", str(self.write_input(f"{key}.junit.xml", b"<testsuite/>")),
            "--verify-tool", "pytest@8.3.4",
        )  # fmt: skip
        self.run(
            "emit_merge_record.py", key,
            "--board-json", str(self.board),
            "--git-repo", str(self.repo),
            "--key", str(self.operator_key),
            "--out-dir", str(self.records),
        )  # fmt: skip

    def compose(self, artifacts: list[Path], expect: int = 0) -> subprocess.CompletedProcess[str]:
        args = [
            "--attestation", str(self.write_input("attestation.jsonl", b'{"slsa":"v1"}\n')),
            "--keys", str(self.keys),
            "--release-commit", "HEAD",
            "--git-repo", str(self.repo),
            "--key", str(self.operator_key),
            "--out-dir", str(self.records),
            "--bundle-dir", str(self.bundles),
            "--tool-version", "python-build=1.6.1",
            "--tool-version", "npm=11.20.0",
        ]  # fmt: skip
        for artifact in artifacts:
            args += ["--artifact", str(artifact)]
        return self.run("compose_release.py", *args, expect=expect)

    def record_files(self) -> list[Path]:
        return sorted(self.records.glob("*.json"))

    def steps(self) -> list[tuple[str, str]]:
        out = []
        for path in self.record_files():
            record = json.loads(path.read_bytes())
            meta = rc.release_meta(record)
            assert meta is not None
            out.append(meta)
        return out


def _full_chain(tmp_path: Path) -> tuple[Chain, list[Path]]:
    chain = Chain(tmp_path)
    chain.genesis()
    chain.add_card("HCPL-T-1", {"README.md": "changed\n", "src/a.py": "A = 1\n"}, [])
    chain.card_records("HCPL-T-1")
    chain.add_card("HCPL-T-2", {"src/b.py": "B = 2\n"}, ["HCPL-T-1"])
    chain.card_records("HCPL-T-2")
    wheel = chain.write_input("hornet_cpl-0.2.0-py3-none-any.whl", b"wheel bytes")
    tarball = chain.write_input("hornet-cpl-0.2.0.tgz", b"tarball bytes")
    chain.compose([wheel, tarball])
    return chain, [wheel, tarball]


def test_parse_decisions() -> None:
    rows, amendments = genesis_script.parse_decisions(DECISIONS_MD)
    assert rows == [
        ("D1", "| **D1** | Canonical form | RFC 8785 JCS. |"),
        ("D9", "| **D9** | Vocabulary | The v0.2 vocabulary. |"),
    ]
    assert amendments == [
        "**Nesting depth (refines D1).** D1 gains a nesting-depth limit.\nIt is 256 by default.",
        "**Vocabulary note (refines D9).** One more line.",
    ]


def test_full_chain_verifies(tmp_path: Path) -> None:
    chain, artifacts = _full_chain(tmp_path)
    steps = {step for step, _key in chain.steps()}
    assert steps == set(rc.STEPS)

    keys = chain.keys.read_bytes()
    for artifact in artifacts:
        bundle_path = chain.bundles / f"{artifact.name}.provenance.json"
        bundle_bytes = bundle_path.read_bytes()
        bundle = json.loads(bundle_bytes)
        assert bundle["subject"] == {
            "name": artifact.name,
            "content_hash": pel.content_hash(artifact.read_bytes()),
        }
        report = verify_bundle(bundle_bytes, keys, artifact=artifact.read_bytes())
        assert report.valid, report.to_dict()
        assert report.artifact_checked
        bundle_steps = {rc.release_meta(r)[0] for r in bundle["records"]}  # type: ignore[index]
        assert bundle_steps == set(rc.STEPS)
        # The one decision in the ancestry (D9) is retroactive and listed.
        retro = [
            r["record_id"]
            for r in bundle["records"]
            if "x-hcpl-retroactive" in r.get("extensions", {})
        ]
        assert list(report.retroactive_records) == retro
        assert [rc.release_meta(r) for r in bundle["records"] if r["record_id"] in retro] == [
            ("decision", "D9")
        ]
        # The release record is last and its content is the artifact.
        assert bundle["records"][-1]["transformation"]["operation"] == "publish"
        # Tampered artifact bytes fail the binding.
        tampered = verify_bundle(bundle_bytes, keys, artifact=b"other bytes")
        assert not tampered.valid

    # Every record verifies on its own with the CLI, signature required.
    for path in chain.record_files():
        result = subprocess.run(
            [
                sys.executable, "-m", "hornet_cpl.cli", "verify", str(path),
                "--keys", str(chain.keys), "--require-signature",
            ],
            capture_output=True, env=_env(), text=True, check=False,
        )  # fmt: skip
        assert result.returncode == 0, (path.name, result.stdout, result.stderr)
        assert "valid: true" in result.stdout


def test_record_shapes(tmp_path: Path) -> None:
    chain, _artifacts = _full_chain(tmp_path)
    by_step: dict[tuple[str, str], dict[str, Any]] = {}
    for path in chain.record_files():
        record = json.loads(path.read_bytes())
        assert path.name == record["record_id"].split(":", 1)[1] + ".json"
        by_step[rc.release_meta(record)] = record  # type: ignore[index]
        assert "input_hash" not in record["transformation"]
        assert "system_prompt_hash" not in record["transformation"]

    work = by_step[("work", "HCPL-T-2")]
    assert work["origin"]["producer_id"] == "build-agent:example-model-7b"
    assert work["transformation"]["operation"] == "generate"  # only adds src/b.py
    assert work["integrity"]["signature"]["signer_id"] == "harness"
    refs = [(r["ref_type"], r["ref_id"]) for r in work["input_refs"]]
    assert refs[0] == ("document", "ask:HCPL-T-2")
    assert refs[1] == ("cpl_record", by_step[("run", "HCPL-T-2")]["record_id"])
    assert refs[2] == ("cpl_record", by_step[("decision", "D9")]["record_id"])
    assert refs[3] == ("cpl_record", by_step[("work", "HCPL-T-1")]["record_id"])
    assert refs[4] == ("cpl_record", by_step[("merge", "HCPL-T-1")]["record_id"])
    merge2 = _git(chain.repo, "rev-parse", "HEAD")
    patch = rc.patch_bytes(str(chain.repo), merge2)
    assert work["integrity"]["content_hash"] == pel.content_hash(patch)
    assert by_step[("work", "HCPL-T-1")]["transformation"]["operation"] == "edit"
    # The first card's base is the genesis record.
    genesis = by_step[("genesis", "genesis")]
    assert by_step[("work", "HCPL-T-1")]["input_refs"][-1]["ref_id"] == genesis["record_id"]

    run = by_step[("run", "HCPL-T-1")]
    assert run["context"]["provider_refs"] == [
        {"provider": "build-orchestrator", "request_id": "run-HCPL-T-1-0001"}
    ]
    merge = by_step[("merge", "HCPL-T-2")]
    manifest = rc.TreeManifester(str(chain.repo)).manifest(merge2)
    assert merge["integrity"]["content_hash"] == pel.content_hash(manifest)
    assert b"provenance/" not in manifest
    assert merge["integrity"]["signature"]["signer_id"] == "operator"

    decision = by_step[("decision", "amendment-1")]
    assert decision["extensions"]["x-hcpl-retroactive"]["source"] == "git+board"
    assert (
        decision["integrity"]["signature"]["signed_at"]
        >= decision["extensions"]["x-hcpl-retroactive"]["recorded_at"]
    )
    refined = [r["ref_id"] for r in decision["input_refs"]]
    assert by_step[("decision", "D1")]["record_id"] in refined

    genesis_refs = [r["ref_id"] for r in genesis["input_refs"]]
    assert genesis_refs == [
        f"tree:{chain.baseline}",
        "review-report:2026-09-21",
        "program-plan",
    ]
    build = by_step[("build", "hornet-cpl-0.2.0.tgz")]
    assert build["origin"]["producer_id"] == "npm"
    assert build["origin"]["execution_environment"] == "remote"
    assert build["input_refs"][1]["ref_type"] == "attestation"


def test_idempotent(tmp_path: Path) -> None:
    chain, artifacts = _full_chain(tmp_path)
    before = {p.name: p.read_bytes() for p in chain.record_files()}
    chain.genesis()
    chain.card_records("HCPL-T-1")
    chain.card_records("HCPL-T-2")
    result = chain.compose(artifacts)
    after = {p.name: p.read_bytes() for p in chain.record_files()}
    assert after == before
    assert "created" not in result.stdout
    assert "unchanged" in result.stdout


def test_conflicting_record_is_refused(tmp_path: Path) -> None:
    chain = Chain(tmp_path)
    chain.genesis()
    chain.add_card("HCPL-T-1", {"src/a.py": "A = 1\n"}, [])
    chain.card_records("HCPL-T-1")
    count = len(chain.record_files())
    result = chain.run(
        "emit_card_record.py", "HCPL-T-1",
        "--board-json", str(chain.board),
        "--git-repo", str(chain.repo),
        "--key", str(chain.harness_key),
        "--out-dir", str(chain.records),
        "--review-report", str(chain.write_input("other-review.md", b"FAIL\n")),
        expect=2,
    )  # fmt: skip
    assert "different review record" in result.stderr
    assert len(chain.record_files()) == count


@pytest.mark.parametrize(
    "invalid_mode",
    [
        False,
        pytest.param(True, marks=pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")),
    ],
)
def test_no_key_material_printed(tmp_path: Path, invalid_mode: bool) -> None:
    chain, _artifacts = _full_chain(tmp_path)
    # Refuse a malformed key or loose POSIX permissions without echoing the path or seed.
    invalid_key = chain.tmp / "secrets" / "invalid.key"
    if invalid_mode:
        _key_file(invalid_key, OPERATOR_SEED_HEX)
        os.chmod(invalid_key, 0o644)
    else:
        seed = _b64url(bytes.fromhex(OPERATOR_SEED_HEX))
        invalid_key.write_text(seed + "!\n", encoding="ascii")
    chain.run(
        "emit_merge_record.py", "HCPL-T-1",
        "--board-json", str(chain.board),
        "--git-repo", str(chain.repo),
        "--key", str(invalid_key),
        "--out-dir", str(chain.records),
        expect=2,
    )  # fmt: skip
    text = "\n".join(chain.transcript)
    for seed in (OPERATOR_SEED_HEX, HARNESS_SEED_HEX):
        assert seed not in text
        assert _b64url(bytes.fromhex(seed)) not in text
    assert "secrets" not in text
    assert "operator.key" not in text and "harness.key" not in text and "loose.key" not in text
    # Nothing under provenance/ holds a private key either.
    for path in (chain.repo / "provenance").rglob("*"):
        if path.is_file():
            data = path.read_text(encoding="utf-8")
            for seed in (OPERATOR_SEED_HEX, HARNESS_SEED_HEX):
                assert _b64url(bytes.fromhex(seed)) not in data
