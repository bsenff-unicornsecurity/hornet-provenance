"""Exercise the shipped logo and model/tool disclosure end to end."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples" / "code-journey" / "bootstrap.py"
FIXTURE = EXAMPLE.parent / "bootstrap-demo"
MEDIA = ROOT / "media-kit" / "logo.png"


def run(*args: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(EXAMPLE), *(str(arg) for arg in args)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_shipped_bootstrap_example() -> None:
    result = run("verify", "--keys", FIXTURE / "example-keys.json")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["valid"] and report["inventory_verified"]
    assert report["mode"] == "simulation"
    assert report["signed_receipts"] == 6
    assert report["verified_prompts"] == 4
    assert report["verified_step_outputs"] == 5
    assert report["verified_external_inputs"] == 5


def test_fresh_run_uses_its_own_pinned_key(tmp_path: Path) -> None:
    fresh = tmp_path / "run"
    result = run("record", "--out", fresh)
    assert result.returncode == 0, result.stderr
    result = run("verify", "--run", fresh, "--keys", FIXTURE / "example-keys.json")
    assert result.returncode == 1 and "unknown_key" in result.stderr
    result = run("verify", "--run", fresh, "--keys", fresh / "example-keys.json")
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("target", "error"),
    [
        ("logo.png", "artifact_mismatch"),
        ("observations.json", "signed observations digest mismatch"),
    ],
)
def test_tampering_with_disclosed_bytes_fails(
    tmp_path: Path, target: str, error: str
) -> None:
    fixture = tmp_path / "run"
    shutil.copytree(FIXTURE, fixture)
    image = fixture / "logo.png"
    shutil.copyfile(MEDIA, image)
    changed = fixture / target
    changed.write_bytes(changed.read_bytes() + b" ")
    result = run(
        "verify",
        "--run",
        fixture,
        "--keys",
        fixture / "example-keys.json",
        "--artifact",
        image,
    )
    assert result.returncode == 1 and error in result.stderr
