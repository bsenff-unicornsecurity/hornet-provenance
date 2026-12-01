"""Unit tests for scripts/release/prerelease_audit.py (HCPL-80-1a).

The audit script is loaded by file path, so the tests need the package
installed and no network, npm or build. The guard bans some words; the
planted word is built at run time and never written literally.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "release" / "prerelease_audit.py"
REGEX = REPO / ".github" / "internal-names.regex"

BANNED = ".node" + "local/"  # the guard bans this word; it is never written literally


def _load() -> types.ModuleType:
    """Load the audit script by path (registered in sys.modules first)."""
    spec = importlib.util.spec_from_file_location("prerelease_audit", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["prerelease_audit"] = module
    spec.loader.exec_module(module)
    return module


audit = _load()


def _tree(tmp_path: Path) -> Path:
    """A minimal tree: the guard pattern and a clean document."""
    githome = tmp_path / ".github"
    githome.mkdir()
    shutil.copy(REGEX, githome / "internal-names.regex")
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "clean.md").write_text("# Clean\n\nNothing to see.\n")
    return tmp_path


def _git(root: Path, *args: str) -> None:
    """Run git in *root* with a fixed identity."""
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=str(root),
        check=True,
        capture_output=True,
    )


def test_check_names() -> None:
    assert audit.CHECKS == (
        "guard",
        "links",
        "vectors-python",
        "provenance",
        "wheel",
        "npm",
        "vectors-ts",
        "interop",
        "demos",
    )
    assert set(audit.RUNNERS) == set(audit.CHECKS)


def test_select_checks_defaults_and_order() -> None:
    assert audit.select_checks() == list(audit.CHECKS)
    assert audit.select_checks("links,guard") == ["guard", "links"]


def test_select_checks_strips_ignores_empty() -> None:
    assert audit.select_checks(" vectors-python , guard ,") == ["guard", "vectors-python"]


def test_select_checks_skips() -> None:
    assert audit.select_checks("guard,links", "links") == ["guard"]
    assert audit.select_checks(None, "wheel,npm,vectors-ts,interop") == [
        "guard",
        "links",
        "vectors-python",
        "provenance",
        "demos",
    ]


def test_select_checks_unknown_in_only() -> None:
    with pytest.raises(ValueError, match="nosuch"):
        audit.select_checks("guard,nosuch")


def test_select_checks_unknown_in_skip() -> None:
    with pytest.raises(ValueError, match="bogus"):
        audit.select_checks(None, "bogus")


def test_guard_passes_on_clean_tree(tmp_path: Path) -> None:
    result = audit.check_guard(_tree(tmp_path))
    assert result.status == "PASS"
    assert result.name == "guard"


def test_guard_fails_on_planted_hit(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    (root / "docs" / "planted.md").write_text(f"a {BANNED} here\n")
    result = audit.check_guard(root)
    assert result.status == "FAIL"
    assert "docs/planted.md" in result.detail
    assert "clean.md" not in result.detail


@pytest.mark.parametrize("subdir", ["planning", "provenance", "node_modules"])
def test_guard_ignores_excluded_directories(tmp_path: Path, subdir: str) -> None:
    root = _tree(tmp_path)
    hidden = root / subdir
    hidden.mkdir()
    (hidden / "hit.md").write_text(f"a {BANNED} here\n")
    assert audit.check_guard(root).status == "PASS"


def test_guard_fails_without_pattern(tmp_path: Path) -> None:
    result = audit.check_guard(tmp_path)
    assert result.status == "FAIL"
    assert "missing .github/internal-names.regex" in result.detail


def test_links(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    (root / "README.md").write_text(
        "# Top\n\nSee [clean](docs/clean.md#clean), [top](#top) and "
        "[web](https://example.com).\n"
    )
    planning = root / "planning"
    planning.mkdir()
    (planning / "x.md").write_text("[gone](nowhere.md)\n")
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    result = audit.check_links(root)
    assert result.status == "PASS", result.detail

    (root / "docs" / "bad.md").write_text(
        "[a](missing.md) [b](clean.md#nope)\n\n```\n[c](also-missing.md)\n```\n"
    )
    _git(root, "add", "-A")
    result = audit.check_links(root)
    assert result.status == "FAIL", result.detail
    assert "docs/bad.md: missing missing.md" in result.detail
    assert "docs/bad.md: no anchor clean.md#nope" in result.detail
    assert "also-missing" not in result.detail


def test_provenance_skips_without_records(tmp_path: Path) -> None:
    result = audit.check_provenance(tmp_path)
    assert result.status == "SKIP"


def test_main_in_place_names_the_planted_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _tree(tmp_path)
    (root / "docs" / "planted.md").write_text(f"a {BANNED} here\n")
    code = audit.main(["--repo", str(root), "--in-place", "--only", "guard"])
    out = capsys.readouterr().out
    assert code == 1
    assert "FAIL  guard" in out
    assert "docs/planted.md" in out
    assert "0 passed, 1 failed, 0 skipped" in out


def test_main_clones_head_only(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _tree(tmp_path)
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "clean")
    (root / "docs" / "planted.md").write_text(f"a {BANNED} here\n")
    code = audit.main(["--repo", str(root), "--only", "guard"])
    out = capsys.readouterr().out
    assert code == 0
    assert "PASS  guard" in out
    assert "planted" not in out

    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "plant")
    code = audit.main(["--repo", str(root), "--only", "guard"])
    out = capsys.readouterr().out
    assert code == 1
    assert "docs/planted.md" in out


def test_main_usage_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _tree(tmp_path)
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "clean")
    code = audit.main(["--only", "nosuch", "--repo", str(root)])
    err = capsys.readouterr().err
    assert code == 2
    assert "nosuch" in err

    code = audit.main(["--list"])
    out = capsys.readouterr().out
    assert code == 0
    assert out.split() == list(audit.CHECKS)


def test_guard_result_shape(tmp_path: Path) -> None:
    result = audit.check_guard(_tree(tmp_path))
    assert isinstance(result, audit.Result)
    assert result.status in ("PASS", "FAIL", "SKIP")
    assert re.fullmatch(r"[A-Z]+", result.status)


def test_links_reports_missing_cross_directory_target(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    (root / "docs" / "x.md").write_text("[a](../README.md) [b](../sub/gone.md#x)\n")
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    result = audit.check_links(root)
    assert result.status == "FAIL", result.detail
    assert "docs/x.md: missing ../README.md" in result.detail
    assert "docs/x.md: missing ../sub/gone.md" in result.detail
