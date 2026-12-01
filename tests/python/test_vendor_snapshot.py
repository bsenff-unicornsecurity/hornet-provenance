from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/release/vendor_snapshot.py"
spec = importlib.util.spec_from_file_location("vendor_snapshot", SCRIPT)
assert spec is not None and spec.loader is not None
vendor = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = vendor
spec.loader.exec_module(vendor)


@pytest.fixture
def committed_sources(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("git is required")
    repo = tmp_path / "repo"
    repo.mkdir()
    files = {
        "LICENSE": "license",
        "NOTICE": "notice",
        "src/typescript/package.json": "{}",
        "src/typescript/src/core.ts": "tracked code",
        "docs/use-cases/private.txt": "private operational evidence",
        "planning/internal.md": "private planning",
        "tests/compatibility/v0.2/fixture.json": "{}",
        ".gitattributes": "src/typescript/src/core.ts export-ignore\n",
    }
    for name, content in files.items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    subprocess.run(["git", "init", "-q", "--object-format=sha1", repo], check=True)
    subprocess.run(["git", "-C", repo, "add", "."], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            repo,
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.org",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "-qm",
            "fixture",
        ],
        check=True,
    )
    return repo


def test_reproducible_source_archive_from_commit(committed_sources, tmp_path):
    first, second = (tmp_path / variant for variant in ("first", "second"))
    vendor.build(committed_sources, "HEAD", first, source_only=True)
    (committed_sources / "src/typescript/src/core.ts").write_text("dirty source")
    (committed_sources / "src/typescript/extra.ts").write_text("untracked source")
    vendor.build(committed_sources, "HEAD", second, source_only=True)
    (archive_path,) = first.glob("*.zip")
    assert archive_path.read_bytes() == (second / archive_path.name).read_bytes()
    assert (first / "VENDOR-RELEASE.md").read_bytes() == (second / "VENDOR-RELEASE.md").read_bytes()
    with zipfile.ZipFile(archive_path) as archive:
        names = archive.namelist()
        assert names == sorted(names)
        assert all(name.split("/")[0] == "hcpl" for name in names)
        assert all(info.date_time == vendor.FIXED_TIME for info in archive.infolist())
        assert not any(
            "private" in name or "planning" in name or "extra.ts" in name for name in names
        )
        assert archive.read("hcpl/src/typescript/src/core.ts") == b"tracked code"
        assert "hcpl/tests/compatibility/v0.2/fixture.json" in names
        archive.extractall(tmp_path / "extracted")
    tree = tmp_path / "extracted" / "hcpl"
    manifest_bytes = (tree / vendor.MANIFEST).read_bytes()
    manifest = json.loads(manifest_bytes)
    assert vendor.verify(tree, vendor.digest(manifest_bytes)) == manifest["commit"]
    assert vendor.digest(archive_path.read_bytes()) in (first / "VENDOR-RELEASE.md").read_text()
    with pytest.raises(FileExistsError, match="refusing to overwrite"):
        vendor.build(committed_sources, "HEAD", first, source_only=True)


def test_verify_fails_for_missing_extra_and_modified_files(committed_sources, tmp_path):
    vendor.build(committed_sources, "HEAD", tmp_path / "output", source_only=True)
    (archive_path,) = (tmp_path / "output").glob("*.zip")
    with zipfile.ZipFile(archive_path) as archive:
        archive.extractall(tmp_path / "extracted")
    tree = tmp_path / "extracted" / "hcpl"
    with pytest.raises(ValueError, match="manifest digest mismatch"):
        vendor.verify(tree, vendor.digest(b"wrong"))
    (tree / "EXTRA").touch()
    with pytest.raises(ValueError, match="unexpected vendor files"):
        vendor.verify(tree)
    (tree / "EXTRA").unlink()
    (tree / "LICENSE").write_bytes(b"forgery")
    with pytest.raises(ValueError, match="does not match manifest: LICENSE"):
        vendor.verify(tree)
    (tree / "LICENSE").unlink()
    with pytest.raises(ValueError, match="missing vendor files: LICENSE"):
        vendor.verify(tree)


def test_verify_rejects_traversal_and_duplicate_fields(tmp_path):
    manifest = {
        "format": vendor.FORMAT,
        "commit": "0" * 40,
        "files": [{"path": "../escape", "size": 0, "sha256": vendor.digest(b"")}],
    }
    manifest_path = tmp_path / vendor.MANIFEST
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="unsafe vendor path"):
        vendor.verify(tmp_path)
    manifest_path.write_text('{"commit":"first","commit":"second"}')
    with pytest.raises(ValueError, match="duplicate manifest member"):
        vendor.verify(tmp_path)
