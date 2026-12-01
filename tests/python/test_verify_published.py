"""Tests for scripts/release/verify_published.py (HCPL-85-7a).

A real wheel and npm tarball are built locally and verified with the kit's
``--from-dir`` source (no network). The chain is a synthetic release chain
from :mod:`test_provenance_scripts`, signed with throwaway keys.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import secrets
import shutil
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile
from typing import Any

import pytest

pytest.importorskip("cryptography")

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "release" / "verify_published.py"
SRC_PYTHON = REPO / "src" / "python"


def _load(name: str, path: Path) -> Any:
    """Load *path* as module *name* (registered in sys.modules first)."""
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


tps = _load("hcpl_tps", REPO / "tests" / "python" / "test_provenance_scripts.py")
vp = _load("hcpl_verify_published", SCRIPT)


def _offline_build_possible() -> bool:
    try:
        major = importlib.metadata.version("setuptools").split(".")[0]
        return major.isdigit() and int(major) >= 77
    except importlib.metadata.PackageNotFoundError:
        return False


def _release(tmp_path: Path) -> tuple[Path, Path, list[str]]:
    """Build a wheel and an npm tarball, chain them, and add the bundles."""
    dist = tmp_path / "dist"
    dist.mkdir()
    source = tmp_path / "pysrc"
    shutil.copytree(
        SRC_PYTHON,
        source,
        ignore=shutil.ignore_patterns("build", "*.egg-info", "__pycache__"),
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            "-q",
            "--no-deps",
            "--no-build-isolation",
            "--no-index",
            "-w",
            str(dist),
            str(source),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, ("wheel build", proc.stdout, proc.stderr)
    proc = subprocess.run(
        ["npm", "pack", "--silent", "--pack-destination", str(dist)],
        cwd=REPO / "src" / "typescript",
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, ("npm pack", proc.stdout, proc.stderr)
    names = sorted(path.name for path in dist.iterdir())
    wheels = [name for name in names if name.endswith(".whl")]
    tarballs = [name for name in names if name.endswith(".tgz")]
    assert len(wheels) == 1 and len(tarballs) == 1, (wheels, tarballs)
    monkey = pytest.MonkeyPatch()
    try:
        monkey.setattr(tps, "OPERATOR_SEED_HEX", secrets.token_hex(32))
        monkey.setattr(tps, "HARNESS_SEED_HEX", secrets.token_hex(32))
        chain_dir = tmp_path / "chain"
        chain_dir.mkdir()
        chain = tps.Chain(chain_dir)
        chain.genesis()
        chain.add_card("HCPL-T-1", {"src/a.py": "A = 1\n"}, [])
        chain.card_records("HCPL-T-1")
        chain.compose([dist / name for name in names])
        for name in names:
            shutil.copy(chain.bundles / f"{name}.provenance.json", dist)
    finally:
        monkey.undo()
    return dist, chain.keys, names


@pytest.fixture(scope="module")
def release(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, list[str]]:
    tmp = tmp_path_factory.mktemp("release")
    if not _offline_build_possible():
        pytest.skip("needs setuptools >= 77 for an offline wheel build")
    if shutil.which("npm") is None:
        pytest.skip("npm is not on PATH")
    if not (REPO / "src" / "typescript" / "dist" / "index.js").is_file():
        pytest.skip("src/typescript/dist is not built")
    return _release(tmp)


def _kit(
    release: tuple[Path, Path, list[str]],
    tmp_path: Path,
    mutate: Any = None,
    *extra: str,
) -> tuple[subprocess.CompletedProcess[str], str]:
    dist, keys, _names = release
    directory = tmp_path / "release"
    shutil.copytree(dist, directory)
    if mutate is not None:
        mutate(directory)
    out = tmp_path / "VERIFICATION.md"
    env = {k: v for k, v in tps._env().items() if k not in ("PYTHONPATH", "VIRTUAL_ENV")}
    env["CARGO_HOME"] = str(tmp_path / "nocargo")
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--from-dir",
            str(directory),
            "--keys",
            str(keys),
            "--out",
            str(out),
            *extra,
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=900,
    )
    transcript = out.read_text(encoding="utf-8") if out.is_file() else ""
    return proc, transcript


def test_install_python_with_same_version_on_host(
    release: tuple[Path, Path, list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dist, _, names = release
    wheel = dist / next(name for name in names if name.endswith(".whl"))
    host_site = tmp_path / "host-site"
    # Supply a real distribution with metadata. Host dependency paths are
    # added as site directories even when they contain the target package.
    with ZipFile(wheel) as archive:
        archive.extractall(host_site)
    monkeypatch.setattr(vp, "_spec_origin", lambda _name: str(host_site))
    work = tmp_path / "work"
    cli = vp.install_python(wheel, work)
    assert cli.is_file() and cli.is_relative_to(work / "venv")


def test_from_dir_passes(release: tuple[Path, Path, list[str]], tmp_path: Path) -> None:
    proc, transcript = _kit(release, tmp_path)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    for name in release[2]:
        assert name in transcript
        for cli in ("python", "typescript"):
            assert f"PASS verify-chain {cli} {name}" in proc.stdout
            assert f"| `{name}` | {cli} | 0 | valid |" in transcript
    assert "PASS quickstart" in proc.stdout
    assert "SKIP rust" in proc.stdout
    assert "FAIL" not in proc.stdout


def test_changed_wheel_fails(release: tuple[Path, Path, list[str]], tmp_path: Path) -> None:
    wheel = next(name for name in release[2] if name.endswith(".whl"))
    tarball = next(name for name in release[2] if name.endswith(".tgz"))

    def flip(directory: Path) -> None:
        target = directory / wheel
        data = bytearray(target.read_bytes())
        data[10] ^= 1
        target.write_bytes(bytes(data))

    proc, transcript = _kit(release, tmp_path, flip, "--skip-quickstart")
    assert proc.returncode == 1, (proc.stdout, proc.stderr)
    for cli in ("python", "typescript"):
        assert f"FAIL verify-chain {cli} {wheel}: artifact_mismatch" in proc.stdout
        assert f"| `{wheel}` | {cli} | 1 | artifact_mismatch |" in transcript
        assert f"PASS verify-chain {cli} {tarball}" in proc.stdout
    assert "Result: **FAIL**" in transcript


def test_missing_bundle_fails(release: tuple[Path, Path, list[str]], tmp_path: Path) -> None:
    tarball = next(name for name in release[2] if name.endswith(".tgz"))

    def drop_bundle(directory: Path) -> None:
        (directory / f"{tarball}.provenance.json").unlink()

    proc, _transcript = _kit(release, tmp_path, drop_bundle, "--skip-quickstart")
    assert proc.returncode == 1, (proc.stdout, proc.stderr)
    assert f"FAIL bundle {tarball}: missing {tarball}.provenance.json" in proc.stdout


def test_usage_errors(tmp_path: Path) -> None:
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--from-dir",
            str(tmp_path / "absent"),
            "--out",
            str(tmp_path / "VERIFICATION.md"),
        ],
        capture_output=True,
        text=True,
        env=tps._env(),
        timeout=120,
    )
    assert proc.returncode == 2, (proc.stdout, proc.stderr)
    assert "not a directory" in proc.stderr


def test_pypi_files() -> None:
    document = {
        "urls": [
            {
                "filename": "hornet_cpl-0.2.0-py3-none-any.whl",
                "packagetype": "bdist_wheel",
                "url": "https://example.invalid/wheel",
                "digests": {"sha256": "a" * 64},
            },
            {
                "filename": "hornet_cpl-0.2.0.tar.gz",
                "packagetype": "sdist",
                "url": "https://example.invalid/sdist",
                "digests": {"sha256": "b" * 64},
            },
            {
                "filename": "hornet_cpl-0.2.0-py3.egg",
                "packagetype": "bdist_egg",
                "url": "https://example.invalid/egg",
                "digests": {"sha256": "c" * 64},
            },
        ]
    }
    assert vp.pypi_files(document) == [
        ("hornet_cpl-0.2.0-py3-none-any.whl", "https://example.invalid/wheel", "a" * 64),
        ("hornet_cpl-0.2.0.tar.gz", "https://example.invalid/sdist", "b" * 64),
    ]
    with pytest.raises(vp.UsageError):
        vp.pypi_files({"urls": []})


@pytest.mark.parametrize(
    ("release", "python_version"),
    [
        ("0.3.0", "0.3.0"),
        ("0.3.0-alpha.1", "0.3.0a1"),
        ("0.3.0-beta.2", "0.3.0b2"),
        ("0.3.0-rc.3", "0.3.0rc3"),
    ],
)
def test_python_release_version(release: str, python_version: str) -> None:
    assert vp.python_release_version(release) == python_version


@pytest.mark.parametrize("release", ["0.3.0a1", "0.3.00", "0.3.0-alpha.01", "0.3.0-latest"])
def test_invalid_python_release_version(release: str) -> None:
    with pytest.raises(ValueError, match="expected a release version"):
        vp.python_release_version(release)
