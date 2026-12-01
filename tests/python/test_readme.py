"""
Runs the code blocks of the top-level README.md (HCPL-70-1: every code block runs in CI).

Convention: a fenced block is run only when the line right before its opening fence is a
marker comment ``<!-- readme-test: KIND -->``. Every ``bash``/``sh``/``shell``/``python``
block must carry one (``test_every_runnable_block_is_marked``). The kinds:

- ``install``: a shell block run from a scratch copy of the repository (``src/python``
  only) with a fresh virtual environment first on ``PATH``. ``pip install`` gets
  ``--no-deps`` (and ``--no-build-isolation --no-index`` when this interpreter has
  setuptools >= 77) so it runs offline; ``cryptography`` comes from this interpreter's
  site-packages through a ``.pth`` file. The test asserts that ``hornet_cpl`` then
  imports from the virtual environment, so the blocks below exercise the installed
  package and its ``hornet-cpl`` console script, not this checkout.
- ``run``: run in document order in one shared empty working directory, shell blocks
  with ``bash -euo pipefail``, Python blocks with the virtual environment's interpreter.
- ``chain-cli``: like ``run``, for the ``bundle`` / ``verify-chain`` commands; the test
  fails when ``hornet-cpl bundle --help`` does not succeed.
- ``release``: verifies published release artifacts; run from the repository root only
  when every file the block names is present there, otherwise skipped.

The file also checks that every relative link in README.md resolves.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import venv
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")

REPO = Path(__file__).resolve().parents[2]
README = REPO / "README.md"

MARKER = re.compile(r"^<!-- readme-test: ([a-z-]+) -->$")
KINDS = ("install", "run", "chain-cli", "release")
RUNNABLE_LANGS = ("bash", "sh", "shell", "python")
SHELL_LANGS = ("bash", "sh", "shell")


@dataclass(frozen=True)
class Block:
    """One fenced code block of the README."""

    line: int
    lang: str
    code: str
    kind: str | None


def _blocks(text: str) -> list[Block]:
    """Return the fenced blocks of *text* with the marker kind that precedes each."""
    lines = text.split("\n")
    blocks: list[Block] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.startswith("```"):
            lang = line[3:].strip()
            start = index
            index += 1
            body: list[str] = []
            while index < len(lines) and lines[index] != "```":
                body.append(lines[index])
                index += 1
            marker = MARKER.match(lines[start - 1]) if start > 0 else None
            blocks.append(
                Block(start + 1, lang, "\n".join(body) + "\n", marker.group(1) if marker else None)
            )
        index += 1
    return blocks


BLOCKS = _blocks(README.read_text(encoding="utf-8"))


def test_every_runnable_block_is_marked() -> None:
    text = README.read_text(encoding="utf-8").split("\n")
    for block in BLOCKS:
        if block.lang in RUNNABLE_LANGS:
            assert block.kind is not None, f"README.md:{block.line}: runnable block has no marker"
        if block.kind is not None:
            assert block.kind in KINDS, f"README.md:{block.line}: unknown kind {block.kind}"
            assert block.lang in RUNNABLE_LANGS, f"README.md:{block.line}: not runnable"
    # Every marker is directly followed by a fence.
    for number, line in enumerate(text):
        if MARKER.match(line):
            assert text[number + 1].startswith("```"), f"README.md:{number + 1}: stray marker"
    assert [b.kind for b in BLOCKS if b.kind == "install"] == ["install"]
    assert any(b.kind == "run" and b.lang == "python" for b in BLOCKS)


def _host_site_dirs() -> list[str]:
    """Site directories of this interpreter that hold cryptography (and setuptools)."""
    dirs: list[str] = []
    for name in ("cryptography", "setuptools"):
        spec = importlib.util.find_spec(name)
        if spec is not None and spec.origin is not None:
            directory = str(Path(spec.origin).resolve().parents[1])
            if directory not in dirs:
                dirs.append(directory)
    return dirs


def _offline_build_possible() -> bool:
    """True when this interpreter's setuptools can build the package without isolation."""
    try:
        version = importlib.metadata.version("setuptools")
    except importlib.metadata.PackageNotFoundError:
        return False
    major = version.split(".")[0]
    return major.isdigit() and int(major) >= 77


def _clean_env(bin_dir: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "VIRTUAL_ENV")}
    env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _run(block: Block, cwd: Path, env: dict[str, str], python: Path) -> None:
    if block.lang in SHELL_LANGS:
        argv = ["bash", "-euo", "pipefail", "-c", block.code]
    else:
        script = cwd.parent / f"readme_block_{block.line}.py"
        script.write_text(block.code, encoding="utf-8")
        argv = [str(python), str(script)]
    proc = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, (
        f"README.md:{block.line} ({block.kind}) exited {proc.returncode}\n"
        f"--- code ---\n{block.code}--- stdout ---\n{proc.stdout}--- stderr ---\n{proc.stderr}"
    )


@pytest.fixture(scope="module")
def quickstart(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """Install the package as the README says, then run the blocks in order."""
    base = tmp_path_factory.mktemp("readme")
    env_dir = base / "venv"
    venv.EnvBuilder(with_pip=True, clear=True).create(env_dir)
    bin_dir = env_dir / ("Scripts" if os.name == "nt" else "bin")
    python = bin_dir / ("python.exe" if os.name == "nt" else "python")
    site = subprocess.run(
        [str(python), "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    Path(site, "_hcpl_readme_host.pth").write_text(
        "\n".join(_host_site_dirs()) + "\n", encoding="utf-8"
    )
    env = _clean_env(bin_dir)

    # A scratch copy of the SDK, so the build never writes into this checkout.
    repo_copy = base / "repo"
    shutil.copytree(
        REPO / "src" / "python",
        repo_copy / "src" / "python",
        ignore=shutil.ignore_patterns("build", "*.egg-info", "__pycache__"),
    )
    flags = (
        "--no-deps --no-build-isolation --no-index" if _offline_build_possible() else "--no-deps"
    )
    (install,) = [b for b in BLOCKS if b.kind == "install"]
    assert "pip install" in install.code
    _run(
        Block(
            install.line,
            install.lang,
            install.code.replace("pip install", f"pip install {flags}"),
            "install",
        ),
        repo_copy,
        env,
        python,
    )
    where = subprocess.run(
        [str(python), "-c", "import hornet_cpl; print(hornet_cpl.__file__)"],
        cwd=base,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert Path(where).resolve().is_relative_to(env_dir.resolve()), where
    assert shutil.which("hornet-cpl", path=str(bin_dir)) is not None

    chain_cli = (
        subprocess.run(
            ["hornet-cpl", "bundle", "--help"], env=env, capture_output=True, cwd=base
        ).returncode
        == 0
    )
    work = base / "work"
    work.mkdir()
    ran: dict[str, list[int]] = {kind: [] for kind in KINDS}
    for block in BLOCKS:
        if block.kind == "run" or (block.kind == "chain-cli" and chain_cli):
            _run(block, work, env, python)
            ran[block.kind].append(block.line)
    return {"env": env, "python": python, "chain_cli": chain_cli, "ran": ran, "work": work}


def test_quickstart_blocks_run(quickstart: dict[str, Any]) -> None:
    expected = [b.line for b in BLOCKS if b.kind == "run"]
    assert quickstart["ran"]["run"] == expected
    work: Path = quickstart["work"]
    # The quickstart left what it says it leaves.
    assert (work / "records" / "draft.json").is_file()
    assert (work / "summary.txt.provenance.json").is_file()
    if os.name != "nt":
        assert (work / "signer.key").stat().st_mode & 0o777 == 0o600
    # No prompt text in the emitted record.
    record = (work / "records" / "draft.json").read_text(encoding="utf-8")
    assert "precise technical writer" not in record and "one sentence" not in record


def test_chain_cli_blocks(quickstart: dict[str, Any]) -> None:
    blocks = [b.line for b in BLOCKS if b.kind == "chain-cli"]
    assert blocks, "the README shows the chain CLI"
    assert quickstart["chain_cli"], "hornet-cpl bundle --help failed"
    assert quickstart["ran"]["chain-cli"] == blocks


def test_release_block(quickstart: dict[str, Any]) -> None:
    (block,) = [b for b in BLOCKS if b.kind == "release"]
    assert quickstart["chain_cli"], "hornet-cpl bundle --help failed"
    names = re.findall(r"--(?:bundle|keys|artifact) (\S+)", block.code)
    missing = [name for name in names if not (REPO / name).is_file()]
    if missing:
        pytest.skip(f"release artifacts not present: {', '.join(missing)}")
    _run(block, REPO, quickstart["env"], quickstart["python"])


LINK = re.compile(r"\]\(([^)\s]+)\)")


def _anchors(path: Path) -> set[str]:
    """GitHub-style heading anchors of a Markdown file."""
    anchors: set[str] = set()
    in_fence = False
    for line in path.read_text(encoding="utf-8").split("\n"):
        if line.startswith("```"):
            in_fence = not in_fence
        if in_fence or not line.startswith("#"):
            continue
        title = line.lstrip("#").strip().lower()
        slug = re.sub(r"[^\w\- ]", "", title).replace(" ", "-")
        anchors.add(slug)
    return anchors


@pytest.mark.parametrize("doc", ["README.md", "docs/FORMATS.md"])
def test_relative_links_resolve(doc: str) -> None:
    source = REPO / doc
    text = re.sub(r"```.*?```", "", source.read_text(encoding="utf-8"), flags=re.S)
    for target in LINK.findall(text):
        if re.match(r"^[a-z]+:", target):
            continue
        path_part, _, anchor = target.partition("#")
        resolved = (source.parent / path_part).resolve() if path_part else source
        assert resolved.exists(), f"{doc}: broken link {target}"
        if anchor and resolved.suffix == ".md":
            assert anchor in _anchors(resolved), f"{doc}: broken anchor {target}"


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))
