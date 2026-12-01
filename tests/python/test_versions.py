"""
Package metadata agrees on the release using native registry version syntax.

The release workflow's version guard checks the expected native package version in each of these
sources; this test catches a partial version bump on every pull request, long
before a tag is pushed. It reads the files as text (no ``tomllib``, which
Python 3.10 lacks).
"""

from __future__ import annotations

import json
import re
import runpy
from pathlib import Path

import hornet_cpl

REPO = Path(__file__).resolve().parents[2]
python_release_version = runpy.run_path(str(REPO / "scripts" / "release" / "verify_published.py"))[
    "python_release_version"
]


def _toml_version(path: Path, table: str) -> str:
    """Return ``version`` from the ``[table]`` section of a TOML file."""
    text = path.read_text(encoding="utf-8")
    section = re.search(rf"^\[{re.escape(table)}\]\n(.*?)(?=^\[|\Z)", text, re.M | re.S)
    assert section is not None, f"{path}: no [{table}] section"
    match = re.search(r'^version = "([^"]*)"$', section.group(1), re.M)
    assert match is not None, f"{path}: no version in [{table}]"
    return match.group(1)


def _sources() -> dict[str, str]:
    package_json = json.loads((REPO / "src/typescript/package.json").read_text(encoding="utf-8"))
    lock = json.loads((REPO / "src/typescript/package-lock.json").read_text(encoding="utf-8"))
    cargo_lock = (REPO / "src/rust/Cargo.lock").read_text(encoding="utf-8")
    (crate_version,) = re.findall(r'^name = "hornet-cpl"\nversion = "([^"]*)"$', cargo_lock, re.M)
    return {
        "src/python/pyproject.toml": _toml_version(REPO / "src/python/pyproject.toml", "project"),
        "hornet_cpl.__version__": hornet_cpl.__version__,
        "src/typescript/package.json": package_json["version"],
        "src/typescript/package-lock.json version": lock["version"],
        "src/typescript/package-lock.json packages[''].version": lock["packages"][""]["version"],
        "src/rust/Cargo.toml": _toml_version(REPO / "src/rust/Cargo.toml", "package"),
        "src/rust/Cargo.lock": crate_version,
    }


def test_version_sources_agree() -> None:
    sources = _sources()
    release = sources["src/typescript/package.json"]
    expected = {
        source: (
            python_release_version(release)
            if source.startswith("src/python/") or source == "hornet_cpl.__version__"
            else release
        )
        for source in sources
    }
    assert sources == expected


def test_changelog_has_a_section_for_the_version() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    headings = re.findall(r"^## \[([^\]]+)\]", text, re.M)
    release = _sources()["src/typescript/package.json"]
    assert release in headings or release.split("-", 1)[0] in headings
