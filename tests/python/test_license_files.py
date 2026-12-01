"""
Every shipped package carries the repository's LICENSE and NOTICE.

Apache-2.0 section 4(d) requires a redistribution of a Work that includes a
NOTICE file to include that NOTICE. The Python, TypeScript and Rust packages
are built from their own directories, so each keeps copies of the root files;
these tests catch copies that are missing or stale, and check the Python and
TypeScript packaging declarations. The Rust workflow checks Cargo's file list
after its dependencies have been fetched.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
PACKAGE_DIRS = ("src/python", "src/typescript", "src/rust")
LICENSE_FILES = ("LICENSE", "NOTICE")


@pytest.mark.parametrize("package_dir", PACKAGE_DIRS)
@pytest.mark.parametrize("name", LICENSE_FILES)
def test_copy_matches_root(package_dir: str, name: str) -> None:
    copy = REPO / package_dir / name
    assert copy.is_file(), f"{package_dir}/{name} is missing"
    assert (
        copy.read_bytes() == (REPO / name).read_bytes()
    ), f"{package_dir}/{name} differs from /{name}"


def test_python_declares_license_files() -> None:
    text = (REPO / "src/python/pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r"^license-files = \[(.*)\]$", text, re.M)
    assert match is not None
    declared = re.findall(r'"([^"]*)"', match.group(1))
    assert sorted(declared) == sorted(LICENSE_FILES)


def test_typescript_packs_license_files() -> None:
    package = json.loads((REPO / "src/typescript/package.json").read_text(encoding="utf-8"))
    for name in LICENSE_FILES:
        assert name in package["files"]
