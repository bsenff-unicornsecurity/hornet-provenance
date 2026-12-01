"""
Top-level API parity between hornet_cpl and the TypeScript SDK's index.ts
(HCPL-30-10).

``src/typescript/src/index.ts`` is the adopter-facing surface of the
TypeScript package; ``hornet_cpl`` must expose the same set of names (in
snake_case) from its package root, so that ``from hornet_cpl import ...``
works for everything the TypeScript ``import ... from "hornet-cpl"`` works
for. The nine ``TS_ONLY`` names are the documented differences: ``cli`` is
the ``hornet-cpl`` console script, and the rest are TypeScript-only types
that Python replaces with keyword arguments or plain dicts.
"""

from __future__ import annotations

import re
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

import hornet_cpl

REPO = Path(__file__).resolve().parents[2]
INDEX_TS = REPO / "src" / "typescript" / "src" / "index.ts"
PY_README = REPO / "src" / "python" / "README.md"
SRC_ROOT = str(REPO / "src" / "python")

#: TypeScript exports with no top-level Python counterpart, and why.
TS_ONLY: dict[str, str] = {
    "cli": "the Python CLI is the hornet-cpl console script (hornet_cpl.cli:main)",
    "EmitOptions": "type only; CPLEmitter.emit takes keyword arguments",
    "ValidateOptions": "type only; validate_record takes keyword arguments",
    "VerifyBundleOptions": "type only; verify_bundle takes keyword arguments",
    "Limits": "type only; Python limits are a plain dict (DEFAULT_LIMITS)",
    "CPLRecordData": "type only; Python record data is a plain dict",
    "VerificationWarning": "type only; Python warnings are plain dicts",
    "BuildInfo": "type only; Python build_info returns a plain dict",
    "CollectToOptions": "type only; collect_to takes keyword arguments",
}


def _snake(name: str) -> str:
    """CamelCase to snake_case; CapWords and ALL_CAPS names stay unchanged."""
    if not name[:1].islower():
        return name
    return re.sub(r"(?<!^)([A-Z])", r"_\1", name).lower()


def _ts_exports() -> set[str]:
    """The names exported by index.ts (``export * as`` plus every export
    brace block; ``a as b`` counts as ``b``)."""
    text = INDEX_TS.read_text(encoding="utf-8")
    text = re.sub(r"//.*", "", text)
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    names: set[str] = set()
    for name in re.findall(r"export\s+\*\s+as\s+(\w+)", text):
        names.add(name)
    for block in re.findall(r"export\s+(?:type\s+)?\{([^}]*)\}", text):
        for item in block.split(","):
            words = item.split()
            if words:
                names.add(words[-1])
    return names


def _sort_key(name: str) -> tuple[int, str]:
    """The hornet_cpl.__all__ sort key: ALL_CAPS, CapWords, lower_case."""
    return (0 if name.isupper() else 1 if name[0].isupper() else 2, name)


def test_index_ts_parses() -> None:
    exports = _ts_exports()
    assert {"collect", "verifyBundle", "validator", "PinnedKey", "CPL_VERSION"} <= exports
    assert len(exports) > 60


@pytest.mark.parametrize("ts_name", sorted(_ts_exports()))
def test_typescript_export_is_reexported(ts_name: str) -> None:
    if ts_name in TS_ONLY:
        pytest.skip(TS_ONLY[ts_name])
    assert _snake(ts_name) in hornet_cpl.__all__


def test_ts_only_entries_are_current() -> None:
    exports = _ts_exports()
    for ts_name, reason in TS_ONLY.items():
        assert ts_name in exports, f"stale TS_ONLY entry ({reason})"
        assert _snake(ts_name) not in hornet_cpl.__all__


def test_all_resolves_and_is_sorted() -> None:
    names = list(hornet_cpl.__all__)
    assert len(names) == len(set(names))
    assert names == sorted(names, key=_sort_key)
    for name in names:
        assert hasattr(hornet_cpl, name), name


def test_reexports_are_the_module_objects() -> None:
    assert hornet_cpl.collect is hornet_cpl.chain.collect
    assert hornet_cpl.verify_bundle is hornet_cpl.chain.verify_bundle
    assert hornet_cpl.DirectoryRecordStore is hornet_cpl.chain.DirectoryRecordStore
    assert hornet_cpl.validate_record_bytes is hornet_cpl.validator.validate_record_bytes
    assert hornet_cpl.parse_strict is hornet_cpl.validator.parse_strict
    assert hornet_cpl.CPL_VERSION == "0.2"
    assert hornet_cpl.BUNDLE_VERSION == "0.2"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-01-31T23:59:59.999Z", True),
        ("2024-02-29T00:00:00.000Z", True),
        ("2026-02-29T00:00:00.000Z", False),
        ("2026-01-01T00:00:60.000Z", False),
        ("2026-01-01T00:00:00Z", False),
        ("2026-01-01T00:00:00.000+00:00", False),
        (20260101, False),
        (None, False),
    ],
)
def test_is_valid_timestamp(text: object, expected: bool) -> None:
    assert hornet_cpl.is_valid_timestamp(text) is expected


def test_imports_without_cryptography() -> None:
    program = textwrap.dedent("""
        import sys

        class _BlockCryptography:
            def find_spec(self, fullname, path=None, target=None):
                if fullname == "cryptography" or fullname.startswith("cryptography."):
                    raise ImportError(fullname)
                return None

        sys.meta_path.insert(0, _BlockCryptography())
        from hornet_cpl import (
            MemoryRecordStore,
            collect,
            is_valid_timestamp,
            parse_strict,
            validate_record_bytes,
            verify_bundle,
        )
        import hornet_cpl

        assert hornet_cpl.SIGNING_AVAILABLE is False
        assert not [m for m in sys.modules if m.split(".")[0] == "cryptography"]
        print("IMPORT_OK")
        """)
    proc = subprocess.run(
        [sys.executable, "-c", program],
        cwd=SRC_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "IMPORT_OK" in proc.stdout


def _readme_section(heading: str) -> str:
    text = PY_README.read_text(encoding="utf-8")
    return text.split(heading, 1)[1].split("\n## ", 1)[0]


def test_readme_python_api_example_runs() -> None:
    pytest.importorskip("cryptography")
    section = _readme_section("## Python API")
    blocks = re.findall(r"```python\n(.*?)```", section, flags=re.S)
    assert len(blocks) == 1
    assert "hornet_cpl." not in blocks[0]
    exec(compile(blocks[0], str(PY_README), "exec"), {"__name__": "readme_example"})


def test_readme_lists_every_cli_command() -> None:
    from hornet_cpl.cli import _COMMANDS

    section = _readme_section("## Command line")
    for command in _COMMANDS:
        assert f"`hornet-cpl {command} " in section, command
    assert "planned" not in section
