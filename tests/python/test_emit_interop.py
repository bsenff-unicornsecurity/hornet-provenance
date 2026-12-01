"""
Cross-language emit parity: runs tests/interop/run_emit_interop.py.

Python and TypeScript ``CPLEmitter.emit`` on the same valid and invalid
inputs give byte-identical records or the same ``CPLRecordError`` code and
path. The runner needs ``node`` on PATH and the built TypeScript SDK
(``npm run build`` in src/typescript); the test skips when either is
missing, or when ``cryptography`` (the ``sign`` extra) is not installed.
CI runs the runner directly in its ``interop`` job.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

REPO = Path(__file__).resolve().parents[2]
RUNNER = REPO / "tests" / "interop" / "run_emit_interop.py"
TS_DIST = Path(os.environ.get("HCPL_TS_DIST", REPO / "src" / "typescript" / "dist"))


def test_python_typescript_emit_parity() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not on PATH")
    if not (TS_DIST / "index.js").is_file():
        pytest.skip(f"no built TypeScript SDK at {TS_DIST} (run npm run build in src/typescript)")
    proc = subprocess.run(
        [sys.executable, str(RUNNER), "--node", node, "--ts-dist", str(TS_DIST)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    match = [line for line in proc.stdout.splitlines() if line.startswith("emit parity:")]
    assert match, proc.stdout
    agreed, total = match[0].split()[2].split("/")
    assert agreed == total and int(total) >= 30
