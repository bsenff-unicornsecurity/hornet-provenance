"""
Cross-language chain interop (HCPL-50-2): runs tests/interop/run_interop.py.

The runner needs ``node`` on PATH and the built TypeScript SDK
(``npm run build`` in src/typescript), and ``cargo`` on PATH for the Rust
SDK (it passes ``--no-rust`` when cargo is missing); the test skips when
``node`` or the built TypeScript SDK is missing, or when ``cryptography``
(the ``sign`` extra) is not installed. CI runs the runner directly in its
``interop`` job.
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
RUNNER = REPO / "tests" / "interop" / "run_interop.py"
TS_DIST = Path(os.environ.get("HCPL_TS_DIST", REPO / "src" / "typescript" / "dist"))


def test_python_typescript_interop() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not on PATH")
    if not (TS_DIST / "index.js").is_file():
        pytest.skip(f"no built TypeScript SDK at {TS_DIST} (run npm run build in src/typescript)")
    command = [sys.executable, str(RUNNER), "--node", node, "--ts-dist", str(TS_DIST)]
    if shutil.which("cargo") is None:
        command.append("--no-rust")
    proc = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=1800,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "checks passed" in proc.stdout
