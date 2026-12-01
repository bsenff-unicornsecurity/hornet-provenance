#!/usr/bin/env python3
"""Compare scoped bundle verdicts from the Python, TypeScript and Rust CLIs.

From a built checkout, run python tests/interop/run_scope_interop.py. The
fixture contains two valid signed receipts and an independently supplied
artifact. Only the ancestor has a different tenant, so checking the terminal
or signer alone would accept the bundle.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FIXTURE = HERE / "scope_mixed.json"


def run_cli(
    implementation: str, command: list[str], args: list[str], expected_status: int
) -> dict[str, Any]:
    """Run a verifier and parse the complete JSON report."""
    env = {**os.environ, "PYTHONPATH": str(REPO / "src/python")}
    result = subprocess.run(
        [*command, "verify-chain", *args, "--json"],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        check=False,
    )
    if result.returncode != expected_status:
        raise ValueError(
            f"{implementation} exited {result.returncode}, expected {expected_status}"
            f"\nstdout: {result.stdout}\nstderr: {result.stderr}"
        )
    report = json.loads(result.stdout)
    if not isinstance(report, dict):
        raise TypeError(f"{implementation} did not return a JSON verification report")
    return report


def main() -> int:
    """Require an identical scoped JSON report and rejecting exit status."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-rust", action="store_true", help="Compare Python and TypeScript only")
    options = parser.parse_args()
    fixture = json.loads(FIXTURE.read_text("utf-8"))
    commands = {
        "Python": [sys.executable, "-m", "hornet_cpl.cli"],
        "TypeScript": ["node", str(REPO / "src/typescript/bin/hornet-cpl.js")],
        "Rust": [
            "cargo",
            "run",
            "--quiet",
            "--locked",
            "--manifest-path",
            str(REPO / "src/rust/Cargo.toml"),
            "--bin",
            "hornet-cpl",
            "--",
        ],
    }
    if options.no_rust:
        del commands["Rust"]
    with tempfile.TemporaryDirectory(prefix="hcpl-scope-") as work:
        directory = Path(work)
        paths = {key: directory / key for key in ("bundle", "keys", "artifact")}
        for key in ("bundle", "keys"):
            paths[key].write_text(json.dumps(fixture[key], separators=(",", ":")), encoding="utf-8")
        paths["artifact"].write_bytes(fixture["artifact"].encode("utf-8"))
        args = [option for key, path in paths.items() for option in ("--" + key, str(path))]
        scope_args = [
            "--scope-extension",
            "x-example-case-context",
            "--scope-field",
            "tenant_id",
            "--scope-value",
            "tenant-a",
            "--required-signer",
            "case-signer",
        ]
        baseline = run_cli("Python", commands["Python"], args, 0)
        if baseline.get("valid") is not True or baseline.get("artifact_checked") is not True:
            raise ValueError(f"the fixture must verify without a scope: {baseline}")
        expected = {
            "valid": False,
            "chain": baseline,
            "scopePolicy": {
                "valid": False,
                "errorCode": "extension_mismatch",
                "errorPath": "/records/0/extensions/x-example-case-context/tenant_id",
            },
        }
        for implementation, command in commands.items():
            report = run_cli(implementation, command, [*args, *scope_args], 1)
            if report != expected:
                raise ValueError(
                    f"{implementation} scope report differs from the shared expectation"
                    f"\nexpected: {expected}\nactual: {report}"
                )
    implementations = "Python and TypeScript" if options.no_rust else "all three SDKs"
    print(f"scope CLI interop: {implementations} rejected the mixed tenant with the same report")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (TypeError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        print(f"scope CLI interop: {error}", file=sys.stderr)
        raise SystemExit(1) from None
