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


def run_export_cases(commands: dict[str, list[str]], directory: Path) -> None:
    """Require matching verdicts for the combined acceptance policy."""
    from hornet_cpl import (
        EXPORT_INVENTORY,
        CPLEmitter,
        MemoryRecordStore,
        Signer,
        build_export_inventory,
        collect,
        generate_keypair,
        key_id_for,
        pel,
    )
    from hornet_cpl.types import InputRef

    scope = "x-example-case-context"
    seed, public = generate_keypair()
    signer = Signer(seed, "case-signer")
    artifact = b"case report for the same case revision"
    (directory / "keys").write_bytes(
        pel.canonicalize(
            [
                {"key_id": key_id_for(public), "algorithm": "ed25519", "public_key": public},
            ]
        )
    )
    (directory / "artifact").write_bytes(artifact)
    emitter = CPLEmitter()

    def root(tenant: str):
        return emitter.emit(
            "tool",
            "collector",
            "retrieve",
            b"event",
            signer=signer,
            input_refs=[InputRef.for_content("artifact", "source", b"external source")],
            extensions={scope: {"tenant_id": tenant}},
        )

    included = root("tenant-a")
    other_tenant = root("tenant-b")
    absent = root("tenant-a")

    def export(parent, declared):
        return emitter.emit(
            "tool",
            "publisher",
            "compose",
            artifact,
            parent_records=[parent],
            signer=signer,
            extensions={
                scope: {"tenant_id": "tenant-a"},
                EXPORT_INVENTORY: build_export_inventory(declared),
            },
        )

    good = export(included, [included])
    for label, parent, tip, policy_tip, strict, with_artifact, expected_code, status in [
        ("good", included, good, good, False, True, None, 0),
        ("old", included, export(included, [included]), good, False, True, "terminal_mismatch", 1),
        (
            "mixed",
            other_tenant,
            (mixed := export(other_tenant, [other_tenant])),
            mixed,
            False,
            True,
            "extension_mismatch",
            1,
        ),
        (
            "missing",
            included,
            (missing := export(included, [included, absent])),
            missing,
            False,
            True,
            "inventory_mismatch",
            1,
        ),
        ("unchecked", included, good, good, True, True, "unchecked_inputs", 1),
        ("no-artifact", included, good, good, True, False, "unchecked_artifact", 1),
    ]:
        bundle = collect(tip, MemoryRecordStore([parent]), "report")
        (directory / "bundle").write_bytes(pel.canonicalize(bundle))
        args = [
            "--bundle",
            str(directory / "bundle"),
            "--keys",
            str(directory / "keys"),
            "--required-signer",
            "case-signer",
            "--scope-extension",
            scope,
            "--scope-field",
            "tenant_id",
            "--scope-value",
            "tenant-a",
            "--verify-export-inventory",
            "--expected-terminal-id",
            policy_tip.record_id,
            "--expected-terminal-hash",
            policy_tip.integrity.record_hash,
            "--include-unchecked-inputs",
        ]
        if with_artifact:
            args.extend(["--artifact", str(directory / "artifact")])
        if strict:
            args.append("--require-checked-content")
        expected = None
        for implementation, command in commands.items():
            report = run_cli(implementation, command, args, status)
            code = (
                report.get("coverage_error")
                or report["scopePolicy"]["errorCode"]
                or (report.get("inventory") or {}).get("errorCode")
            )
            if strict and report.get("error_code") != expected_code:
                raise ValueError(f"{implementation}: {label} omitted the primary coverage error")
            if code != expected_code or len(report["unchecked_inputs"]) != 1:
                raise ValueError(f"{implementation}: {label} returned {report}")
            if expected is not None and report != expected:
                raise ValueError(f"{implementation}: different report for {label}")
            expected = report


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
        run_export_cases(commands, directory)
    implementations = "Python and TypeScript" if options.no_rust else "all three SDKs"
    print(
        f"scope CLI interop: {implementations} agree on scope, signer, terminal binding, inventory and unchecked content"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (TypeError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        print(f"scope CLI interop: {error}", file=sys.stderr)
        raise SystemExit(1) from None
