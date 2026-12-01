"""Require three CLI implementations to agree on signed export completeness."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def main() -> None:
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
    with tempfile.TemporaryDirectory(prefix="hornet-inventory-") as work:
        subprocess.run(
            [
                sys.executable,
                str(REPO / "examples/integrations/export_inventory.py"),
                work,
            ],
            check=True,
            timeout=120,
        )
        base = Path(work)
        for case, exit_code, inventory_code in (
            ("complete", 0, None),
            ("missing", 1, "inventory_mismatch"),
        ):
            args = [
                "verify-chain",
                "--verify-export-inventory",
                "--json",
                "--bundle",
                str(base / f"{case}.provenance.json"),
                "--keys",
                str(base / "keys.json"),
                "--artifact",
                str(base / "case.json"),
            ]
            expected = None
            for sdk, command in commands.items():
                result = subprocess.run(
                    [*command, *args], capture_output=True, check=False, timeout=120
                )
                if result.returncode != exit_code:
                    raise ValueError(
                        f"{sdk}/{case}: unexpected exit code {result.returncode}: {result.stderr}"
                    )
                report = json.loads(result.stdout)
                assert report["chain"]["valid"] is True
                assert report["chain"]["artifact_checked"] is True
                assert report["valid"] is (exit_code == 0)
                assert report["inventory"]["errorCode"] == inventory_code
                assert len(report["inventory"]["missing"]) == exit_code
                if expected is not None and result.stdout != expected:
                    raise ValueError(
                        f"{sdk}/{case}: JSON output differs from the shared report"
                    )
                expected = result.stdout
    print(
        "inventory CLI interop: all three SDKs agreed on complete and incomplete signed exports"
    )


if __name__ == "__main__":
    main()
