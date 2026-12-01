#!/usr/bin/env python3
"""Acceptance helper: verify the Python wheel's contents and metadata.

Usage: python scripts/check_wheel.py path/to/hornet_cpl-*.whl

Checks:
  - every entry is under hornet_cpl/ or the .dist-info directory;
  - hornet_cpl/py.typed is present;
  - no unconditional runtime dependency (every Requires-Dist carries an `extra ==` marker);
  - the license is declared as Apache-2.0;
  - LICENSE and NOTICE are shipped in the .dist-info/licenses directory.
Standard library only.
"""
import sys
import zipfile


def main() -> int:
    path = sys.argv[1]
    z = zipfile.ZipFile(path)
    names = z.namelist()
    errors = []
    stray = [n for n in names if not (n.startswith("hornet_cpl/") or ".dist-info/" in n)]
    if stray:
        errors.append(f"unexpected files: {stray[:10]}")
    if "hornet_cpl/py.typed" not in names:
        errors.append("missing hornet_cpl/py.typed")
    meta_name = next(n for n in names if n.endswith(".dist-info/METADATA"))
    meta = z.read(meta_name).decode()
    reqs = [l for l in meta.splitlines() if l.startswith("Requires-Dist:")]
    hard = [r for r in reqs if "extra ==" not in r]
    if hard:
        errors.append(f"unconditional runtime deps: {hard}")
    if "Apache-2.0" not in meta:
        errors.append("license Apache-2.0 not declared in METADATA")
    for license_file in ("LICENSE", "NOTICE"):
        if not any(n.endswith(".dist-info/licenses/" + license_file) for n in names):
            errors.append(f"missing .dist-info/licenses/{license_file}")
    for e in errors:
        print("FAIL:", e)
    print(f"{len(names)} entries; requires: {reqs or 'none'}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
