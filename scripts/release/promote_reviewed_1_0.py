"""Stage and reconcile the exact reviewed HORNET 1.0.0 release bytes."""

from __future__ import annotations

import argparse
import hashlib
from io import BytesIO
import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import urlopen
from zipfile import ZipFile

PLAN_PATH = Path(__file__).with_name("reviewed-1.0.0.json")
PLAN_BYTES = PLAN_PATH.read_bytes()
PLAN = json.loads(PLAN_BYTES)
VERSION = PLAN["version"]
PYTHON_FILES = (
    f"hornet_cpl-{VERSION}-py3-none-any.whl",
    f"hornet_cpl-{VERSION}.tar.gz",
)
NPM_FILE = f"hornet-cpl-{VERSION}.tgz"
ARCHIVE_ROOT = PLAN["candidate_archive_root"]
CATALOG = "BUILD-AND-CHECKS.json"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_hash(data: bytes, expected: str, name: str) -> None:
    actual = sha(data)
    if actual != expected:
        raise ValueError(f"{name}: SHA-256 {actual}, expected {expected}")


def stage(transport: Path, output: Path) -> None:
    # Read and extract from one bounded, immutable snapshot.
    with transport.open("rb") as handle:
        snapshot = handle.read(16 * 1024 * 1024 + 1)
    if len(snapshot) > 16 * 1024 * 1024:
        raise ValueError("candidate ZIP exceeds 16 MiB")
    check_hash(snapshot, PLAN["candidate_zip_sha256"], "candidate ZIP")
    with ZipFile(BytesIO(snapshot)) as archive:
        if len(set(archive.namelist())) != len(archive.namelist()):
            raise ValueError("duplicate member in candidate ZIP")

        def read(name: str) -> bytes:
            return archive.read(f"{ARCHIVE_ROOT}/{name}")

        exact = {}
        for asset in PLAN["artifacts"]:
            name = asset["name"]
            data = read(name)
            if len(data) != asset["bytes"]:
                raise ValueError(f"{name}: unexpected byte count")
            check_hash(data, asset["sha256"], name)
            exact[name] = data

        catalog = read(CATALOG)
        check_hash(catalog, PLAN["candidate_catalog_sha256"], CATALOG)
        claims = json.loads(catalog)
        if claims["source"] != PLAN["source"] or claims["ci"] != PLAN["build_run"]:
            raise ValueError("candidate catalog source or build run differs from pinned plan")
        expected = {name: "sha256:" + sha(data) for name, data in exact.items()}
        if claims["artifacts"] != expected:
            raise ValueError("candidate catalog artifacts differ from pinned plan")
        comparison = claims["reproducibility"]
        first, second = comparison["builds"]
        if comparison["match"] is not True or first["files"] != second["files"]:
            raise ValueError("candidate build digest sets differ")
        for name, digest in first["files"].items():
            check_hash(read(name), digest.removeprefix("sha256:"), name)

        exact[CATALOG] = catalog
        for name, digest in PLAN["review_evidence"].items():
            member = f"receipts/{name}" if name.endswith(".provenance.json") else name
            data = read(member)
            check_hash(data, digest, name)
            exact[name] = data
        check_hash(exact["review-keys.json"], PLAN["candidate_review_keys_sha256"], "review keys")

    output.mkdir()
    exact["RELEASE-APPROVAL.json"] = PLAN_BYTES
    for name, data in exact.items():
        (output / name).write_bytes(data)
    sums = "".join(f"{sha(data)}  {name}\n" for name, data in sorted(exact.items()))
    (output / "SHA256SUMS").write_text(sums, encoding="utf-8", newline="\n")


def verify_review(staged: Path) -> None:
    from hornet_cpl import verify_bundle

    keys = (staged / "review-keys.json").read_bytes()
    check_hash(keys, PLAN["candidate_review_keys_sha256"], "review keys")
    for name in [*(asset["name"] for asset in PLAN["artifacts"]), CATALOG]:
        artifact = (staged / name).read_bytes()
        bundle = (staged / f"{name}.provenance.json").read_bytes()
        report = verify_bundle(bundle, keys, artifact=artifact)
        if (
            not report.valid
            or not report.artifact_checked
            or not all(record["signed"] for record in report.records)
        ):
            raise ValueError(f"invalid review receipt for {name}: {report.error_code}")
        print(f"{name}: signed review receipt verified")


def authorize(staged: Path, public_keys: Path, bundle: Path, expected_keys_sha: str) -> None:
    from hornet_cpl import parse_strict, verify_bundle

    keys = public_keys.read_bytes()
    check_hash(keys, expected_keys_sha, "production public keys")
    check_hash(
        (staged / "RELEASE-APPROVAL.json").read_bytes(), sha(PLAN_BYTES), "approval statement"
    )
    wire = bundle.read_bytes()
    report = verify_bundle(wire, keys, artifact=PLAN_BYTES)
    if (
        not report.valid
        or not report.artifact_checked
        or not all(r["signed"] for r in report.records)
    ):
        raise ValueError(f"invalid production approval bundle: {report.error_code}")
    parsed = parse_strict(wire)
    terminal = parsed["records"][-1]
    signature = terminal["integrity"]["signature"]
    operator_keys = [key for key in json.loads(keys) if key.get("signer_id") == "operator"]
    matching = [key for key in operator_keys if key["key_id"] == signature["key_id"]]
    if (
        parsed["subject"]["name"] != "RELEASE-APPROVAL.json"
        or terminal["origin"]["producer_type"] != "human"
        or terminal["origin"]["producer_id"] != "operator"
        or terminal["transformation"]["operation"] != "publish"
        or signature["signer_id"] != "operator"
        or len(matching) != 1
    ):
        raise ValueError("expected an operator-signed human publish approval")
    if any(key["key_id"] in PLAN["example_key_ids"] for key in json.loads(keys)):
        raise ValueError("example or candidate review keys cannot appear in production trust")
    (staged / "PRODUCTION-KEYS.json").write_bytes(keys)
    (staged / "RELEASE-APPROVAL.json.provenance.json").write_bytes(wire)


def get_json(url: str) -> dict | None:
    try:
        with urlopen(url, timeout=30) as response:
            return json.load(response)
    except HTTPError as error:
        if error.code != 404:
            raise
        return None


def registry_state(staged: Path, registry: str, missing_ok: bool) -> list[str]:
    """Return missing package files and refuse conflicting remote bytes."""
    names = PYTHON_FILES if registry == "pypi" else (NPM_FILE,)
    entries = {asset["name"]: asset for asset in PLAN["artifacts"]}
    for name in names:
        check_hash((staged / name).read_bytes(), entries[name]["sha256"], name)

    if registry == "pypi":
        remote = get_json(f"https://pypi.org/pypi/hornet-cpl/{VERSION}/json")
        files = [] if remote is None else remote["urls"]
        sources = {}
        for item in files:
            name = item["filename"]
            if (
                name not in names
                or name in sources
                or item["digests"]["sha256"] != entries[name]["sha256"]
            ):
                raise ValueError(
                    f"PyPI already contains an unexpected file or digest for {VERSION}"
                )
            sources[name] = item["url"]
        host = "files.pythonhosted.org"
    else:
        remote = get_json(f"https://registry.npmjs.org/hornet-cpl/{VERSION}")
        host = "registry.npmjs.org"
        sources = {} if remote is None else {NPM_FILE: f"https://{host}/hornet-cpl/-/{NPM_FILE}"}
    for name, url in sources.items():
        parsed = urlsplit(url)
        if parsed.scheme != "https" or parsed.netloc != host:
            raise ValueError(f"unexpected artifact download origin for {registry}")
        with urlopen(url, timeout=30) as response:
            data = response.read(entries[name]["bytes"] + 1)
            if urlsplit(response.geturl()).netloc != host:
                raise ValueError(f"unexpected artifact redirect for {registry}")
        check_hash(data, entries[name]["sha256"], f"{registry}/{name}")
    missing = sorted(set(names) - set(sources))
    if missing and not missing_ok:
        raise ValueError(
            f"{registry} did not return the exact released files: {', '.join(missing)}"
        )
    return missing


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("stage")
    verify.add_argument("archive", type=Path)
    verify.add_argument("output", type=Path)
    review = sub.add_parser("verify-review")
    review.add_argument("output", type=Path)
    approve = sub.add_parser("authorize")
    approve.add_argument("output", type=Path)
    approve.add_argument("public_keys", type=Path)
    approve.add_argument("bundle", type=Path)
    approve.add_argument("--keys-sha256", required=True)
    registry = sub.add_parser("registry")
    registry.add_argument("output", type=Path)
    registry.add_argument("registry", choices=("pypi", "npm"))
    registry.add_argument("--list-missing", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "stage":
            stage(args.archive, args.output)
        elif args.command == "verify-review":
            verify_review(args.output)
        elif args.command == "authorize":
            authorize(args.output, args.public_keys, args.bundle, args.keys_sha256)
        else:
            for name in registry_state(args.output, args.registry, args.list_missing):
                print(name)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"reviewed release: {error}\n")


if __name__ == "__main__":
    main()
