"""Build reproducible candidate artifacts and optionally sign the private review kit."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib.metadata
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path

import vendor_snapshot

REPO = Path(__file__).resolve().parents[2]
EPOCH = 946684800
SIGNER_ID = "hornet-candidate-review"
EXTENSION = "x-hcpl-release-source"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_bytes(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def git(*args: str) -> str:
    return subprocess.check_output(["git", "-C", str(REPO), *args], text=True).strip()


def zip_files(path: Path, files: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "x") as archive:
        for name, data in sorted(files.items()):
            info = zipfile.ZipInfo(name, vendor_snapshot.FIXED_TIME)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)


def build_python(output: Path, work: Path, source: Path, commit: str) -> tuple[Path, Path]:
    staged = work / "python"
    shutil.copytree(source / "src/python", staged)
    (staged / "hornet_cpl/_build_commit.txt").write_text(commit + "\n", encoding="ascii")
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(EPOCH), "TZ": "UTC", "PYTHONHASHSEED": "0"}
    build = [sys.executable, "-m", "build", "--no-isolation"]
    subprocess.run([*build, "--sdist", "--outdir", str(work), str(staged)], check=True, env=env)
    (unprocessed,) = work.glob("*.tar.gz")
    sdist = output / unprocessed.name
    extracted = work / "unpacked"
    extracted.mkdir()
    with tarfile.open(unprocessed, "r:gz") as source_tar, sdist.open("xb") as raw:
        with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=EPOCH) as compressed:
            with tarfile.open(
                fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT
            ) as normalized:
                for member in sorted(source_tar.getmembers(), key=lambda item: item.name):
                    if not (member.isfile() or member.isdir()):
                        raise ValueError(f"unexpected source-distribution entry {member.name}")
                    data = source_tar.extractfile(member) if member.isfile() else None
                    clean = tarfile.TarInfo(member.name)
                    clean.type, clean.size = member.type, member.size
                    clean.mode = 0o755 if member.isdir() else 0o644
                    clean.mtime = EPOCH
                    normalized.addfile(clean, data)
    with tarfile.open(sdist, "r:gz") as normalized:
        normalized.extractall(extracted, filter="data")
    (wheel_source,) = extracted.iterdir()
    subprocess.run(
        [*build, "--wheel", "--outdir", str(output), str(wheel_source)], check=True, env=env
    )
    (wheel,) = output.glob("*.whl")
    return sdist, wheel


def assemble(output: Path, commit: str) -> tuple[dict[str, list[str]], dict[str, str]]:
    output.mkdir()
    with tempfile.TemporaryDirectory(prefix="hornet-candidate-") as temporary:
        work = Path(temporary)
        stripped = work / "source-only"
        vendor_snapshot.build(REPO, commit, stripped, source_only=True)
        (source_zip,) = stripped.glob("*.zip")
        with zipfile.ZipFile(source_zip) as source:
            source.extractall(work / "source")
        base = work / "source" / vendor_snapshot.ROOT
        manifest = output / vendor_snapshot.MANIFEST
        shutil.copyfile(base / vendor_snapshot.MANIFEST, manifest)
        shutil.copyfile(source_zip, output / source_zip.name)
        vendor_snapshot.build(REPO, commit, output)
        vendor = output / f"hornet-cpl-vendor-{commit[:12]}.zip"
        (npm,) = output.glob("*.tgz")
        sdist, wheel = build_python(output, work, base, commit)
        version = json.loads((base / "src/typescript/package.json").read_bytes())["version"]
        worker = output / f"hornet-verification-worker-{version}.zip"
        walkthrough = output / f"hornet-signed-walkthrough-{version}.zip"
        for target, include in (
            (worker, ("examples/verification-worker/",)),
            (walkthrough, ("examples/code-journey/", "media-kit/logo.png")),
        ):
            files = {
                f"{target.stem}/{path.relative_to(base).as_posix()}": path.read_bytes()
                for path in base.rglob("*")
                if path.is_file()
                and (
                    path.relative_to(base).as_posix().startswith(include)
                    or path.name in ("LICENSE", "NOTICE")
                    and path.parent == base
                )
            }
            zip_files(target, files)
        edges = {
            manifest.name: [],
            source_zip.name: [manifest.name],
            npm.name: [source_zip.name],
            vendor.name: [source_zip.name, npm.name],
            sdist.name: [source_zip.name],
            wheel.name: [sdist.name],
            worker.name: [source_zip.name],
            walkthrough.name: [source_zip.name],
        }
        from candidate_sbom import build_sbom

        bom = f"hornet-cpl-{version}.cdx.json"
        build_sbom(base, output, edges, version, commit, bom)
        (output / "PAYLOAD-SHA256SUMS").write_text(
            "".join(f"{sha((output / item).read_bytes())}  {item}\n" for item in sorted(edges)),
            encoding="ascii",
        )
        edges[bom] = sorted(edges)
        source_info = {
            "commit": commit,
            "tree": git("rev-parse", f"{commit}^{{tree}}"),
            "manifest_sha256": "sha256:" + sha(manifest.read_bytes()),
        }
        notes = output / "VENDOR-RELEASE.md"
        with notes.open("a", encoding="utf-8") as handle:
            handle.write(
                f"- Committed-source ZIP: {source_zip.name} sha256:{sha(source_zip.read_bytes())}\n"
                f"- Committed-source manifest: {source_info['manifest_sha256']}\n"
            )
    return edges, source_info


def compare_payloads(first: Path, repeat: Path) -> dict[str, object]:
    """Require identical file sets and byte digests before a key is created."""

    def digests(directory: Path) -> dict[str, str]:
        return {
            file.relative_to(directory).as_posix(): "sha256:" + sha(file.read_bytes())
            for file in sorted(directory.rglob("*"))
            if file.is_file()
        }

    first_digests, repeat_digests = digests(first), digests(repeat)
    if not first_digests or first_digests != repeat_digests:
        differing = sorted(
            name
            for name in first_digests.keys() | repeat_digests.keys()
            if first_digests.get(name) != repeat_digests.get(name)
        )
        raise ValueError(f"candidate payload rebuild differs: {', '.join(differing)}")
    return {
        "algorithm": "sha256",
        "match": True,
        "builds": [
            {"timezone": "UTC", "files": first_digests},
            {"timezone": "America/Phoenix", "files": repeat_digests},
        ],
    }


def ci_context(enabled: bool, commit: str) -> dict[str, str] | None:
    if not enabled:
        return None
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GITHUB_SHA") != commit:
        raise ValueError("--ci requires GitHub Actions checked out at GITHUB_SHA")
    repository_url = os.environ["GITHUB_SERVER_URL"] + "/" + os.environ["GITHUB_REPOSITORY"]
    return {
        "provider": "github-actions",
        "run_url": repository_url + "/actions/runs/" + os.environ["GITHUB_RUN_ID"],
        "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "workflow_ref": os.environ["GITHUB_WORKFLOW_REF"],
        "commit": commit,
    }


def sign_kit(
    output: Path,
    edges: dict[str, list[str]],
    source: dict[str, str],
    name: str,
    ci: dict[str, str] | None,
    comparison: dict[str, object],
) -> None:
    sys.path.insert(0, str(REPO / "src/python"))
    from hornet_cpl import CPLEmitter
    from hornet_cpl.chain import MemoryRecordStore, collect, verify_bundle
    from hornet_cpl.pel import canonicalize
    from hornet_cpl.signing import Signer, generate_keypair, key_id_for

    seed, public = generate_keypair()
    signer = Signer(seed, SIGNER_ID)
    keys = (
        canonicalize(
            [
                {
                    "key_id": key_id_for(public),
                    "algorithm": "ed25519",
                    "public_key": public,
                    "signer_id": SIGNER_ID,
                }
            ]
        )
        + b"\n"
    )
    (output / "review-keys.json").write_bytes(keys)
    catalog_name = "BUILD-AND-CHECKS.json"
    catalog = {
        "source": source,
        "artifacts": {item: "sha256:" + sha((output / item).read_bytes()) for item in edges},
        "ci": ci,
        "reproducibility": comparison,
        "scope": "Candidate review",
    }
    (output / catalog_name).write_bytes(json_bytes(catalog))
    edges[catalog_name] = sorted(edges)
    emitter = CPLEmitter()
    sdk_version = tomllib.loads((REPO / "src/python/pyproject.toml").read_text("utf-8"))["project"][
        "version"
    ]
    records = {}
    store = MemoryRecordStore()
    receipts = output / "receipts"
    receipts.mkdir()
    versions = {
        "npm": f"node {vendor_snapshot.NODE} / npm {vendor_snapshot.NPM}",
        "python": (
            f"CPython {sys.version.split()[0]} / "
            f"setuptools {importlib.metadata.version('setuptools')} / wheel {importlib.metadata.version('wheel')}"
        ),
        "zip": f"CPython {sys.version.split()[0]} zipfile",
        "git": git("--version"),
        "sbom": f"CPython {sys.version.split()[0]} candidate_sbom (CycloneDX 1.6)",
        "catalog": f"CPython {sys.version.split()[0]} build_candidate (SHA-256 comparison)",
    }
    for artifact_name, parents in edges.items():
        if artifact_name == vendor_snapshot.MANIFEST:
            version = versions["git"]
        elif artifact_name == catalog_name:
            version = versions["catalog"]
        elif artifact_name.endswith(".cdx.json"):
            version = versions["sbom"]
        elif artifact_name.endswith(".tgz"):
            version = versions["npm"]
        elif artifact_name.endswith((".whl", ".tar.gz")):
            version = versions["python"]
        else:
            version = versions["zip"]
        data = (output / artifact_name).read_bytes()
        record = emitter.emit(
            "tool",
            "hornet-candidate-builder",
            "compose",
            data,
            producer_version=version,
            execution_environment="remote" if ci else "local",
            parent_records=[records[parent] for parent in parents],
            extensions={EXTENSION: source},
            signer=signer,
        )
        records[artifact_name] = record
        store.put(record)
        bundle = canonicalize(collect(record, store, artifact_name)) + b"\n"
        report = verify_bundle(bundle, keys, data)
        if not report.valid or not report.artifact_checked:
            raise RuntimeError(
                f"{artifact_name} failed candidate receipt verification: {report.error_code}"
            )
        (receipts / f"{artifact_name}.provenance.json").write_bytes(bundle)
    (output / "README.md").write_text(
        f"# HORNET Provenance {name}\n\n"
        f"Source {source['commit']}, tree {source['tree']}. CPL wire 0.2.\n\n"
        "Compare the ZIP SHA-256 and the review-key SHA-256 against values received "
        "over a separate authenticated channel before trusting the key in this kit. "
        "Run `sha256sum -c SHA256SUMS`. The key signs private candidate review receipts.\n\n"
        f"Install the supplied wheel with `pip install './hornet_cpl-{sdk_version}-py3-none-any.whl[sign]'`. "
        "For each artifact, run `hornet-cpl verify-chain --keys review-keys.json "
        "--bundle receipts/ARTIFACT.provenance.json --artifact ARTIFACT --json`. "
        "Compare the root content hash to the SHA-256 of SOURCE-MANIFEST.json, and verify "
        "that manifest against the extracted committed-source ZIP using "
        "`python hcpl/scripts/release/vendor_snapshot.py verify hcpl`.\n\n"
        "The signed BUILD-AND-CHECKS.json records two separate payload builds and their "
        "matching digests. The first verified copy is signed after the comparison. "
        "Candidate signatures and key material vary between reviews.\n\n"
        "`PAYLOAD-SHA256SUMS` covers the files that the SBOM identifies by hash. "
        "`SHA256SUMS` covers the complete signed review kit, including the SBOM.\n",
        encoding="utf-8",
    )
    files = {
        path.relative_to(output).as_posix(): path.read_bytes()
        for path in output.rglob("*")
        if path.is_file()
    }
    checksums = "".join(f"{sha(data)}  {path}\n" for path, data in sorted(files.items())).encode()
    (output / "SHA256SUMS").write_bytes(checksums)
    files["SHA256SUMS"] = checksums
    archive = output.with_name(output.name + ".zip")
    zip_files(archive, {f"{output.name}/{path}": data for path, data in files.items()})
    anchor = {
        "zip": archive.name,
        "zip_sha256": sha(archive.read_bytes()),
        "review_keys_sha256": sha(keys),
    }
    output.with_name(output.name + ".anchor.json").write_bytes(json_bytes(anchor))
    print(json.dumps(anchor, sort_keys=True))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--sign-kit", action="store_true")
    parser.add_argument("--ci", action="store_true")
    parser.add_argument("--candidate", default="1.0 RC3")
    args = parser.parse_args()
    if sys.platform != "linux" or sys.version_info[:2] != (3, 12):
        parser.error("candidate packaging requires Python 3.12 on Linux")
    commit = git("rev-parse", "HEAD")
    output = args.out.resolve()
    ci = ci_context(args.ci, commit)
    if not args.sign_kit:
        assemble(output, commit)
        return
    os.environ["TZ"] = "UTC"
    edges, source = assemble(output, commit)
    with tempfile.TemporaryDirectory(prefix="hornet-candidate-repeat-") as temporary:
        repeat = Path(temporary) / "payload"
        os.environ["TZ"] = "America/Phoenix"
        repeat_edges, repeat_source = assemble(repeat, commit)
        if repeat_edges != edges or repeat_source != source:
            raise ValueError("candidate rebuild produced different source or lineage")
        comparison = compare_payloads(output, repeat)
    os.environ["TZ"] = "UTC"
    sign_kit(output, edges, source, args.candidate, ci, comparison)


if __name__ == "__main__":
    main()
