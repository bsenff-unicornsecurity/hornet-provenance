"""Build and check reproducible vendor artifacts from an exact HORNET commit."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = "hcpl"
MANIFEST = "SOURCE-MANIFEST.json"
FORMAT = "hornet-cpl-vendor/1"
NODE = "v22.14.0"
NPM = "10.9.2"
FIXED_TIME = (2000, 1, 1, 0, 0, 0)
COMMIT = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"sha256:[0-9a-f]{64}")
SOURCE_PATHS = (
    "CHANGELOG.md",
    "LICENSE",
    "NOTICE",
    "docs/CLAIMS.md",
    "docs/COMPARISON.md",
    "docs/FORMATS.md",
    "docs/LEXICON.md",
    "docs/WHY.md",
    "docs/architecture",
    "docs/examples",
    "docs/specs",
    "examples/code-journey",
    "examples/integrations",
    "examples/model-turn",
    "examples/otel",
    "examples/verification-worker",
    "media-kit/logo.png",
    "media-kit/VENDOR-LOGO.md",
    "schemas",
    "scripts/release/vendor_snapshot.py",
    "scripts/release/VENDOR.md",
    "scripts/release/build_candidate.py",
    "scripts/release/candidate_sbom.py",
    "scripts/review_bundle_disclosure.py",
    "src/python",
    "src/rust",
    "src/typescript",
    "test-vectors",
    "tests/compatibility",
    "tests/interop",
    "tests/python/conftest.py",
    "tests/python/test_chain.py",
    "tests/python/test_extensions.py",
    "tests/python/test_legacy_bundles.py",
    "tests/python/test_model_turn_example.py",
    "tests/python/test_vectors.py",
    "tests/workers",
)
EXCLUDED_NAMES = {
    ".env",
    ".git",
    ".npmrc",
    "__pycache__",
    "dist",
    "id_ed25519",
    "id_rsa",
    "node_modules",
    "target",
}
VENDOR_README = """# HORNET CPL vendor source

This archive contains an allowlisted source tree from the commit in
SOURCE-MANIFEST.json. Preserve LICENSE and NOTICE when redistributing it.
For supported APIs and protocol details see the SDK READMEs and docs/specs.

A complete vendor release includes the prebuilt TypeScript npm package under
packages/. Install the local tarball to use hornet-cpl/core without an SDK
build. Install Python from src/python with the sign extra for offline receipt
verification after its dependencies are installed.

For a signed model, tool, and PNG example, see examples/code-journey/README.md.

See the separately distributed VENDOR-RELEASE.md for the archive, manifest,
and npm package digests.
"""


@dataclass(frozen=True)
class SourceFile:
    """Raw file bytes and portable Git executable mode."""

    data: bytes
    executable: bool = False


def digest(data: bytes) -> str:
    """Return a SHA-256 digest with the protocol prefix."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _git(repo: Path, *args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        input=data,
        stdout=subprocess.PIPE,
        check=True,
        env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"},
    ).stdout


def _safe_path(path: str) -> str:
    parts = path.split("/")
    if any(
        not part
        or part in {".", ".."}
        or part.endswith((" ", "."))
        or re.search(r'[\\:\x00-\x1f<>|*"?]', part)
        for part in parts
    ):
        raise ValueError(f"unsafe vendor path: {path!r}")
    return path


def _is_source_path(path: str) -> bool:
    return any(path == prefix or path.startswith(prefix + "/") for prefix in SOURCE_PATHS)


def source_files(repo: Path, revision: str) -> tuple[str, dict[str, SourceFile]]:
    """Resolve a Git revision and read allowlisted blobs from its committed tree."""
    commit = (
        _git(repo, "rev-parse", "--verify", "--end-of-options", revision + "^{commit}")
        .decode("ascii")
        .strip()
    )
    if not COMMIT.fullmatch(commit):
        raise ValueError("expected a full SHA-1 commit identifier")
    entries: list[tuple[str, str, bool]] = []
    for entry in _git(repo, "ls-tree", "-r", "-z", commit).split(b"\x00"):
        if not entry:
            continue
        fields, raw_path = entry.split(b"\t", 1)
        path = raw_path.decode("utf-8")
        if not _is_source_path(path):
            continue
        mode, kind, oid = fields.decode("ascii").split()
        _safe_path(path)
        if (
            mode not in {"100644", "100755"}
            or kind != "blob"
            or any(part.casefold() in EXCLUDED_NAMES for part in path.split("/"))
        ):
            raise ValueError(f"unsupported vendor source entry: {path}")
        entries.append((path, oid, mode == "100755"))

    names = {path.casefold() for path, _, _ in entries}
    if len(names) != len(entries):
        raise ValueError("vendor source has paths that collide on case-insensitive filesystems")
    if not {"LICENSE", "NOTICE", "src/typescript/package.json"} <= {path for path, _, _ in entries}:
        raise ValueError("commit is missing required vendor sources")
    blob_ids = "".join(oid + "\n" for _, oid, _ in entries).encode("ascii")
    blobs = io.BytesIO(_git(repo, "cat-file", "--batch", data=blob_ids))
    files: dict[str, SourceFile] = {}
    for path, expected_oid, executable in entries:
        oid, kind, size_text = blobs.readline().decode("ascii").split()
        size = int(size_text)
        if oid != expected_oid or kind != "blob":
            raise ValueError(f"unexpected Git object for {path}")
        data = blobs.read(size)
        if len(data) != size or blobs.read(1) != b"\n":
            raise ValueError(f"truncated Git blob for {path}")
        files[path] = SourceFile(data, executable)
    files["README.md"] = SourceFile(VENDOR_README.encode("utf-8"))
    return commit, files


def _version(command: str) -> str:
    return subprocess.check_output([command, "--version"], text=True).strip()


def _npm_package(files: dict[str, SourceFile], commit: str, work: Path) -> tuple[str, bytes]:
    node, npm = _version("node"), _version("npm")
    if (node, npm) != (NODE, NPM):
        raise ValueError(f"vendor build requires Node {NODE} and npm {NPM}, found {node} and {npm}")
    pkg = work / "npm"
    prefix = "src/typescript/"
    for path, item in files.items():
        if path.startswith(prefix):
            target = pkg / path.removeprefix(prefix)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(item.data)
            target.chmod(0o755 if item.executable else 0o644)
    subprocess.run(
        ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=pkg, check=True
    )
    subprocess.run(["npm", "run", "build"], cwd=pkg, check=True)
    # The input was a committed Git tree, materialized without its .git history.
    (pkg / "dist" / "build-info.json").write_bytes(
        (json.dumps({"commit": commit}, separators=(",", ":")) + "\n").encode("ascii")
    )
    stdout = subprocess.check_output(
        ["npm", "pack", "--json", "--ignore-scripts", "--pack-destination", str(work)],
        cwd=pkg,
    )
    (result,) = json.loads(stdout)
    name = result["filename"]
    _safe_path(name)
    if "/" in name or not name.endswith(".tgz"):
        raise ValueError("npm pack returned an unexpected filename")
    tarball = (work / name).read_bytes()
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as tar:
        required = {
            "package/LICENSE",
            "package/NOTICE",
            "package/dist/build-info.json",
            "package/dist/core.d.ts",
            "package/dist/core.js",
            "package/package.json",
        }
        if not required <= set(tar.getnames()):
            raise ValueError("npm tarball is missing licenses or the built core entry point")
        if not tar.getmember("package/bin/hornet-cpl.js").mode & stat.S_IXUSR:
            raise ValueError("npm tarball CLI is missing its executable bit; build on pinned Linux")
        manifest = tar.extractfile("package/package.json")
        build_info = tar.extractfile("package/dist/build-info.json")
        assert manifest is not None and build_info is not None
        package = json.load(manifest)
        core = package.get("exports", {}).get("./core", {})
        if (
            core.get("default") != "./dist/core.js"
            or core.get("types") != "./dist/core.d.ts"
            or json.load(build_info) != {"commit": commit}
        ):
            raise ValueError("npm package core exports or build commit do not match")
    return name, tarball


def _manifest(commit: str, files: dict[str, SourceFile]) -> bytes:
    entries = [
        {"path": path, "size": len(item.data), "sha256": digest(item.data)}
        for path, item in sorted(files.items())
    ]
    manifest = {"format": FORMAT, "commit": commit, "files": entries}
    return (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _write_zip(target: Path, files: dict[str, SourceFile]) -> None:
    with zipfile.ZipFile(target, "x", compression=zipfile.ZIP_STORED) as archive:
        for path, item in sorted(files.items()):
            entry = zipfile.ZipInfo(f"{ROOT}/{path}", date_time=FIXED_TIME)
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | (0o755 if item.executable else 0o644)) << 16
            archive.writestr(entry, item.data)


def _notes(commit: str, archive: Path, manifest: bytes, tarball: tuple[str, bytes] | None) -> str:
    text = (
        "# HORNET CPL vendor release\n\n"
        f"- Source commit: {commit}\n"
        f"- Archive: {archive.name} {digest(archive.read_bytes())}\n"
        f"- Extracted manifest: {MANIFEST} {digest(manifest)}\n"
    )
    if tarball is not None:
        name, data = tarball
        text += f"- npm package: {name} {digest(data)}\n"
        text += f"- npm uncompressed tar: {digest(gzip.decompress(data))}\n"
        text += f"- Build tools: Node {NODE}, npm {NPM}\n"
    return text


def build(repo: Path, revision: str, output: Path, *, source_only: bool = False) -> None:
    """Produce the vendor ZIP, release notes, and optional npm tarball."""
    commit, files = source_files(repo, revision)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".hcpl-vendor-", dir=output.resolve()) as tmp:
        work = Path(tmp)
        tarball = None if source_only else _npm_package(files, commit, work)
        names = []
        if tarball is not None:
            name, data = tarball
            files[f"packages/{name}"] = SourceFile(data)
            names.append(name)
        manifest = _manifest(commit, files)
        files[MANIFEST] = SourceFile(manifest)
        variant = "-source" if source_only else ""
        archive = work / f"hornet-cpl-vendor-{commit[:12]}{variant}.zip"
        _write_zip(archive, files)
        notes = _notes(commit, archive, manifest, tarball)
        (work / "VENDOR-RELEASE.md").write_bytes(notes.encode("utf-8"))
        names += [archive.name, "VENDOR-RELEASE.md"]
        for name in names:
            if (output / name).exists() or (output / name).is_symlink():
                raise FileExistsError(f"refusing to overwrite {output / name}")
        for name in names:
            with (work / name).open("rb") as src, (output / name).open("xb") as dest:
                shutil.copyfileobj(src, dest)
    print(notes, end="")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, member in pairs:
        if key in value:
            raise ValueError(f"duplicate manifest member: {key}")
        value[key] = member
    return value


def verify(tree: Path, expected_manifest: str | None = None) -> str:
    """Check all files in an extracted tree and return the manifest's commit."""
    if tree.is_symlink() or not tree.is_dir():
        raise ValueError("expected an extracted vendor directory")
    manifest_path = tree / MANIFEST
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("missing regular source manifest")
    raw = manifest_path.read_bytes()
    if expected_manifest is not None and digest(raw) != expected_manifest:
        raise ValueError("source manifest digest mismatch")
    manifest = json.loads(raw, object_pairs_hook=_unique_object)
    if (
        not isinstance(manifest, dict)
        or set(manifest) != {"format", "commit", "files"}
        or manifest["format"] != FORMAT
        or not isinstance(manifest["commit"], str)
        or not COMMIT.fullmatch(manifest["commit"])
        or not isinstance(manifest["files"], list)
        or not manifest["files"]
    ):
        raise ValueError("invalid source manifest")
    files: dict[str, tuple[int, str]] = {}
    folded: set[str] = set()
    for item in manifest["files"]:
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "size", "sha256"}
            or not isinstance(item["path"], str)
            or type(item["size"]) is not int
            or item["size"] < 0
            or not isinstance(item["sha256"], str)
            or not SHA256.fullmatch(item["sha256"])
        ):
            raise ValueError("invalid source manifest entry")
        path = _safe_path(item["path"])
        if path.casefold() in folded or path.casefold() == MANIFEST.casefold():
            raise ValueError(f"duplicate vendor path: {path}")
        folded.add(path.casefold())
        files[path] = item["size"], item["sha256"]

    present: set[str] = set()
    for root, dirs, names in os.walk(tree, followlinks=False):
        for name in [*dirs, *names]:
            entry = Path(root) / name
            relative = entry.relative_to(tree).as_posix()
            if entry.is_symlink() or not (entry.is_file() or entry.is_dir()):
                raise ValueError(f"expected regular vendor entry: {relative}")
            if entry.is_file() and relative != MANIFEST:
                present.add(relative)
    if missing := sorted(set(files) - present):
        raise ValueError("missing vendor files: " + ", ".join(missing))
    if extra := sorted(present - set(files)):
        raise ValueError("unexpected vendor files: " + ", ".join(extra))
    for path, (size, sha256) in files.items():
        data = (tree / path).read_bytes()
        if len(data) != size or digest(data) != sha256:
            raise ValueError(f"vendor file does not match manifest: {path}")
    return manifest["commit"]


def main() -> int:
    """Command line entry point."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("build", help="build from a committed Git tree")
    make.add_argument("revision")
    make.add_argument("--repo", type=Path, default=Path.cwd())
    make.add_argument("--out", type=Path, required=True)
    make.add_argument("--source-only", action="store_true", help="skip the npm build and tarball")
    check = commands.add_parser("verify", help="check an extracted vendor tree")
    check.add_argument("tree", type=Path)
    check.add_argument("--manifest-sha256", help="independently obtained sha256: digest")
    args = parser.parse_args()
    try:
        if args.command == "build":
            build(args.repo, args.revision, args.out, source_only=args.source_only)
        else:
            commit = verify(args.tree, args.manifest_sha256)
            print(f"Verified vendor source at {commit}")
    except (OSError, subprocess.CalledProcessError, UnicodeError, ValueError) as error:
        print(f"vendor snapshot: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
