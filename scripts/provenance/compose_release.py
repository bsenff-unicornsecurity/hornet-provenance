#!/usr/bin/env python3
"""Emit the build and release records of each artifact and bundle them.

Usage:
    compose_release.py --artifact F [--artifact F ...] --attestation F [...]
        --key F --keys provenance/keys.json
        [--release-commit HEAD] [--allow-ancestor] [--verify-record ID ...]
        [--tool-version python-build=1.6.1] [--tool-version npm=11.20.0]
        [--attestation-id slsa:NAME] [--git-repo .] [--signer-id operator]
        [--out-dir provenance/records] [--bundle-dir provenance/bundles]

For each artifact (provenance/DESIGN.md sections 3.7, 3.8 and 9):

1. a build record: tool/build, producer python-build (wheel, sdist) or npm
   (tarball), execution_environment remote; inputs the merge record of the
   release commit, the SLSA attestation (its bytes as downloaded) and the
   CI verify records given with --verify-record; content the artifact bytes;
2. a release record: human/publish by the operator; input the build
   record; content the artifact bytes;
3. a bundle, ``<bundle-dir>/<artifact file name>.provenance.json``, built
   with hornet_cpl.chain.collect (keys[] is an informational copy of
   --keys), then verified with hornet_cpl.chain.verify_bundle against
   --keys and the artifact bytes. Any failure exits 1 with the report.

Check the SLSA attestation first (gh attestation verify); this script binds
its bytes but does not verify it. One --attestation applies to every
artifact; otherwise give one per artifact, in the same order. Idempotent;
the key and its path are never printed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import release_chain as rc  # noqa: E402
from hornet_cpl import pel  # noqa: E402
from hornet_cpl.chain import collect, verify_bundle  # noqa: E402
from hornet_cpl.types import InputRef, RefType  # noqa: E402


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--artifact", action="append", required=True)
    p.add_argument("--attestation", action="append", required=True)
    p.add_argument(
        "--attestation-id", help="ref_id of the attestation (default slsa:<file name>)"
    )
    p.add_argument("--release-commit", default="HEAD")
    p.add_argument(
        "--allow-ancestor",
        action="store_true",
        help="bind the nearest recorded first-parent ancestor when the release commit has no merge record",
    )
    p.add_argument(
        "--verify-record",
        action="append",
        default=[],
        help="record_id of a CI verify record",
    )
    p.add_argument("--tool-version", action="append", default=[], help="NAME=VERSION")
    p.add_argument(
        "--keys", required=True, help="the pinned key file (provenance/keys.json)"
    )
    p.add_argument("--git-repo", default=".")
    p.add_argument("--key", required=True, help="operator private key file (mode 0600)")
    p.add_argument("--signer-id", default="operator")
    p.add_argument("--out-dir", default="provenance/records")
    p.add_argument("--bundle-dir", default="provenance/bundles")
    return p


def _read(path: str, what: str) -> bytes:
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError:
        raise rc.ChainError(f"cannot read the {what} file {path}") from None


def build_tool(name: str) -> str:
    """The build tool's package name for an artifact file name."""
    if name.endswith((".whl", ".tar.gz")):
        return "python-build"
    if name.endswith(".tgz"):
        return "npm"
    if name.startswith(
        ("hornet-verification-worker-", "hornet-cpl-vendor-")
    ) and name.endswith(".zip"):
        return "git"
    raise rc.ChainError(f"unknown artifact type: {name}")


def main(argv: Sequence[str] | None = None) -> int:
    return rc.run_main(_main, argv)


def _main(argv: Sequence[str] | None) -> int:
    args = _parser().parse_args(argv)
    if len(args.attestation) not in (1, len(args.artifact)):
        raise rc.ChainError("give one --attestation, or one per --artifact")
    tools: dict[str, str] = {}
    for item in args.tool_version:
        name, sep, version = item.partition("=")
        if not sep or not name or not version:
            raise rc.ChainError(f"--tool-version must be NAME=VERSION, got {item}")
        tools[name] = version
    names = [os.path.basename(path) for path in args.artifact]
    if len(set(names)) != len(names):
        raise rc.ChainError("artifact file names must be distinct")

    keys_bytes = _read(args.keys, "key file")
    keys_value = json.loads(keys_bytes)
    repo = args.git_repo
    release_commit = rc.resolve_commit(repo, args.release_commit)
    store = rc.RecordDir(args.out_dir)
    signer = rc.load_signer(args.key, args.signer_id)
    manifester = rc.TreeManifester(repo)
    merge = rc.base_record(store, manifester, repo, release_commit, args.allow_ancestor)
    verify_refs = []
    for record_id in args.verify_record:
        record = store.get(record_id)
        if record is None:
            raise rc.ChainError(
                f"verify record {record_id} not found in {args.out_dir}"
            )
        verify_refs.append(rc.ref_to(record))

    failed = False
    for index, (path, name) in enumerate(zip(args.artifact, names)):
        artifact = _read(path, "artifact")
        attestation_path = args.attestation[0 if len(args.attestation) == 1 else index]
        attestation = _read(attestation_path, "attestation")
        attestation_id = (
            args.attestation_id or f"slsa:{os.path.basename(attestation_path)}"
        )
        tool = build_tool(name)
        build = rc.build_record(
            step="build",
            key=name,
            producer_type="tool",
            producer_id=tool,
            producer_version=f"{tool}@{tools.get(tool, 'unrecorded')}",
            operation="build",
            description="Artifact built by CI; SLSA attestation checked before emission",
            content=artifact,
            inputs=[
                rc.ref_to(merge),
                InputRef(
                    ref_type=RefType.ATTESTATION,
                    ref_id=attestation_id,
                    hash=pel.content_hash(attestation),
                ),
                *verify_refs,
            ],
            execution_environment="remote",
        )
        build_out = rc.emit(store, signer, build)
        rc.report(build_out, "build")
        release = rc.build_record(
            step="release",
            key=name,
            producer_type="human",
            producer_id="operator",
            producer_version="release-manifest@v1",
            operation="publish",
            description="Published artifact; content hash equals the bundle subject content hash",
            content=artifact,
            inputs=[rc.ref_to(build_out.record)],
        )
        release_out = rc.emit(store, signer, release)
        rc.report(release_out, "release")

        bundle = collect(release_out.record, store, name=name, keys=keys_value)
        bundle_bytes = pel.canonicalize(bundle) + b"\n"
        os.makedirs(args.bundle_dir, exist_ok=True)
        bundle_path = os.path.join(args.bundle_dir, f"{name}.provenance.json")
        with open(bundle_path, "wb") as handle:
            handle.write(bundle_bytes)
        result = verify_bundle(bundle_bytes, keys_bytes, artifact=artifact)
        if result.valid:
            retro = len(result.retroactive_records)
            sys.stdout.write(
                f"bundle {bundle_path}: valid ({len(bundle['records'])} records, "
                f"{retro} retroactive, artifact bound)\n"
            )
        else:
            failed = True
            sys.stdout.write(f"bundle {bundle_path}: INVALID\n")
            sys.stdout.write(json.dumps(result.to_dict(), indent=2) + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
