"""Write the candidate's deterministic CycloneDX artifact and dependency inventory."""

from __future__ import annotations

import base64
import hashlib
import json
import tomllib
import uuid
from pathlib import Path
from typing import Any

PYTHON_SIGNING = {
    "cryptography": (
        "50.0.2",
        "9dab55f57c74c3cad24c323bacbbd04be4705ba6eb0d92e920b1fc4837ed5079",
        ["cffi"],
    ),
    "cffi": (
        "2.1.1",
        "c1453022f490d2459a11819d83ad1d586e9ff65a12ac3e705ffebd46d3685dcf",
        ["pycparser"],
    ),
    "pycparser": (
        "3.12",
        "a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e",
        [],
    ),
}


def file_component(path: Path, name: str) -> dict[str, Any]:
    return {
        "type": "file",
        "name": name,
        "bom-ref": f"artifact:{name}",
        "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(path.read_bytes()).hexdigest()}],
    }


def build_sbom(
    source: Path, out: Path, artifacts: dict[str, list[str]], version: str, commit: str, name: str
) -> None:
    components = [file_component(out / artifact, artifact) for artifact in sorted(artifacts)]
    graph = {
        f"artifact:{artifact}": [f"artifact:{item}" for item in parents]
        for artifact, parents in artifacts.items()
    }

    def register(ref: str, package: str, release: str, group: str, alg: str, digest: str) -> None:
        components.append(
            {
                "type": "library",
                "name": package,
                "version": release,
                "bom-ref": ref,
                "purl": f"pkg:{group}/{package.replace('@', '%40')}@{release}",
                "hashes": [{"alg": alg, "content": digest}],
            }
        )
        graph[ref] = []

    npm_lock = json.loads((source / "src/typescript/package-lock.json").read_bytes())["packages"]
    npm_refs: dict[str, str] = {}
    for location, entry in sorted(npm_lock.items()):
        if not location:
            continue
        package = location.rsplit("node_modules/", 1)[-1]
        release = entry["version"]
        ref = npm_refs[location] = f"npm:{location}@{release}"
        algorithm, digest = entry["integrity"].split("-", 1)
        register(
            ref,
            package,
            release,
            "npm",
            f"SHA-{algorithm.removeprefix('sha')}",
            base64.b64decode(digest, validate=True).hex(),
        )

    def resolve(location: str, package: str) -> str | None:
        while location:
            candidate = npm_refs.get(f"{location}/node_modules/{package}")
            if candidate:
                return candidate
            location = location.rpartition("/node_modules/")[0]
        return npm_refs.get(f"node_modules/{package}")

    for location, ref in npm_refs.items():
        entry = npm_lock[location]
        for key in ("dependencies", "optionalDependencies", "peerDependencies"):
            graph[ref].extend(
                item for package in entry.get(key, {}) if (item := resolve(location, package))
            )
    npm_root = f"artifact:hornet-cpl-{version}.tgz"
    graph[npm_root].extend(
        npm_refs[f"node_modules/{package}"] for package in npm_lock[""]["devDependencies"]
    )

    crates = tomllib.loads((source / "src/rust/Cargo.lock").read_text("utf-8"))["package"]
    cargo_refs: dict[str, list[str]] = {}
    for crate in crates:
        if "checksum" not in crate:
            continue
        package, release = crate["name"], crate["version"]
        ref = f"cargo:{package}@{release}"
        cargo_refs.setdefault(package, []).append(ref)
        register(ref, package, release, "cargo", "SHA-256", crate["checksum"])
    manifest = "artifact:SOURCE-MANIFEST.json"
    for crate in crates:
        ref = f"cargo:{crate['name']}@{crate['version']}" if "checksum" in crate else manifest
        for dependency in crate.get("dependencies", []):
            package, *constraint = dependency.split()
            matches = cargo_refs[package]
            graph[ref].append(f"cargo:{package}@{constraint[0]}" if constraint else matches[0])

    for package, (release, digest, dependencies) in PYTHON_SIGNING.items():
        ref = f"pypi:{package}@{release}"
        register(ref, package, release, "pypi", "SHA-256", digest)
        graph[ref].extend(f"pypi:{dep}@{PYTHON_SIGNING[dep][0]}" for dep in dependencies)
    for artifact in artifacts:
        if artifact.endswith((".whl", ".tar.gz")):
            graph[f"artifact:{artifact}"].append(
                f"pypi:cryptography@{PYTHON_SIGNING['cryptography'][0]}"
            )

    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'hornet-candidate:' + commit)}",
        "metadata": {
            "component": {
                "type": "application",
                "name": "HORNET Provenance",
                "version": version,
                "bom-ref": "candidate",
                "description": "Candidate payload and pinned build inputs",
            },
            "properties": [
                {
                    "name": "hornet:python-signing-profile",
                    "value": "optional, CPython 3.12 Linux x86_64",
                },
                {
                    "name": "hornet:dependency-scope",
                    "value": "npm build dependencies and Rust Cargo.lock crates",
                },
                {
                    "name": "hornet:artifact-scope",
                    "value": "payload artifacts; review signatures and the SBOM itself are external to this inventory",
                },
            ],
        },
        "components": sorted(components, key=lambda item: item["bom-ref"]),
        "dependencies": [
            {"ref": ref, "dependsOn": sorted(set(edges))} for ref, edges in sorted(graph.items())
        ]
        + [{"ref": "candidate", "dependsOn": sorted(f"artifact:{item}" for item in artifacts)}],
    }
    (out / name).write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
