#!/usr/bin/env python3
"""Verify a published hornet-cpl release with its own published code.

Usage:
    verify_published.py --from-registries VERSION [--keys F] [--readme F]
        [--out F] [--rust-cli P] [--github-repo REPO] [--skip-quickstart]
    verify_published.py --from-dir DIR [--keys F] [--readme F]
        [--out F] [--rust-cli P] [--github-repo REPO] [--skip-quickstart]

The artifacts come from one of two sources:

- ``--from-registries VERSION``: takes the version from the GitHub tag without
  its leading ``v`` (for example, ``0.3.0-alpha.1``). It downloads the wheel and
  sdist from PyPI, the npm tarball from the npm registry and every
  ``*.provenance.json`` bundle
  from the GitHub release ``vVERSION`` of ``--github-repo`` (the default is
  ``bsenff-unicornsecurity/hornet-provenance``) into a temporary directory.
- ``--from-dir DIR``: takes the artifacts and their ``<artifact file
  name>.provenance.json`` bundles straight out of DIR.

The kit then runs four steps with the installed code:

1. Install the published wheel into a fresh virtual environment (sharing
   this interpreter's ``cryptography`` site directory when available, so no
   network is needed; ``pip install cryptography`` only when it is not) and
   the published npm tarball into a prefix with offline ``npm install``.
2. For every artifact with a bundle, run ``verify-chain --json`` against the
   artifact with the installed Python CLI, the installed TypeScript CLI and
   the Rust CLI when one is present (``--rust-cli`` or
   ``$CARGO_HOME/bin/hornet-cpl``); a missing Rust CLI is a SKIP.
3. Run the README quickstart blocks (the fenced blocks preceded by a
   ``<!-- readme-test: run -->`` or ``<!-- readme-test: chain-cli -->``
   marker) in an empty directory with the installed hornet-cpl on PATH,
   unless ``--skip-quickstart``.
4. Write a Markdown transcript, the default name ``VERIFICATION-<version>.md``
   in the current directory, recording the artifact digests, where each CLI
   came from and every check.

Keys come only from ``--keys`` (default ``provenance/keys.json`` of this
repository checkout, the public keys pinned at the release tag); they are
never taken from a bundle and never printed.

Output lines on stdout, one per check, in order:

    PASS|FAIL|SKIP <what>[: <detail>]
    PASS|FAIL: transcript written to <out>

Exit status: 0 when every check passed, 1 when any check failed (the
transcript is still written), 2 for a usage error (no source given, a source
that does not exist, the key file missing, a digest mismatch or a download
failure).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import venv
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
PACKAGE = "hornet-cpl"
GITHUB_REPO = "bsenff-unicornsecurity/hornet-provenance"
ARTIFACT_SUFFIXES = (".whl", ".tar.gz", ".tgz")
BUNDLE_SUFFIX = ".provenance.json"
MARKER = re.compile(r"^<!-- readme-test: ([a-z-]+) -->$")


class UsageError(Exception):
    """A usage, input or download error; main() prints it and exits 2."""


@dataclass
class Check:
    """One line of the transcript's check list."""

    status: str
    what: str
    detail: str = ""

    def line(self) -> str:
        return f"{self.status} {self.what}" + (
            f": {self.detail}" if self.detail else ""
        )


@dataclass
class Run:
    """One verify-chain run of one CLI against one artifact."""

    artifact: str
    cli: str
    exit_status: int | None
    result: str


@dataclass
class Kit:
    """The verification kit: artifacts, installed CLIs, runs and checks."""

    version: str
    source: str
    keys: Path
    artifacts: dict[str, str] = field(default_factory=dict)
    clis: dict[str, str] = field(default_factory=dict)
    runs: list[Run] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)

    def add(self, status: str, what: str, detail: str = "") -> None:
        self.checks.append(Check(status, what, detail))
        print(Check(status, what, detail).line(), flush=True)

    @property
    def failed(self) -> bool:
        return any(check.status == "FAIL" for check in self.checks)


def pypi_files(document: dict[str, Any]) -> list[tuple[str, str, str]]:
    """The wheel/sdist downloads of a PyPI JSON document, in URL order.

    Each entry is ``(filename, url, sha256)`` of the ``urls`` list whose
    packagetype is ``bdist_wheel`` or ``sdist``. Raises UsageError when the
    document holds none.
    """
    files: list[tuple[str, str, str]] = []
    for entry in document.get("urls", []):
        if entry.get("packagetype") in ("bdist_wheel", "sdist"):
            digests = entry.get("digests") or {}
            files.append((entry["filename"], entry["url"], digests.get("sha256", "")))
    if not files:
        raise UsageError("no wheel or sdist in the PyPI document")
    return files


def python_release_version(version: str) -> str:
    """Translate a release tag's SemVer (without the leading v) to canonical PEP 440."""
    number = r"(?:0|[1-9][0-9]*)"
    pattern = rf"({number}\.{number}\.{number})(?:-(alpha|beta|rc)\.({number}))?"
    match = re.fullmatch(pattern, version)
    if match is None:
        raise ValueError(
            f"expected a release version such as 0.3.0 or 0.3.0-alpha.1, got {version!r}"
        )
    base, phase, serial = match.groups()
    if phase is None:
        return base
    return base + {"alpha": "a", "beta": "b", "rc": "rc"}[phase] + serial


def download(version: str, into: Path, github_repo: str) -> None:
    """Fetch the published artifacts for a release identified by its tag version."""
    try:
        python_version = python_release_version(version)
    except ValueError as exc:
        raise UsageError(str(exc)) from None
    try:
        url = f"https://pypi.org/pypi/{PACKAGE}/{python_version}/json"
        with urllib.request.urlopen(url) as response:
            document = json.loads(response.read())
    except (urllib.error.URLError, ValueError, KeyError) as exc:
        raise UsageError(
            f"cannot read the PyPI document for {version}: {exc}"
        ) from None
    for filename, url, digest in pypi_files(document):
        try:
            with urllib.request.urlopen(url) as response:
                data = response.read()
        except (urllib.error.URLError, OSError) as exc:
            raise UsageError(f"cannot download {filename}: {exc}") from None
        if digest and hashlib.sha256(data).hexdigest() != digest:
            raise UsageError(f"digest mismatch for {filename}")
        (into / filename).write_bytes(data)
    for command in (
        ["npm", "pack", f"{PACKAGE}@{version}", "--pack-destination", str(into)],
        [
            "gh",
            "release",
            "download",
            f"v{version}",
            "--repo",
            github_repo,
            "--dir",
            str(into),
            "--pattern",
            "*.provenance.json",
            "--pattern",
            "hornet-verification-worker-*.zip",
            "--pattern",
            "hornet-cpl-vendor-*.zip",
        ],
    ):
        proc = subprocess.run(command, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            tail = (proc.stderr or proc.stdout).strip().splitlines()[-3:]
            raise UsageError(
                f"{' '.join(command[:2])} failed: {' | '.join(tail) or 'no output'}"
            )


def _spec_origin(name: str) -> str | None:
    """The site directory holding *name* in this interpreter, if it has one."""
    spec = importlib.util.find_spec(name)
    if spec is not None and spec.origin is not None:
        return str(Path(spec.origin).resolve().parents[1])
    return None


def find_artifacts(directory: Path) -> list[Path]:
    """The artifact files in *directory*, sorted by name."""
    found = [
        path
        for path in directory.iterdir()
        if path.is_file()
        and (
            path.name.endswith(ARTIFACT_SUFFIXES)
            or (
                path.name.startswith(
                    ("hornet-verification-worker-", "hornet-cpl-vendor-")
                )
                and path.suffix == ".zip"
            )
        )
        and BUNDLE_SUFFIX not in path.name
    ]
    return sorted(found, key=lambda path: path.name)


def version_of(artifacts: list[Path]) -> str:
    """The version of the hornet-cpl wheel in *artifacts*."""
    for path in artifacts:
        match = re.match(r"hornet_cpl-([^-]+)-", path.name)
        if match and path.name.endswith(".whl"):
            return match.group(1)
    raise UsageError("no hornet_cpl wheel in the directory")


def install_python(wheel: Path, work: Path) -> Path:
    """Install *wheel* into a fresh venv under *work* and return its CLI."""
    venv_dir = work / "venv"
    if not venv_dir.exists():
        venv.EnvBuilder(with_pip=True).create(venv_dir)
    script_dir = "Scripts" if os.name == "nt" else "bin"
    python = venv_dir / script_dir / ("python.exe" if os.name == "nt" else "python")
    purelib = subprocess.run(
        [
            str(python),
            "-I",
            "-c",
            "import sysconfig; print(sysconfig.get_paths()['purelib'])",
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    site = Path(purelib).resolve()
    if not site.is_relative_to(venv_dir.resolve()):
        raise RuntimeError("the wheel install site directory is outside the venv")
    host_paths = None
    host_site = site / "_hcpl_verify_host.pth"
    # A previous run may have exposed a copy of the same package to pip.
    host_site.unlink(missing_ok=True)
    if importlib.util.find_spec("cryptography") is not None:
        host_paths = sorted(
            origin
            for name in ("cryptography", "cffi")
            if (origin := _spec_origin(name)) is not None
        )
    else:
        subprocess.run(
            [str(python), "-m", "pip", "install", "-q", "cryptography"],
            check=True,
        )
    proc = subprocess.run(
        [
            str(python),
            "-I",
            "-m",
            "pip",
            "--isolated",
            "install",
            "-q",
            "--no-deps",
            "--no-index",
            "--force-reinstall",
            str(wheel),
        ],
        env={**os.environ, "PIP_CONFIG_FILE": os.devnull},
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"pip install of the wheel failed: {proc.stderr.strip().splitlines()[-1:]}"
        )
    if host_paths is not None:
        # The host's offline dependencies are visible only after pip installs
        # the exact wheel. The host may already have that package version.
        host_site.write_text("\n".join(host_paths) + "\n", encoding="utf-8")
    where = subprocess.run(
        [str(python), "-I", "-c", "import hornet_cpl; print(hornet_cpl.__file__)"],
        capture_output=True,
        text=True,
        check=False,
    )
    if where.returncode != 0:
        raise RuntimeError("the installed wheel does not import")
    if not Path(where.stdout.strip()).resolve().is_relative_to(venv_dir.resolve()):
        raise RuntimeError("hornet_cpl does not load from the venv")
    cli = venv_dir / script_dir / "hornet-cpl"
    if not cli.exists():
        raise RuntimeError("the wheel installed no hornet-cpl CLI")
    return cli


def install_npm(tarball: Path, work: Path) -> Path:
    """Install *tarball* into an npm prefix under *work* and return its CLI."""
    prefix = work / "npm"
    prefix.mkdir(parents=True)
    (prefix / "package.json").write_text(
        json.dumps({"name": "hcpl-verify-kit", "private": True}) + "\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            "npm",
            "install",
            "--no-audit",
            "--no-fund",
            "--ignore-scripts",
            "--offline",
            str(tarball),
        ],
        cwd=prefix,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"npm install of the tarball failed: {proc.stderr.strip().splitlines()[-1:]}"
        )
    cli = prefix / "node_modules" / ".bin" / "hornet-cpl"
    if not cli.exists():
        raise RuntimeError("the tarball installed no hornet-cpl CLI")
    return cli


def rust_cli(option: str | None) -> Path | None:
    """The Rust hornet-cpl CLI: --rust-cli, else $CARGO_HOME/bin/hornet-cpl."""
    if option:
        path = Path(option)
        return path if path.is_file() else None
    cargo = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")))
    candidate = cargo / "bin" / "hornet-cpl"
    return candidate if candidate.is_file() else None


def _stderr_tail(stderr: str, limit: int = 300) -> str:
    text = " ".join(
        line.strip() for line in (stderr or "").strip().splitlines() if line.strip()
    )
    return text[-limit:] if len(text) > limit else text


def verify_chain(
    kit: Kit, cli: str, program: Path, artifact: Path, bundle: Path
) -> None:
    """Run ``verify-chain --json`` with *program* and record the Run and Check."""
    proc = subprocess.run(
        [
            str(program),
            "verify-chain",
            "--bundle",
            str(bundle),
            "--keys",
            str(kit.keys),
            "--artifact",
            str(artifact),
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    result = "valid"
    if proc.returncode != 0:
        result = "invalid"
        try:
            error_code = json.loads(proc.stdout).get("error_code")
        except ValueError:
            error_code = None
        result = error_code if error_code else _stderr_tail(proc.stderr) or "invalid"
    kit.runs.append(Run(artifact.name, cli, proc.returncode, result))
    if proc.returncode == 0:
        kit.add("PASS", f"verify-chain {cli} {artifact.name}")
    else:
        kit.add("FAIL", f"verify-chain {cli} {artifact.name}", result)


def readme_blocks(readme: Path) -> list[tuple[str, str]]:
    """The (lang, code) blocks of *readme* marked for the kit, in order."""
    lines = readme.read_text(encoding="utf-8").split("\n")
    blocks: list[tuple[str, str]] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.startswith("```"):
            lang = line[3:].strip()
            start = index
            index += 1
            body: list[str] = []
            while index < len(lines) and lines[index] != "```":
                body.append(lines[index])
                index += 1
            marker = MARKER.match(lines[start - 1]) if start > 0 else None
            kind = marker.group(1) if marker else None
            if kind in ("run", "chain-cli") and lang in (
                "bash",
                "sh",
                "shell",
                "python",
            ):
                blocks.append((lang, "\n".join(body) + "\n"))
        index += 1
    return blocks


def quickstart(kit: Kit, program: Path, readme: Path, work: Path) -> None:
    """Run the README quickstart blocks with the installed hornet-cpl."""
    blocks = readme_blocks(readme)
    if not blocks:
        kit.add("FAIL", "quickstart", "no quickstart blocks in the README")
        return
    directory = work / "quickstart"
    directory.mkdir(parents=True, exist_ok=True)
    env = {
        k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "VIRTUAL_ENV")
    }
    env["PATH"] = str(program.parent) + os.pathsep + env.get("PATH", "")
    python = program.parent / ("python.exe" if os.name == "nt" else "python")
    count = 0
    for number, (lang, code) in enumerate(blocks, start=1):
        if lang == "python":
            script = directory.parent / f"quickstart_block_{number}.py"
            script.write_text(code, encoding="utf-8")
            argv = [str(python), str(script)]
        else:
            argv = ["bash", "-euo", "pipefail", "-c", code]
        proc = subprocess.run(
            argv,
            cwd=directory,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        if proc.returncode != 0:
            kit.add(
                "FAIL",
                "quickstart",
                f"block {number} ({lang}) exited {proc.returncode}: {_stderr_tail(proc.stderr)}",
            )
            return
        count += 1
    kit.add(
        "PASS", "quickstart", f"{count} README blocks with the installed hornet-cpl"
    )


def verify(
    args: argparse.Namespace, directory: Path, work: Path, source: str, version: str
) -> Kit:
    """Run the four kit steps over the artifacts in *directory*."""
    keys = Path(args.keys)
    if not keys.is_file():
        raise UsageError(f"key file not found: {keys}")
    kit = Kit(version=version, source=source, keys=keys)
    artifacts = find_artifacts(directory)
    has_bundle: dict[str, bool] = {}
    for artifact in artifacts:
        kit.artifacts[artifact.name] = hashlib.sha256(artifact.read_bytes()).hexdigest()
        has_bundle[artifact.name] = (
            artifact.parent / f"{artifact.name}{BUNDLE_SUFFIX}"
        ).is_file()
        if not has_bundle[artifact.name]:
            kit.add(
                "FAIL",
                f"bundle {artifact.name}",
                f"missing {artifact.name}{BUNDLE_SUFFIX}",
            )
    clis: dict[str, Path] = {}
    wheels = [artifact for artifact in artifacts if artifact.name.endswith(".whl")]
    if len(wheels) == 1:
        try:
            cli = install_python(wheels[0], work / "python")
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            kit.add("FAIL", "install python", str(exc))
        else:
            clis["python"] = cli
            kit.clis["python"] = f"`{wheels[0].name}`"
            kit.add("PASS", "install python")
    else:
        kit.add(
            "FAIL", "install python", f"expected exactly one wheel, found {len(wheels)}"
        )
    tarballs = [artifact for artifact in artifacts if artifact.name.endswith(".tgz")]
    if len(tarballs) == 1:
        try:
            cli = install_npm(tarballs[0], work / "typescript")
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            kit.add("FAIL", "install typescript", str(exc))
        else:
            clis["typescript"] = cli
            kit.clis["typescript"] = f"`{tarballs[0].name}`"
            kit.add("PASS", "install typescript")
    else:
        kit.add(
            "FAIL",
            "install typescript",
            f"expected exactly one tarball, found {len(tarballs)}",
        )
    rust = rust_cli(args.rust_cli)
    if rust is None:
        kit.add("SKIP", "rust", "no Rust hornet-cpl (cargo install) found")
    else:
        clis["rust"] = rust
        kit.clis["rust"] = f"`{rust}`"
    for cli_name in ("python", "typescript", "rust"):
        if cli_name not in clis:
            continue
        for artifact in artifacts:
            if has_bundle[artifact.name]:
                verify_chain(
                    kit,
                    cli_name,
                    clis[cli_name],
                    artifact,
                    artifact.parent / f"{artifact.name}{BUNDLE_SUFFIX}",
                )
    if args.skip_quickstart:
        kit.add("SKIP", "quickstart", "skipped with --skip-quickstart")
    elif "python" not in clis:
        kit.add("FAIL", "quickstart", "the Python CLI did not install")
    else:
        quickstart(kit, clis["python"], Path(args.readme), work)
    return kit


def transcript(kit: Kit) -> str:
    """The Markdown transcript of *kit*."""
    lines: list[str] = []
    lines.append(f"# Verification of {PACKAGE} {kit.version}")
    lines.append("")
    lines.append(
        f"- Date (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}"
    )
    lines.append(f"- Source: {kit.source}")
    key_digest = hashlib.sha256(kit.keys.read_bytes()).hexdigest()
    lines.append(f"- Keys: `{kit.keys.name}` (sha256 `{key_digest}`)")
    lines.append(f"- Result: **{'FAIL' if kit.failed else 'PASS'}**")
    lines.append("")
    lines.append("## Artifacts")
    lines.append("")
    lines.append("| Artifact | SHA-256 |")
    lines.append("|---|---|")
    for name, digest in kit.artifacts.items():
        lines.append(f"| `{name}` | `{digest}` |")
    lines.append("")
    lines.append("## Command-line tools")
    lines.append("")
    lines.append("| CLI | Installed from |")
    lines.append("|---|---|")
    for cli_name, origin in kit.clis.items():
        lines.append(f"| {cli_name} | `{origin}` |")
    lines.append("")
    lines.append("## verify-chain")
    lines.append("")
    lines.append("| Artifact | CLI | Exit status | Result |")
    lines.append("|---|---|---|---|")
    for run in kit.runs:
        lines.append(
            f"| `{run.artifact}` | {run.cli} | {run.exit_status} | {run.result} |"
        )
    lines.append("")
    lines.append("## Checks")
    lines.append("")
    for check in kit.checks:
        lines.append(f"- {check.line()}")
    lines.append("")
    return "\n".join(lines)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--from-registries", metavar="VERSION", dest="from_registries")
    source.add_argument("--from-dir", metavar="DIR", dest="from_dir")
    parser.add_argument("--keys", default=str(REPO / "provenance" / "keys.json"))
    parser.add_argument("--readme", default=str(REPO / "README.md"))
    parser.add_argument("--out")
    parser.add_argument("--rust-cli", dest="rust_cli", default=None)
    parser.add_argument("--github-repo", default=GITHUB_REPO, dest="github_repo")
    parser.add_argument(
        "--skip-quickstart", action="store_true", dest="skip_quickstart"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the kit and write the transcript; the exit status as documented."""
    args = _parser().parse_args(argv)
    try:
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            if args.from_dir is not None:
                directory = Path(args.from_dir)
                if not directory.is_dir():
                    raise UsageError(f"not a directory: {args.from_dir}")
                source = f"directory `{directory.name}`"
            else:
                directory = work / "downloads"
                directory.mkdir()
                download(args.from_registries, directory, args.github_repo)
                source = f"PyPI, npm and the GitHub release v{args.from_registries}"
            kit = verify(
                args, directory, work, source, version_of(find_artifacts(directory))
            )
    except UsageError as exc:
        print(f"verify_published: error: {exc}", file=sys.stderr)
        return 2
    out = args.out if args.out is not None else f"VERIFICATION-{kit.version}.md"
    Path(out).write_text(transcript(kit), encoding="utf-8")
    print(f"{'FAIL' if kit.failed else 'PASS'}: transcript written to {out}")
    return 1 if kit.failed else 0


if __name__ == "__main__":
    sys.exit(main())
