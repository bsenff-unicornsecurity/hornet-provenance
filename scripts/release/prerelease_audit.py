#!/usr/bin/env python3
"""Pre-release audit: clone the committed HEAD and run the release checklist there.

Usage:
    python scripts/release/prerelease_audit.py [options]

By default the script clones the repository's committed HEAD into a temporary
directory (a clean clone, so uncommitted and untracked files never count) and
runs the checks in that clone. With --in-place it audits the working tree as
is. --keep keeps the clone and prints where it lives.

Options:
    --only NAMES   run only these checks (comma separated)
    --skip NAMES   skip these checks (comma separated)
    --repo PATH    repository to audit (default: this repository)
    --in-place     audit the working tree instead of a clean clone of HEAD
    --keep         keep the temporary clone and print its path
    --list         print the check names, one per line, and exit

Checks (run in this order):
    guard          the internal-name scrub guard: grep -rEn -f
                   .github/internal-names.regex with the CI guard job's
                   exclusions; any hit fails
    links          every relative Markdown link in git-tracked *.md files
                   (outside planning/): a missing plain filename is a broken
                   link, and an anchor into a .md file must match a heading
                   slug
    vectors-python the Python conformance vector suite
                   (tests/python/test_vectors.py) under pytest
    provenance     verify every provenance/records/*.json record and
                   provenance/bundles/*.provenance.json bundle against
                   provenance/keys.json (skips while none exist)
    wheel          build the Python wheel, check it with
                   scripts/check_wheel.py, install it in a fresh virtual
                   environment and run the top-level README.md quickstart
                   blocks against the installed package
    npm            build the TypeScript SDK and run `npm run test:pack`
                   (the pack smoke test installs the tarball in a temp
                   project and runs the TS quickstart)
    vectors-ts     the TypeScript conformance vector suite (jest vector)
    interop        the cross-language chain interop and emit parity runners
                   (tests/interop/run_interop.py, run_emit_interop.py)
    demos          the multi-agent pipeline demo and the tamper campaign,
                   plus a check that demos/tamper/RESULTS.md is current

Each check prints one line: "<PASS|FAIL|SKIP>  <name>  <detail>".

Exit status: 0 when nothing failed, 1 when any check failed, 2 on usage or
clone errors.

Network: guard, links, vectors-python, provenance and demos need no network.
wheel needs none when setuptools >= 77 is installed (it then builds with
--no-isolation and installs the wheel with --no-index). npm, vectors-ts and
interop run `npm ci`, which may download packages.

The interpreter that runs this script runs the Python checks: the clone's
src/python is put on PYTHONPATH, so that interpreter needs pytest and
cryptography (the sign extra).

Standard library only.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import venv
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

CHECKS: tuple[str, ...] = (
    "guard",
    "links",
    "vectors-python",
    "provenance",
    "wheel",
    "npm",
    "vectors-ts",
    "interop",
    "demos",
)

GUARD_EXCLUDES: tuple[str, ...] = (
    "--exclude=internal-names.regex",
    "--exclude=BRIEF.md",
    "--exclude=opencode.json",
    "--exclude-dir=.git",
    "--exclude-dir=node_modules",
    "--exclude-dir=planning",
    "--exclude-dir=provenance",
)


@dataclass(frozen=True)
class Result:
    """One audit check's outcome."""

    name: str
    status: str  # "PASS", "FAIL" or "SKIP"
    detail: str = ""


def select_checks(only: str | None = None, skip: str | None = None) -> list[str]:
    """Return the checks to run, in CHECKS order, honouring *only* and *skip*."""
    known = set(CHECKS)

    def parse(value: str | None) -> list[str]:
        items: list[str] = []
        for item in value.split(",") if value else []:
            item = item.strip()
            if item:
                items.append(item)
        return items

    only_names = parse(only)
    skip_names = parse(skip)
    unknown = sorted((set(only_names) | set(skip_names)) - known)
    if unknown:
        raise ValueError(f"unknown check(s): {', '.join(unknown)}")
    if only_names:
        names = only_names
    else:
        names = list(CHECKS)
    for name in skip_names:
        if name in names:
            names.remove(name)
    return [name for name in CHECKS if name in names]


def _run(
    args: Sequence[str], cwd: Path, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    """Run *args* in *cwd* and capture the output (never raises)."""
    return subprocess.run(list(args), cwd=str(cwd), env=env, capture_output=True, text=True)


def _tail(proc: subprocess.CompletedProcess[str], lines: int = 8) -> str:
    """Join the last *lines* lines of stdout+stderr with ' | '."""
    parts = [line for line in (proc.stdout + proc.stderr).splitlines() if line.strip()]
    return " | ".join(parts[-lines:])


def _py_env(root: Path) -> dict[str, str]:
    """os.environ with *root*/src/python prepended to PYTHONPATH."""
    env = dict(os.environ)
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(root / "src" / "python") + (os.pathsep + existing if existing else "")
    return env


def check_guard(root: Path) -> Result:
    """Run the internal-name scrub guard (the CI guard job's grep)."""
    name = "guard"
    pattern = root / ".github" / "internal-names.regex"
    if not pattern.is_file():
        return Result(name, "FAIL", "missing .github/internal-names.regex")
    proc = _run(["grep", "-rEn", "-f", str(pattern), *GUARD_EXCLUDES, "."], cwd=root)
    if proc.returncode == 1:
        return Result(name, "PASS", "0 hits")
    if proc.returncode > 1:
        return Result(name, "FAIL", f"grep failed: {_tail(proc, 4)}")
    hits = [line for line in proc.stdout.splitlines() if line.strip()]
    rel = [h[2:] if h.startswith("./") else h for h in hits[:20]]
    return Result(name, "FAIL", f"{len(hits)} hit(s): " + "; ".join(rel))


FENCE = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)
LINK = re.compile(r"\]\(([^)#\s]*)(#[^)\s]*)?\)")
HEADING = re.compile(r"^#{1,6} (.*)$")
SCHEME = re.compile(r"[a-z][a-z0-9+.-]*:")


def _slugs(text: str) -> list[str]:
    """Heading slugs of *text* (fenced code blocks removed)."""
    body = FENCE.sub("", text)
    slugs = []
    for line in body.splitlines():
        match = HEADING.match(line)
        if match:
            text_ = match.group(1).strip().lower()
            slugs.append(re.sub(r"[^a-z0-9 _-]", "", text_).replace(" ", "-"))
    return slugs


def check_links(root: Path) -> Result:
    """Check every relative Markdown link in git-tracked *.md files."""
    name = "links"
    proc = _run(["git", "ls-files", "*.md"], cwd=root)
    if proc.returncode != 0:
        return Result(name, "FAIL", f"git ls-files failed: {_tail(proc, 4)}")
    files = [
        Path(line)
        for line in proc.stdout.splitlines()
        if line and not line.startswith("planning/") and "node_modules" not in line
    ]
    files = [f for f in files if (root / f).is_file()]
    problems: list[str] = []
    count = 0
    for rel in files:
        path = root / rel
        text = path.read_text(encoding="utf-8", errors="replace")
        body = FENCE.sub("", text)
        for target, anchor in LINK.findall(body):
            if SCHEME.match(target):
                continue
            count += 1
            if anchor and not target:
                dest = path
            else:
                dest = (path.parent / target).resolve()
            if not dest.exists():
                problems.append(f"{rel.as_posix()}: missing {target}")
                continue
            if anchor and dest.suffix == ".md" and dest.is_file():
                anchor_name = anchor[1:]
                dest_text = dest.read_text(encoding="utf-8", errors="replace")
                if anchor_name not in _slugs(dest_text):
                    problems.append(f"{rel.as_posix()}: no anchor {target}#{anchor_name}")
    if problems:
        return Result(name, "FAIL", f"{len(problems)} broken: " + "; ".join(problems[:20]))
    return Result(name, "PASS", f"{count} relative links in {len(files)} files")


def check_vectors_python(root: Path) -> Result:
    """Run the Python conformance vector suite under pytest."""
    name = "vectors-python"
    file = root / "tests" / "python" / "test_vectors.py"
    if not file.is_file():
        return Result(name, "SKIP", "tests/python/test_vectors.py is missing")
    proc = _run(
        [sys.executable, "-m", "pytest", str(file), "-q", "-p", "no:cacheprovider"],
        cwd=root,
        env=_py_env(root),
    )
    if proc.returncode == 0:
        return Result(name, "PASS", _tail(proc))
    return Result(name, "FAIL", _tail(proc))


def check_provenance(root: Path) -> Result:
    """Verify provenance records and bundles against provenance/keys.json."""
    name = "provenance"
    keys = root / "provenance" / "keys.json"
    records = sorted((root / "provenance" / "records").glob("*.json"))
    bundles = sorted((root / "provenance" / "bundles").glob("*.provenance.json"))
    if not records and not bundles:
        return Result(name, "SKIP", "no records or bundles under provenance/")
    if not keys.is_file():
        return Result(name, "FAIL", "records or bundles present but no provenance/keys.json")
    env = _py_env(root)
    bad: list[str] = []
    for record in records:
        proc = _run(
            [
                sys.executable,
                "-m",
                "hornet_cpl.cli",
                "verify",
                str(record),
                "--keys",
                str(keys),
                "--require-signature",
            ],
            cwd=root,
            env=env,
        )
        if proc.returncode != 0:
            bad.append(f"{record.name}: {_tail(proc, 3)}")
    for bundle in bundles:
        proc = _run(
            [
                sys.executable,
                "-m",
                "hornet_cpl.cli",
                "verify-chain",
                "--bundle",
                str(bundle),
                "--keys",
                str(keys),
            ],
            cwd=root,
            env=env,
        )
        if proc.returncode != 0:
            bad.append(f"{bundle.name}: {_tail(proc, 3)}")
    if bad:
        return Result(name, "FAIL", "; ".join(bad))
    return Result(name, "PASS", f"{len(records)} records, {len(bundles)} bundles")


def _offline_build_possible() -> bool:
    """True when this interpreter has setuptools >= 77 (offline --no-isolation)."""
    try:
        version = importlib.metadata.version("setuptools")
    except importlib.metadata.PackageNotFoundError:
        return False
    major = version.split(".")[0]
    return major.isdigit() and int(major) >= 77


def _readme_blocks(text: str) -> list[tuple[str, str]]:
    """The README fenced blocks marked 'run' or 'chain-cli', in order."""
    marker = re.compile(r"^<!-- readme-test: (run|chain-cli) -->$")
    lines = text.split("\n")
    blocks: list[tuple[str, str]] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            match = marker.match(lines[i - 1]) if i > 0 else None
            if match:
                lang = line[3:].strip()
                body: list[str] = []
                i += 1
                while i < len(lines) and lines[i] != "```":
                    body.append(lines[i])
                    i += 1
                blocks.append((lang, "\n".join(body) + "\n"))
        i += 1
    return blocks


def check_wheel(root: Path) -> Result:
    """Build the wheel, check it, install it in a clean venv, run the README."""
    name = "wheel"
    if importlib.util.find_spec("build") is None:
        return Result(name, "FAIL", "build is not installed for this interpreter")
    with tempfile.TemporaryDirectory(prefix="hcpl-wheel-") as tmp:
        tmp_path = Path(tmp)
        dist = tmp_path / "dist"
        build_args = [
            sys.executable,
            "-m",
            "build",
            "--wheel",
            "--outdir",
            str(dist),
        ]
        if _offline_build_possible():
            build_args.append("--no-isolation")
        proc = _run(build_args, cwd=root / "src" / "python", env=_py_env(root))
        if proc.returncode != 0:
            return Result(name, "FAIL", f"python -m build failed: {_tail(proc)}")
        wheels = list(dist.glob("*.whl"))
        if len(wheels) != 1:
            return Result(name, "FAIL", f"expected exactly one wheel, found {len(wheels)}")
        wheel = wheels[0]
        proc = _run(
            [sys.executable, str(root / "scripts" / "check_wheel.py"), str(wheel)], cwd=root
        )
        if proc.returncode != 0:
            return Result(name, "FAIL", f"check_wheel.py: {_tail(proc, 4)}")
        envdir = tmp_path / "venv"
        venv.create(str(envdir), with_pip=True)
        venv_python = envdir / "bin" / "python"
        proc = _run(
            [
                str(venv_python),
                "-c",
                "import sysconfig; print(sysconfig.get_paths()['purelib'])",
            ],
            cwd=root,
        )
        purelib = Path(proc.stdout.strip().splitlines()[-1])
        pth_lines: list[str] = []
        for module in ("cryptography", "cffi"):
            spec = importlib.util.find_spec(module)
            if spec is not None and spec.origin:
                pth_lines.append(str(Path(spec.origin).resolve().parents[1]))
        (purelib / "_hcpl_audit_host.pth").write_text("\n".join(sorted(set(pth_lines))) + "\n")
        proc = _run(
            [
                str(venv_python),
                "-m",
                "pip",
                "install",
                "--no-deps",
                "--no-index",
                str(wheel),
            ],
            cwd=root,
        )
        if proc.returncode != 0:
            return Result(name, "FAIL", f"pip install of the wheel failed: {_tail(proc, 4)}")
        readme = (root / "README.md").read_text(encoding="utf-8")
        blocks = _readme_blocks(readme)
        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "VIRTUAL_ENV")}
        env["PATH"] = str(envdir / "bin") + os.pathsep + env.get("PATH", "")
        with tempfile.TemporaryDirectory(prefix="hcpl-readme-") as work:
            for i, (lang, code) in enumerate(blocks, start=1):
                if lang in ("python", "python3"):
                    proc = _run([str(venv_python), "-c", code], cwd=Path(work), env=env)
                else:
                    proc = _run(["bash", "-euo", "pipefail", "-c", code], cwd=Path(work), env=env)
                if proc.returncode != 0:
                    return Result(name, "FAIL", f"README block {i} ({lang}): {_tail(proc)}")
    return Result(name, "PASS", f"{wheel.name}; {len(blocks)} README blocks ran")


_TS_BUILD_CACHE: dict[Path, str] = {}


def _ts_build(root: Path) -> str:
    """Build the TypeScript SDK once per root; return '' or the error."""
    if root in _TS_BUILD_CACHE:
        return _TS_BUILD_CACHE[root]
    ts_dir = root / "src" / "typescript"
    if shutil.which("npm") is None:
        error = "npm is not on PATH"
    else:
        error = ""
        proc = _run(["npm", "ci", "--no-audit", "--no-fund"], cwd=ts_dir)
        if proc.returncode != 0:
            error = f"npm ci failed: {_tail(proc)}"
        else:
            proc = _run(["npm", "run", "build"], cwd=ts_dir)
            if proc.returncode != 0:
                error = f"npm run build failed: {_tail(proc)}"
    _TS_BUILD_CACHE[root] = error
    return error


def check_npm(root: Path) -> Result:
    """Build the TS SDK and run the pack smoke test (npm run test:pack)."""
    name = "npm"
    error = _ts_build(root)
    if error:
        return Result(name, "FAIL", error)
    proc = _run(["npm", "run", "test:pack"], cwd=root / "src" / "typescript")
    if proc.returncode != 0:
        return Result(name, "FAIL", _tail(proc))
    return Result(name, "PASS", "tarball installs and loads")


def check_vectors_ts(root: Path) -> Result:
    """Run the TypeScript conformance vector suite (npx jest vector)."""
    name = "vectors-ts"
    if not list((root / "src" / "typescript" / "test").glob("*vector*.test.ts")):
        return Result(name, "SKIP", "no vector test file in src/typescript/test")
    error = _ts_build(root)
    if error:
        return Result(name, "FAIL", error)
    proc = _run(["npx", "jest", "vector"], cwd=root / "src" / "typescript")
    if proc.returncode != 0:
        return Result(name, "FAIL", _tail(proc))
    return Result(name, "PASS", _tail(proc, 3))


def check_interop(root: Path) -> Result:
    """Run the cross-language interop and emit parity runners."""
    name = "interop"
    error = _ts_build(root)
    if error:
        return Result(name, "FAIL", error)
    for script in ("run_interop.py", "run_emit_interop.py"):
        proc = _run(
            [sys.executable, str(root / "tests" / "interop" / script)],
            cwd=root,
            env=_py_env(root),
        )
        if proc.returncode != 0:
            return Result(name, "FAIL", f"{script}: {_tail(proc)}")
    return Result(name, "PASS", _tail(proc, 3))


def check_demos(root: Path) -> Result:
    """Run the multi-agent pipeline and the tamper campaign, then check RESULTS.md."""
    name = "demos"
    env = _py_env(root)
    with tempfile.TemporaryDirectory(prefix="hcpl-demos-") as tmp:
        proc = _run(
            [sys.executable, str(root / "demos" / "multi-agent" / "pipeline.py"), "--out", tmp],
            cwd=root,
            env=env,
        )
        if proc.returncode != 0:
            return Result(name, "FAIL", f"pipeline.py: {_tail(proc)}")
        proc = _run(
            [sys.executable, str(root / "demos" / "tamper" / "campaign.py")], cwd=root, env=env
        )
        if proc.returncode != 0:
            return Result(name, "FAIL", f"campaign.py: {_tail(proc)}")
        proc = _run(["git", "diff", "--exit-code", "--", "demos/tamper/RESULTS.md"], cwd=root)
    if proc.returncode != 0:
        return Result(name, "FAIL", "demos/tamper/RESULTS.md differs from the campaign output")
    return Result(name, "PASS", _tail(proc, 3) or "pipeline and campaign ran; RESULTS.md current")


RUNNERS: dict[str, Callable[[Path], Result]] = {
    "guard": check_guard,
    "links": check_links,
    "vectors-python": check_vectors_python,
    "provenance": check_provenance,
    "wheel": check_wheel,
    "npm": check_npm,
    "vectors-ts": check_vectors_ts,
    "interop": check_interop,
    "demos": check_demos,
}


def run_checks(root: Path, names: Sequence[str]) -> list[Result]:
    """Run the named checks on *root*, printing one line per check."""
    results: list[Result] = []
    for name in names:
        try:
            result = RUNNERS[name](root)
        except Exception as exc:  # a crashing check fails the audit, never aborts it
            result = Result(name, "FAIL", f"{type(exc).__name__}: {exc}")
        results.append(result)
        print(f"{result.status}  {result.name}  {result.detail}".rstrip(), flush=True)
    return results


def main(argv: Sequence[str] | None = None) -> int:
    """Audit a clean clone of the repository's HEAD (or the working tree)."""
    parser = argparse.ArgumentParser(
        description="Pre-release audit: clean clone of HEAD, named checks."
    )
    parser.add_argument("--only", help="run only these checks (comma separated)")
    parser.add_argument("--skip", help="skip these checks (comma separated)")
    parser.add_argument("--repo", type=Path, default=REPO, help="repository to audit")
    parser.add_argument("--in-place", action="store_true", help="audit the working tree")
    parser.add_argument("--keep", action="store_true", help="keep the temporary clone")
    parser.add_argument("--list", action="store_true", help="print the check names and exit")
    args = parser.parse_args(argv)
    if args.list:
        print("\n".join(CHECKS))
        return 0
    try:
        names = select_checks(args.only, args.skip)
    except ValueError as exc:
        print(f"prerelease_audit: {exc}; known: {', '.join(CHECKS)}", file=sys.stderr)
        return 2
    tmp: str | None = None
    root = args.repo
    if not args.in_place:
        tmp = tempfile.mkdtemp(prefix="hcpl-audit-")
        clone = Path(tmp) / "repo"
        proc = _run(
            ["git", "clone", "--quiet", str(args.repo.resolve()), str(clone)], cwd=Path.cwd()
        )
        if proc.returncode != 0:
            print(
                f"prerelease_audit: clone of {args.repo} failed: {_tail(proc, 4)}",
                file=sys.stderr,
            )
            shutil.rmtree(tmp, ignore_errors=True)
            return 2
        root = clone
        head = _run(["git", "rev-parse", "HEAD"], cwd=root).stdout.strip()
        print(f"audit of {head} (clean clone of {args.repo})")
    else:
        print(f"audit of {root} (in place)")
    try:
        results = run_checks(root, names)
    finally:
        if tmp is not None:
            if args.keep:
                print(f"kept the clone at {Path(tmp) / 'repo'}")
            else:
                shutil.rmtree(tmp, ignore_errors=True)
    passed = sum(r.status == "PASS" for r in results)
    failed = sum(r.status == "FAIL" for r in results)
    skipped = sum(r.status == "SKIP" for r in results)
    print(f"{passed} passed, {failed} failed, {skipped} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
