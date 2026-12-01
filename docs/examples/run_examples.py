"""
Run the docs/examples suite in both languages and check the output.

The runner executes every example in ``python/`` with the running
interpreter (its ``PYTHONPATH`` pointing at the Python SDK) and every
example in ``typescript/`` compiled with the SDK's TypeScript
(``tsc -p typescript``) and run with ``node`` (the compiled files resolve
``hornet-cpl`` through a symlinked ``node_modules`` entry in the build
directory). Unless ``--update`` is given, every output is compared
byte-for-byte with ``expected/<name>.txt``.

Usage (from the repository root):

    python docs/examples/run_examples.py             # check all eight runs
    python docs/examples/run_examples.py --python-only
    python docs/examples/run_examples.py --update    # regenerate expected/

Every passing run prints ``ok   <language>/<name>``; on success the runner
prints the summary line and exits 0. A mismatch prints
``FAIL <language>/<name>`` and the runner lists the failures and exits 1.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

#: The four examples, by file name (without the extension).
EXAMPLES: tuple[str, ...] = (
    "simple_generation",
    "multi_model_chain",
    "tool_augmented",
    "validation",
)

#: The directory this file lives in (``docs/examples``).
HERE: Path = Path(__file__).resolve().parent

#: The repository root (``docs/examples`` -> ``docs`` -> root).
REPO: Path = HERE.parents[1]

_EXPECTED_DIR: Path = HERE / "expected"
_PYTHON_DIR: Path = HERE / "python"
_TYPESCRIPT_DIR: Path = HERE / "typescript"
_PYTHON_SDK: Path = REPO / "src" / "python"
_SDK: Path = REPO / "src" / "typescript"


def _python_env() -> dict[str, str]:
    """The environment for the Python runs (the SDK on ``PYTHONPATH``)."""
    env = dict(os.environ)
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(_PYTHON_SDK) + os.pathsep + existing if existing else str(_PYTHON_SDK)
    return env


def _run(command: list[str], env: dict[str, str]) -> bytes:
    """Run *command* and return its stdout, or exit 1 with its output."""
    result = subprocess.run(command, env=env, capture_output=True, check=False)
    if result.returncode != 0:
        sys.stdout.buffer.write(result.stdout)
        sys.stderr.buffer.write(result.stderr)
        raise SystemExit(f"command failed ({result.returncode}): {' '.join(command)}")
    return result.stdout


def _run_python(name: str) -> bytes:
    """Run the Python edition of *name* and return its stdout."""
    script = _PYTHON_DIR / f"{name}.py"
    return _run([sys.executable, str(script)], _python_env())


def _typescript_setup() -> tuple[Path, dict[str, str]]:
    """Compile the TypeScript editions into a fresh build directory.

    Returns the build directory and the environment for the ``node`` runs.
    Exits 1 when the SDK is not built or ``tsc``/``node`` are unavailable.
    """
    dist_index = _SDK / "dist" / "index.js"
    if not dist_index.is_file():
        raise SystemExit(
            f"the TypeScript SDK is not built: {dist_index} is missing; "
            "run: npm --prefix src/typescript ci && npm --prefix src/typescript run build"
        )
    tsc = _SDK / "node_modules" / ".bin" / "tsc"
    if not tsc.is_file():
        raise SystemExit(f"tsc is missing: {tsc}; run: npm --prefix src/typescript ci")
    node = shutil.which("node")
    if node is None:
        raise SystemExit("node is not on the PATH; install Node.js to run the TypeScript examples")

    build_dir = Path(tempfile.mkdtemp(prefix="hornet-cpl-examples-"))
    try:
        _run([str(tsc), "-p", str(_TYPESCRIPT_DIR), "--outDir", str(build_dir)], dict(os.environ))
        node_modules = build_dir / "node_modules"
        node_modules.mkdir()
        link = node_modules / "hornet-cpl"
        link.symlink_to(_SDK, target_is_directory=True)
    except BaseException:
        shutil.rmtree(build_dir, ignore_errors=True)
        raise
    return build_dir, dict(os.environ)


def _run_typescript(name: str, build_dir: Path, env: dict[str, str]) -> bytes:
    """Run the compiled TypeScript edition of *name* and return its stdout."""
    node = shutil.which("node")
    assert node is not None  # checked by _typescript_setup
    return _run([node, str(build_dir / f"{name}.js")], env)


def _check(language: str, name: str, output: bytes, expected: Path) -> bool:
    """Compare *output* with *expected* and print the ok/FAIL line."""
    if output == expected.read_bytes():
        print(f"ok   {language}/{name}")
        return True
    print(f"FAIL {language}/{name}")
    return False


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--python-only",
        action="store_true",
        help="run and check only the Python editions",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="write expected/<name>.txt from the Python output and exit",
    )
    args = parser.parse_args()

    if args.update:
        _EXPECTED_DIR.mkdir(parents=True, exist_ok=True)
        for name in EXAMPLES:
            output = _run_python(name)
            (_EXPECTED_DIR / f"{name}.txt").write_bytes(output)
            print(f"updated expected/{name}.txt")
        return

    failures: list[str] = []
    runs = 0
    for name in EXAMPLES:
        output = _run_python(name)
        runs += 1
        if not _check("python", name, output, _EXPECTED_DIR / f"{name}.txt"):
            failures.append(f"python/{name}")

    if not args.python_only:
        build_dir, env = _typescript_setup()
        try:
            for name in EXAMPLES:
                output = _run_typescript(name, build_dir, env)
                runs += 1
                if not _check("typescript", name, output, _EXPECTED_DIR / f"{name}.txt"):
                    failures.append(f"typescript/{name}")
        finally:
            shutil.rmtree(build_dir, ignore_errors=True)

    if failures:
        print(f"examples: {len(failures)} of {runs} runs differ from docs/examples/expected:")
        for failure in failures:
            print(f"  FAIL {failure}")
        raise SystemExit(1)
    print(f"examples: {runs} runs, every output equals docs/examples/expected")


if __name__ == "__main__":
    main()
