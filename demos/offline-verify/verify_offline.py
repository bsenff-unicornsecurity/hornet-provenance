#!/usr/bin/env python3
"""
Offline-verify demo (claim K3 in docs/CLAIMS.md): the multi-agent demo's bundle
verifies with ``hornet-cpl verify-chain --bundle --keys --artifact`` in the
Python, TypeScript and Rust CLIs while networking is blocked, a one-bit change
to the artifact fails in all three, and the three reports are byte-identical.

How the network is blocked (three layers, the demo prints which were active):

1. ``unshare -rn`` — a new user and network namespace with no interfaces and no
   root; every CLI run is prefixed with ``["unshare", "-rn"]`` when the tool
   works. This is the only run-time layer for the Rust CLI.
2. In-process guards, always: ``guard/sitecustomize.py`` (guard/ first on
   PYTHONPATH) and ``guard/no_network.cjs`` (``node --require``), checked by a
   self-test before the demo runs.
3. Proxy variables, always: HTTP_PROXY, HTTPS_PROXY, ALL_PROXY and their
   lower-case forms point at ``http://127.0.0.1:9`` (nothing listens there);
   NO_PROXY and no_proxy are empty.

The Rust build (``cargo build --locked --bin hornet-cpl``) happens before the
network layers are relied upon, because a first build may download crates.
When cargo is not on PATH the Rust CLI is skipped with a printed notice unless
``HCPL_REQUIRE_RUST=1`` is set, which makes the skip an error.

Usage::

    python demos/offline-verify/verify_offline.py [--out DIR] [--sdk python,typescript,rust]

Exit status: 0 when every selected CLI verified the bundle, rejected the
tampered artifact and made no network attempt, 1 otherwise.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
GUARD_DIR = HERE / "guard"
NODE_GUARD = GUARD_DIR / "no_network.cjs"
PIPELINE = REPO_ROOT / "demos" / "multi-agent" / "pipeline.py"
SDK_DIR = REPO_ROOT / "src" / "python"
TS_DIR = REPO_ROOT / "src" / "typescript"
RUST_DIR = REPO_ROOT / "src" / "rust"
ARTIFACT = "approved-summary.txt"
MARK = "network access blocked"
SDKS = ("python", "typescript", "rust")
PROXY = "http://127.0.0.1:9"

# Entry points whose use would prove a network attempt (Rust has no in-process
# guard, so its source is scanned for these instead).
RUST_NET_PATTERNS = (
    "std::net",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "ToSocketAddrs",
    "reqwest",
    "hyper",
    "tokio",
)


class DemoError(Exception):
    """The demo failed: a check it makes on its own output did not pass."""


def base_env(net_log: Path) -> dict[str, str]:
    """The environment for every subprocess: dead proxies, the net log, no .pyc."""
    env = dict(os.environ)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env[name] = PROXY
        env[name.lower()] = PROXY
    env["NO_PROXY"] = ""
    env["no_proxy"] = ""
    env["HCPL_NET_LOG"] = str(net_log)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    net_log.write_text("", encoding="utf-8")
    return env


def _log_lines(path: Path) -> list[str]:
    if not path.is_file():
        return []
    return path.read_text(encoding="utf-8").splitlines()


def unshare_prefix() -> list[str]:
    """``["unshare", "-rn"]`` when the tool works, ``[]`` otherwise."""
    if shutil.which("unshare") is None:
        return []
    try:
        proc = subprocess.run(
            ["unshare", "-rn", "true"],
            env=dict(os.environ),
            capture_output=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    return ["unshare", "-rn"] if proc.returncode == 0 else []


def check_namespace(prefix: list[str]) -> str:
    """Connect to 192.0.2.1:9 inside the namespace; return the OSError reason."""
    code = (
        "import socket\n"
        "try:\n"
        "    socket.create_connection(('192.0.2.1', 9), timeout=3)\n"
        "    print('CONNECTED')\n"
        "except OSError as exc:\n"
        "    print(exc.strerror)\n"
    )
    proc = subprocess.run(
        prefix + [sys.executable, "-c", code],
        env=dict(os.environ),
        capture_output=True,
        check=False,
        timeout=30,
    )
    out = proc.stdout.decode("utf-8", "replace").strip()
    if proc.returncode != 0:
        raise DemoError(f"namespace self-check exited {proc.returncode}")
    if not out or out == "CONNECTED":
        raise DemoError("namespace self-check could not prove the connection is blocked")
    return out


def self_test(sdks: Sequence[str], out: Path) -> None:
    """Probe every guarded entry point; fail when one is not actually blocked."""
    if "python" in sdks:
        code = (
            "import socket\n"
            "import urllib.request\n"
            "probes = [\n"
            "    ('socket.socket', lambda: socket.socket()),\n"
            "    ('socket.create_connection', lambda: socket.create_connection(('127.0.0.1', 9))),\n"
            "    ('socket.getaddrinfo', lambda: socket.getaddrinfo('localhost', 9)),\n"
            "    ('socket.gethostbyname', lambda: socket.gethostbyname('localhost')),\n"
            "    ('urllib.request.urlopen', lambda: urllib.request.urlopen("
            "'http://127.0.0.1:9/', timeout=1)),\n"
            "    ('urllib.request.urlopen (localhost)', lambda: urllib.request.urlopen("
            "'http://localhost:9/', timeout=1)),\n"
            "]\n"
            "missed = []\n"
            "for name, probe in probes:\n"
            "    try:\n"
            "        probe()\n"
            "        missed.append(name)  # it succeeded, so it is not blocked\n"
            "    except Exception as exc:  # noqa: BLE001\n"
            f"        if {MARK!r} not in str(exc):\n"
            "            missed.append(name)\n"
            "print(' '.join(missed))\n"
        )
        log = out / "net-selftest-python.log"
        env = base_env(log)
        env["PYTHONPATH"] = str(GUARD_DIR)
        proc = subprocess.run(
            [sys.executable, "-c", code],
            env=env,
            capture_output=True,
            check=False,
            timeout=60,
        )
        missed = proc.stdout.decode("utf-8", "replace").strip()
        if proc.returncode != 0 or missed:
            raise DemoError(f"self-test: python entry points not blocked: {missed}")
    if "typescript" in sdks:
        js = (
            "const dns = require('node:dns');\n"
            "const http = require('node:http');\n"
            "const https = require('node:https');\n"
            "const net = require('node:net');\n"
            "const tls = require('node:tls');\n"
            "const dgram = require('node:dgram');\n"
            "const probes = [\n"
            "  ['dns.lookup', () => new Promise((r, j) => dns.lookup('localhost', 9, (e) => e ? j(e) : r(e)))],\n"
            "  ['dns.resolve', () => new Promise((r, j) => dns.resolve('localhost', (e) => e ? j(e) : r(e)))],\n"
            "  ['dns.promises.lookup', () => dns.promises.lookup('localhost')],\n"
            "  ['net.connect', () => net.connect(9, 'localhost')],\n"
            "  ['net.createConnection', () => net.createConnection(9, 'localhost')],\n"
            "  ['net.Socket.prototype.connect', () => new net.Socket().connect(9, '127.0.0.1')],\n"
            "  ['http.request', () => http.request('http://localhost:9/')],\n"
            "  ['http.get', () => http.get('http://localhost:9/')],\n"
            "  ['https.get', () => https.get('https://localhost:9/')],\n"
            "  ['tls.connect', () => tls.connect({ host: 'localhost', port: 9 })],\n"
            "  ['dgram.createSocket', () => dgram.createSocket('udp4')],\n"
            "  ['fetch', () => fetch('http://localhost:9/')],\n"
            "];\n"
            "(async () => {\n"
            "  const missed = [];\n"
            "  for (const [name, probe] of probes) {\n"
            "    try {\n"
            "      await probe();\n"
            "      missed.push(name);  // it succeeded, so it is not blocked\n"
            "    } catch (err) {\n"
            "      const msg = err && err.message ? String(err.message) : String(err);\n"
            f"      if (!msg.includes({MARK!r})) missed.push(name);\n"
            "    }\n"
            "  }\n"
            "  console.log(missed.join(' '));\n"
            "  process.exit(0);\n"
            "})();\n"
        )
        log = out / "net-selftest-node.log"
        env = base_env(log)
        proc = subprocess.run(
            ["node", "--require", str(NODE_GUARD), "-e", js],
            env=env,
            capture_output=True,
            check=False,
            timeout=60,
        )
        missed = proc.stdout.decode("utf-8", "replace").strip()
        if proc.returncode != 0 or missed:
            raise DemoError(f"self-test: node entry points not blocked: {missed}")


def rust_binary() -> Path | None:
    """The built Rust CLI, or None when cargo is not on PATH."""
    if shutil.which("cargo") is None:
        return None
    for path in (RUST_DIR / "Cargo.toml", *sorted(RUST_DIR.glob("src/**/*.rs"))):
        if path.is_file():
            for pattern in RUST_NET_PATTERNS:
                if pattern in path.read_text(encoding="utf-8"):
                    raise DemoError(f"rust source scan: {pattern!r} in {path}")
    target_dir = os.environ.get("CARGO_TARGET_DIR", "")
    out_dir = Path(target_dir) if target_dir else RUST_DIR / "target"
    proc = subprocess.run(
        ["cargo", "build", "--quiet", "--locked", "--bin", "hornet-cpl"],
        cwd=RUST_DIR,
        capture_output=True,
        check=False,
        timeout=900,
    )
    if proc.returncode != 0:
        raise DemoError("rust build failed:\n" + proc.stderr.decode("utf-8", "replace").strip())
    binary = out_dir / "debug" / "hornet-cpl"
    if not binary.is_file():
        raise DemoError(f"rust build wrote no binary at {binary}")
    return binary


def cli_command(sdk: str, rust: Path | None) -> list[str]:
    if sdk == "python":
        return [sys.executable, "-m", "hornet_cpl.cli"]
    if sdk == "typescript":
        return ["node", "--require", str(NODE_GUARD), str(TS_DIR / "bin" / "hornet-cpl.js")]
    if rust is None:
        raise DemoError("the rust CLI was not available")
    return [str(rust)]


def verify(
    sdk: str, command: list[str], prefix: list[str], out: Path, artifact: Path
) -> tuple[int, bytes, list[str], bytes]:
    """One verify-chain run (or two: the real and the tampered artifact)."""
    log = out / f"net-{sdk}-{artifact.name}.log"
    env = base_env(log)
    if sdk == "python":
        env["PYTHONPATH"] = str(GUARD_DIR) + os.pathsep + str(SDK_DIR)
    args = [
        "verify-chain",
        "--bundle",
        str(out / "bundle.json"),
        "--keys",
        str(out / "keys.json"),
        "--artifact",
        str(artifact),
    ]
    proc = subprocess.run(
        prefix + command + args,
        env=env,
        capture_output=True,
        check=False,
        timeout=300,
    )
    return proc.returncode, proc.stdout, _log_lines(log), proc.stderr


def _code_from(bad_stdout: bytes) -> str:
    match = re.search(rb'error_code: "([a-z_]+)"', bad_stdout)
    if match is None:
        raise DemoError(
            f"no error code in the rejected report:\n{bad_stdout.decode('utf-8', 'replace')}"
        )
    return match.group(1).decode("ascii")


def run(sdks: Sequence[str], out: Path) -> int:
    sdks = list(sdks)
    print("HORNET CPL offline-verify demo")
    proc = subprocess.run(
        [sys.executable, str(PIPELINE), "--stub", "--quiet", "--out", str(out)],
        capture_output=True,
        check=False,
        timeout=300,
    )
    if proc.returncode != 0:
        raise DemoError(
            "the multi-agent pipeline did not produce its bundle:\n"
            + proc.stderr.decode("utf-8", "replace").strip()
        )
    artifact = out / ARTIFACT
    tampered = out / (ARTIFACT + ".tampered.txt")
    blob = bytearray(artifact.read_bytes())
    blob[0] ^= 0x01
    tampered.write_bytes(bytes(blob))
    if "typescript" in sdks and (
        shutil.which("node") is None or not (TS_DIR / "dist" / "cli.js").is_file()
    ):
        raise DemoError(
            "build the TypeScript SDK first (cd src/typescript && npm ci && npm run build)"
        )
    rust = None
    if "rust" in sdks:
        rust = rust_binary()
        if rust is None:
            if os.environ.get("HCPL_REQUIRE_RUST") == "1":
                raise DemoError("rust: cargo not found and HCPL_REQUIRE_RUST=1")
            print("SKIP rust: cargo not found (set HCPL_REQUIRE_RUST=1 to make this an error)")
            sdks.remove("rust")
    self_test(sdks, out)
    prefix = unshare_prefix()
    if prefix:
        reason = check_namespace(prefix)
        print(f"  network: unshare -rn, no interfaces (connect to 192.0.2.1: {reason})")
    else:
        print("  network: unshare -rn unavailable here; in-process guards and proxies only")
    print(
        "  guards: guard/sitecustomize.py and guard/no_network.cjs (self-tested), proxies to 127.0.0.1:9"
    )
    if "rust" in sdks:
        print("  rust: no network entry points in src/rust (source scan clean)")
    reports: dict[str, tuple[bytes, bytes]] = {}
    for sdk in sdks:
        command = cli_command(sdk, rust)
        good = verify(sdk, command, prefix, out, artifact)
        bad = verify(sdk, command, prefix, out, tampered)
        for name, lines in (("good", good[2]), ("tampered", bad[2])):
            if lines:
                raise DemoError(f"{sdk}: the CLI tried to use the network ({name}: {lines})")
        if good[0] != 0 or b"valid: true" not in good[1]:
            raise DemoError(f"{sdk}: the bundle did not verify (exit {good[0]})")
        if bad[0] != 1 or b"valid: false" not in bad[1]:
            raise DemoError(f"{sdk}: the tampered artifact was not rejected (exit {bad[0]})")
        code = _code_from(bad[1])
        print(
            f"PASS {sdk}: bundle valid (exit 0), flipped artifact rejected (exit 1, {code}), "
            "no network attempt"
        )
        reports[sdk] = (good[1], bad[1])
    first = sdks[0]
    for sdk in sdks:
        if reports[sdk] != reports[first]:
            raise DemoError(f"{sdk}: its report differs from {first}'s (must be byte-identical)")
    print(f"\n  the {len(sdks)} CLIs printed byte-identical reports")
    print(f"offline verification: PASS ({', '.join(sdks)})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="verify-chain in the Python, TypeScript and Rust CLIs offline"
    )
    parser.add_argument("--out", default=None, help="output directory (default: a temporary one)")
    parser.add_argument(
        "--sdk", default=",".join(SDKS), help="comma list of python, typescript, rust"
    )
    args = parser.parse_args(argv)
    sdks = [name.strip() for name in args.sdk.split(",") if name.strip()]
    unknown = [name for name in sdks if name not in SDKS]
    if unknown:
        parser.error(f"unknown sdk(s): {', '.join(unknown)}")
    ordered = [name for name in SDKS if name in sdks]
    if not ordered:
        parser.error("no sdk selected")
    if args.out is None:
        temporary = tempfile.TemporaryDirectory()
        out = Path(temporary.name)
        own = True
    else:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        own = False
    try:
        return run(ordered, out)
    except DemoError as exc:
        print(f"FAIL {exc}")
        return 1
    finally:
        if own:
            temporary.cleanup()


if __name__ == "__main__":
    sys.exit(main())
