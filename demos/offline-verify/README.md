# Offline-verify demo

Shows that [claim K3](../../docs/CLAIMS.md) — *verification needs no
network* — is true for all three SDK CLIs. It takes the bundle produced by the
[multi-agent demo](../multi-agent/) and verifies it with

```
hornet-cpl verify-chain --bundle bundle.json --keys keys.json --artifact approved-summary.txt
```

in the **Python**, **TypeScript and Rust CLIs while networking is blocked**.
The bundle verifies (`valid: true`, exit 0). Then the demo flips one bit of
the artifact and re-verifies: all three CLIs report `valid: false` with error
code `artifact_mismatch` (exit 1), and the three reports are byte-identical.

## Run

The TypeScript CLI needs the SDK built first:

```
cd src/typescript && npm ci && npm run build
```

Then run the demo (Rust is optional; cargo is preinstalled on the CI runner):

```
python demos/offline-verify/verify_offline.py
python demos/offline-verify/verify_offline.py --sdk python,typescript   # skip Rust
python demos/offline-verify/verify_offline.py --out /tmp/offline-verify
```

If cargo is not on `PATH` the Rust CLI is skipped and the demo prints exactly
`SKIP rust: cargo not found (set HCPL_REQUIRE_RUST=1 to make this an error)`
and continues with the remaining CLIs. Set `HCPL_REQUIRE_RUST=1` to turn that
skip into a hard error (this is what the CI `demos` job does).

## How the network is blocked

Three layers, all active together; the demo prints which ones were in
effect. No single method works everywhere without root, so the demo layers
them.

1. **`unshare -rn`** (when the tool is available and unprivileged user
   namespaces are permitted — Ubuntu 24.04 restricts them via AppArmor; the CI
   `demos` job lifts that with a `sysctl`). Runs every CLI inside a fresh user
   + network namespace with no interfaces and no root, so there is literally
   no network to reach. This is the only run-time layer that also covers the
   Rust CLI. When unavailable the demo prints that only the in-process guards
   and proxies are in force.
2. **In-process guards, always**: `guard/sitecustomize.py` (imported by
   Python because `guard/` is first on `PYTHONPATH`) and
   `guard/no_network.cjs` (loaded by Node with `--require`). Each rewrites the
   socket/dns/http connect and lookup entry points to raise and to append one
   line per attempt to the file named by `HCPL_NET_LOG`. The demo self-tests
   these first: it probes every guarded entry point and fails the run if any
   one is not actually blocked, naming the offender.
3. **Proxy variables, always**: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and
   their lower-case forms point at `http://127.0.0.1:9` (nothing listens
   there), and `NO_PROXY`/`no_proxy` are empty, so any client that honours
   proxies is steered into a dead port.

The Rust CLI has no in-process guard, so the demo additionally scans
`src/rust` (the `.rs` files outside `target/` plus `Cargo.toml`) for
`std::net`, `TcpStream`, `TcpListener`, `UdpSocket`, `ToSocketAddrs`,
`reqwest`, `hyper` and `tokio`; any hit is a failure.

The guards are: [guard/sitecustomize.py](guard/sitecustomize.py) and
[guard/no_network.cjs](guard/no_network.cjs).

Exit status: 0 when every selected CLI verified the bundle, rejected the
tampered artifact and made no network attempt; 1 otherwise.
