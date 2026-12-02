# Frozen CPL 0.2 receipts

These synthetic bundles were emitted using the TypeScript and Python SDKs from
`a8d045db00520c2a82f89cb50b5a00a77e72b91c` (package version 0.2.0).
Each fixture contains a signed two-record bundle, the exact artifact bytes,
a pinned Ed25519 public key file, and the canonical CPL 4.6 report from that
SDK. The `sdk-signed` fixture used the synchronous SDK signer.
`external-ed25519` used a non-extractable Web Crypto key to sign the SDK's
signing input, then attached the signature. The `python-signed` fixture used Python's SDK
signer at the same revision. Each generator keeps the private
keys in memory until the process exits.

The `aisoc-probe` fixture is a regenerated synthetic Worker probe supplied by
AISOC in its shuttle PR. It also uses non-extractable WebCrypto signing.

Keep these bytes and their manifest digests in future releases. When the SDK
implements another wire version, select the record verifier by the declared
`cpl_version` and the bundle decoder by the declared `bundle_version`. A
reader that does not implement the declared version rejects it. An SDK
release version is separate from the wire format.

The default Python, TypeScript, and Rust CI suites replay the fixtures
independently. Each verifies both signatures and the exact artifact with the
pinned key, then compares the canonical result to the historical report. The
negative checks reject an untrusted key and a one-byte change to the artifact.

## Generation recipe

The generator creates a fresh synthetic corpus with new keys on each run.
Use a separate destination from the frozen fixtures.

```sh
source=$(mktemp -d)
git archive a8d045db00520c2a82f89cb50b5a00a77e72b91c src/typescript | tar -x -C "$source"
npm ci --prefix "$source/src/typescript" --ignore-scripts
npm run build --prefix "$source/src/typescript"
node tests/compatibility/v0.2/generate.mjs "$source/src/typescript/dist/index.js" "$source/receipts"
```


For the Python fixture, archive `src/python` from the same commit and run
`PYTHONPATH="$source/src/python" python tests/compatibility/v0.2/generate_python.py "$source/python-signed"`
with the signing extra installed. The generator prints the new manifest entry.
