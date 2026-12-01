# Cross-language chain interop (Python ⇄ TypeScript ⇄ Rust)

`run_interop.py` checks that the Python, TypeScript and Rust SDKs build,
bundle and verify the same chain identically, through their public APIs only
(`CPLEmitter`, `Signer`, `MemoryRecordStore`, `collect`, `verify_bundle` /
`verifyBundle` / `verify_bundle`, and the PEL canonicalizer). The runner
exchanges one JSON request and response over stdin and stdout with each of the
non-Python halves: `ts_side.mjs` (started with `node`) and the Rust example
`src/rust/examples/interop_side.rs` (built with `cargo`, started as a binary).

## What it checks

0. **Fresh builds.** The TypeScript `dist/` and the Rust example report the commit they
   were built from (`buildInfo` / `build_info`, docs/FORMATS.md); each must equal the
   commit the Python SDK runs from, so a stale build cannot pass for the current code.
1. **Build.** Every SDK builds the same 20-record diamond DAG from the same
   inputs: two roots, eight merge points (one three-way), hash-derived
   `record_id`s (so the Kahn tie-break matters), non-ASCII text everywhere it
   can appear (astral characters, a ZWJ sequence, a flag, combining marks in
   NFD, CJK, Hangul jamo, right-to-left text, member names whose UTF-16 and
   code point orders differ), the floats `0.1`, `1e21`, `-0.0`, `5e-324`, `1/3`
   and `2^53-1` in `parameters.provider_specific`, an `x-acme-trace`
   extension on several records and `x-hcpl-retroactive` on one. Records are
   signed by two signers whose key-file entries carry validity windows.
   Each SDK collects the bundle for the terminal record, and the JCS bundle
   bytes of all three SDKs must be identical.
2. **Verify.** Each bundle is verified by every SDK; the CPL 4.6 reports must
   be byte-identical as JCS, and valid (all 20 records signed, the
   retroactive record reported distinctly).
3. **Artifact binding.** With the terminal record's content bytes, every SDK
   reports valid with `artifact_checked: true`; with the NFC form of the same
   text (different bytes), every SDK reports `artifact_mismatch`.
4. **Corruptions.** 30 corruptions, each applied to each SDK's bundle and
   verified by every SDK: identical reports, carrying the error code the
   spec requires. They cover the chain steps of CPL 4.5 (missing ancestor,
   order, orphan, duplicate id, cycle, hash linkage, subject), the record
   checks of PEL 5.2 (parameters, record hash, signature, unknown key,
   signer binding, validity window), the bundle shape of CPL 5.4 and the
   strict-parse codes of PEL 2.2. Four re-encodings that keep the meaning
   (another topological order, no `keys` member, a surrogate-pair escape, a
   `-0.0` literal) must stay valid in every SDK.

Every failure prints the case and the SDKs' outputs; `--out DIR` also
writes the inputs, key file, every SDK's bundle, the artifact and every
report.

## Running it

```bash
python -m pip install -e 'src/python[sign]'
(cd src/typescript && npm ci && npm run build)
python tests/interop/run_interop.py            # -v prints every check
```

The runner needs `node` on PATH, the built TypeScript SDK, and `cargo` on PATH
for the Rust half (it builds `src/rust/examples/interop_side` and runs the
resulting binary). Pass `--no-rust` to skip the Rust SDK (and `--node` /
`--ts-dist` / `--cargo` to override the toolchain locations).

`tests/python/test_interop.py` runs the same runner under pytest, passes
`--no-rust` when `cargo` is not on PATH, and skips when `node` or the built
TypeScript SDK is missing. CI runs it in the `interop` job of
`.github/workflows/ci.yml`.

The round trip through the command-line tools (`hornet-cpl bundle` and
`hornet-cpl verify-chain` in each language) is covered by the CLI card; this
runner exercises the SDK APIs underneath them.

## Emit parity

`run_emit_interop.py` (with `emit_side.mjs` as its TypeScript half) runs
`CPLEmitter.emit` in both SDKs on 49 inputs, 19 valid and 30 invalid (unknown
or ill-typed `parameters` members, bad vocabulary values, bad `record_id`s
and timestamps, malformed extension names, duplicate or malformed input
references, a missing HMAC key). Both emitters check the record they build
against the closed record model before hashing or signing, so each case must
give byte-identical records (JCS, signature included) or the same
`CPLRecordError` code and path in both languages, and the outcome the spec
requires. `tests/python/test_emit_interop.py` runs it under pytest; CI runs it
in the `interop` job.

```bash
python tests/interop/run_emit_interop.py       # -v prints every case
```
