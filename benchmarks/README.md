# Overhead benchmarks

Claim K6 in [docs/CLAIMS.md](../docs/CLAIMS.md) says that emitting, signing and verifying
records is cheap relative to the work they record. These benchmarks measure it (card
HCPL-05-6).

```
python benchmarks/bench_python.py                       # 1k, 10k and 100k records
python benchmarks/bench_python.py --sizes 1000 --no-write   # quick look, writes nothing
```

The script writes the raw output to [results-python.json](results-python.json) and the
report, with the machine information, to [RESULTS.md](RESULTS.md).

## What is measured

For linear chains of 1,000, 10,000 and 100,000 records (100,000 is the default
`max_records` limit of CPL 4.4):

- **emit+sign throughput**: records/s of `CPLEmitter.emit` with a `Signer`, which
  includes record construction, JCS canonicalization, the record hash and the Ed25519
  signature. Emitting without signing is reported for comparison.
- **bytes per record**: the JCS size of each signed record
- **bundle size**: the JCS size of the bundle that `collect` builds for the last record
- **verify_bundle time**: verification of the bundle bytes with the key file and the
  artifact. This includes the strict parse, every record's hashes and signature, and the
  chain checks of CPL 4.5. It is the median of three runs.

Every record is a realistic model step: a `generate` by a local LLM with parameters, a
hashed system prompt and input prompt, `models_used`, one `user_input` reference and one
reference to the previous record. The content is about 1 KiB. It is hashed and not
stored, so it does not change the record size.

The test suite runs the benchmark on a 20-record chain only. The 100,000-record run is not
part of the tests.

## TypeScript SDK

```
npm --prefix src/typescript run build                      # the benchmark loads dist/
node benchmarks/bench_typescript.mjs                       # 1k, 10k and 100k records
node benchmarks/bench_typescript.mjs --sizes 1000 --no-write   # quick look, writes nothing
```

The same method and the same records as the Python benchmark. The script writes the raw
output to [results-typescript.json](results-typescript.json) and the "TypeScript SDK"
section of [RESULTS.md](RESULTS.md) (between its `typescript-sdk` markers); each script
keeps the other SDK's section. `--sdk DIR` loads another compiled SDK (for example a build
of an older commit) to compare.
