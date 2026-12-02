# hornet-cpl (Rust)

Rust implementation of HORNET CPL v0.2: the **Provenance Encoding Layer**
([`docs/specs/PEL.md`](../../docs/specs/PEL.md)): strict JSON parsing, RFC 8785
canonicalization, hashing, Ed25519 signing and verification, and pinned-key
files; and the **record model**, **emitter** and **validator** of
[`docs/specs/CPL.md`](../../docs/specs/CPL.md) with the full PEL 5.2
verification procedure. Its behaviour matches the Python reference SDK (`src/python/hornet_cpl`)
and the TypeScript SDK byte for byte; the conformance corpus in
[`test-vectors/`](../../test-vectors) decides correctness.

Phase 1 of the Rust SDK was the PEL layer; phase 2a adds the record model,
the emitter and the validator; phase 2b adds chains and bundles (CPL 4 and
5); phase 2c adds the `hornet-cpl` CLI (the `cli` module and the `hornet-cpl`
binary), which is byte-for-byte the Python reference CLI. Phase 3 gates the SDK
on the full 295-vector conformance corpus, adds the Rust half of the
cross-language interop, and puts the crate in CI on stable and MSRV 1.75.

```sh
cd src/rust
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Crate `hornet-cpl`, library `hornet_cpl`, edition 2021, MSRV 1.75,
`#![forbid(unsafe_code)]`.

## API

| Module | Items |
|---|---|
| `pel` | `parse_strict`, `parse_strict_with_depth`, `MaxDepth`, `check_value`, `canonicalize` (-> `Vec<u8>`), `number_to_string`, `hash_bytes`, `content_hash`, `parameters_hash`, `record_hash`, `record_hash_input`, `prompt_hash` (`sha256` or `hmac-sha256`), `key_id`, `hex`, `EMPTY_HASH`, `MAX_NESTING_DEPTH`, `MAX_SAFE_INTEGER`, `MIN_HMAC_KEY_BYTES` |
| `signing` | `b64url_encode`, `b64url_decode` (strict, `B64Error`), `is_canonical_point`, `is_small_order`, `is_canonical_scalar`, `cofactorless_equation_holds`, `verify_ed25519`, `sign_ed25519`, `derive_public_key`, `key_id_for`, `signing_input`, `sign_record`, `verify_signature`, `VerificationResult` (PEL 5.3, `to_value`), `Warning`, `is_valid_timestamp`, `utc_now_timestamp`, `ED25519_L`, `SMALL_ORDER_ENCODINGS`, `SIGNATURE_BYTES`, `KEY_BYTES` |
| `trust` | `load_key_file`, `KeyFileError` / `KeyFileCause`, `PinnedKey`, `TrustStore` (`add`, `get`, `remove`, `resolve` with inclusive windows, `contains`, `iter`), `KeyLookup`, `KeyResolver`, `ResolverLookup` |
| `types` | `ProducerType`, `Operation`, `RefType` (registered variants plus `Extension(String)`; `parse`, `coerce`, `registered`, `VALUES`), `ExecutionEnvironment` (no extensions), `is_extension_name` (CPL 3.9), `CPL_VERSION`, `CPLRecordError` (`code`, `path`, `message`) |
| `record` | `CPLRecord` (`from_value`, `from_json`, `to_value`, `to_canonical_json`, `create`, `with_signature`, `with_signature_object`, `compute_record_hash`, `verify_record_hash`, `verify_integrity`, `coordinate`), `CreateOptions`, `Origin`, `InputRef` (`for_content`, `for_record`), `Transformation`, `Parameters` (`to_map`), `Context`, `ProviderRef`, `Integrity`, `Signature`, `new_record_id` |
| `emitter` | `CPLEmitter` (`emit`, `records`, `clear`), `EmitRequest`, `RecordSigner`, `Ed25519Signer` (`signature_for`, `with_signed_at`) |
| `validator` | `validate_record_bytes`, `validate_record`, `CPLValidator`, `Trust` (`None`, `KeyFile`, `Store`, `Lookup`, `Resolver`), `ValidationReport` (PEL 5.3, `to_value`, `to_canonical_json`, plus `findings`), `check_record_model`, `Finding`, `Severity`, `document_order`, `pointer`, `escape_token`, `REGISTERED_EXTENSIONS` |
| `value` | `Value` (`Null`, `Bool`, `Int`, `Float`, `String`, `Array`, `Object`), `Map` (member order preserved) |
| `chain` | `BUNDLE_VERSION`, `Limits` (CPL 4.4, `from_value`, `with`, `max_*` accessors), `LimitsError`, `RecordStore` (trait), `MemoryRecordStore`, `DirectoryRecordStore`, `CollectError` (`code`, `record_id`, `message`), `collect`, `collect_by_id`, `verify_bundle`, `verify_bundle_value`, `ChainReport` (CPL 4.6, `to_value`), `RecordEntry` (`record_id`, `retroactive`, `result`, `to_value`) |
| `cli` | `HELP`, `run`, `main` (the `hornet-cpl` CLI: `hash`, `keygen`, `emit`, `verify`, `bundle`, `verify-chain`; exit status 0/1/2, byte-for-byte the Python reference CLI) |
| `error` | `ErrorCode` (every PEL 2.5 / 3.7 / 5.4 code, every CPL 4.6 / 6.3 code and the `unknown_extension` warning; `PARSE_CODES`, `RECORD_MODEL_CODES`, `CHAIN_CODES`, `ALL`, `from_code`), `PelError` (`code`, `message`, `path`) |

### Parsing

`parse_strict` is a strict, iterative RFC 8259 parser written for PEL 2.2; it
does not use `serde_json`. It rejects invalid UTF-8 and a leading byte order
mark, accepts only space, tab, line feed and carriage return as whitespace, and
reports the first code in PEL 2.5 rank order (`invalid_json`, `limit_exceeded`,
`duplicate_key`, `number_not_finite`, `integer_out_of_range`, `lone_surrogate`)
whatever the position of the offending tokens. `NaN`, `Infinity` and
`-Infinity` count as passing rule 1 and are reported as `number_not_finite`.
Nesting depth follows CPL 4.4 (scalars add no level; the default and maximum is
256). Values below the depth limit are not built, so no input depth can
overflow the stack. Member names are compared after unescaping, with lone
surrogates kept distinct, so `{"a":1,"a":2}` is `duplicate_key` and
`{"\ud800":1,"\ud801":2}` is `lone_surrogate`. An integer literal (no fraction,
no exponent) becomes `Value::Int` and must be within ±(2^53−1); any other number
becomes `Value::Float`. This is the same split the Python SDK makes.

### Verification

`verify_ed25519` implements PEL 4.6 in this crate. It checks that the public
key and `R` are canonical point encodings (y < p, the point decodes, and x = 0
never comes with the sign bit set), that neither is in the small-order table,
and that `S < L`. Then it computes `[S]B − [k]A` with `curve25519-dalek` and
compares the encoding with `R` byte for byte: the cofactorless check. No
library verification routine is called. The small-order forgery and the
mixed-order signature from the conformance corpus pass the bare equation, and
`ed25519-dalek`'s `verify` accepts both. `verify_ed25519` rejects both, and the
tests assert all three results.

`verify_signature` runs PEL 5.2 steps 6 to 13 on a parsed record and returns the
PEL 5.3 result: `valid`, `error_code`, `error_path`, `record_hash`, `signed`,
`key_id` and `warnings`. Steps 0 and 1 are `load_key_file` and `parse_strict`.
`validate_record_bytes` runs all of PEL 5.2 (below).

### Records

`CPLRecord::from_value` is the structural parse of CPL 6.1 with the checks,
codes and paths of the Python SDK's `CPLRecord.from_dict`: the first failure is
returned as a `CPLRecordError`, duplicates at `/input_refs/<j>` and malformed
extension names at their own pointer `/extensions/<name>` (the first in UTF-16
order). Members the model does not define are kept in `unknown_fields` at every
level and written back by `to_value`, so a parsed record has identical canonical
bytes. `CPLRecord::create` computes `content_hash` and `record_hash`; with
`CreateOptions::validate` (which the emitter always sets) the record built must
pass the closed record model before anything is hashed.

`CPLEmitter::emit` takes an `EmitRequest` whose vocabulary members are strings
(an enum's `as_str()` or an extension value), coerced like the Python emitter:
`invalid_field` at `/origin/producer_type`, `/transformation/operation` or
`/origin/execution_environment`; `invalid_argument` at `""` for an HMAC key
without its `hash_key_id` (or the reverse) or a key shorter than 32 bytes; then
the errors of `create` with validation. A `RecordSigner` (`Ed25519Signer`) then
attaches the PEL 4.3 signature block.

### Validation

`check_record_model` returns every CPL 6 finding: errors ordered by the CPL 6.3
code order and then document order (CPL 6.2: object members by UTF-16 code
units, array indices numerically, a path before the paths it prefixes), then the
`unknown_extension` warnings in document order. `validate_record_bytes` (and
`validate_record` for a parsed `Value`) runs PEL 5.2 step 0 (the `Trust` input;
a key file that does not load is `invalid_key_file` with a null path), step 1
(the strict parse, its code at `""`), step 2 (the first error finding), steps 3
to 5 (`parameters_hash`, `record_hash`, and `content_hash` when content is
given) and steps 6 to 13 (`verify_signature`), and returns the PEL 5.3 report
with the warnings whenever step 2 ran. It never panics; should an internal
error occur anyway, the report is `invalid_field` at `""` (fail closed).

## Command-line interface

The crate builds a `hornet-cpl` binary with the same six commands, arguments, output bytes
and exit statuses as the Python and TypeScript CLIs:

```
cargo build --release --manifest-path src/rust/Cargo.toml
./src/rust/target/release/hornet-cpl --help
```

| Command | What it does |
|---|---|
| `hornet-cpl keygen --out-private F --out-key-file F [--signer-id S]` | Create an Ed25519 private key file (mode 0600) and a key file with the pinned public key. |
| `hornet-cpl emit --spec F [--sign-key F --signer-id S] [--hmac-key-file F]` | Build a record from a JSON spec, optionally signed and with keyed prompt hashes, and print it. |
| `hornet-cpl verify RECORD [--keys F] [--content F] [--require-signature] [--json]` | Verify a record and print the report. |
| `hornet-cpl hash content\|parameters\|record\|prompt [FILE]` | Print a PEL hash. |
| `hornet-cpl bundle --subject F --store DIR -o F [--name N] [--keys F]` | Collect a record and its ancestry from a directory store into a bundle file. |
| `hornet-cpl verify-chain --bundle F --keys F [--artifact F] [--accept-profile chained-only] [--build-info] [--json]` | Verify a bundle and, with `--artifact`, that it covers the artifact bytes; print the chain report. `--accept-profile chained-only` accepts unsigned records that declare that profile; `--build-info` names the build on stderr. |
| `hornet-cpl key-id --public-key PK [--legacy-compat]` | Print the key_id of a public key and, with `--legacy-compat`, the legacy v0.1 identifier a registry may still hold. |
| `hornet-cpl version [--build]` | Print the SDK and CPL versions and, with `--build`, the source commit of this build. |

Exit status: 0 success or valid, 1 verification failed, 2 usage, input or I/O error.

Third parties verify a released artifact with:

```
hornet-cpl verify-chain --bundle ARTIFACT.provenance.json --keys keys.json --artifact ARTIFACT
```

## Dependencies

Only well-known RustCrypto / dalek crates, plus one number formatter:

| Crate | Version (locked) | Why |
|---|---|---|
| `sha2` | 0.10.9 | SHA-256 for every hash and `key_id` (PEL 3, 4.2); SHA-512 for the Ed25519 challenge `k` (PEL 4.6). |
| `hmac` | 0.12.1 | HMAC-SHA256 for the keyed prompt-hash mode (PEL 3.6). |
| `curve25519-dalek` | 4.1.3 | Edwards point decoding (curve membership) and the double-scalar multiplication of the cofactorless equation, evaluated by this crate. The explicit checks run before it: y < p, x = 0 with the sign bit, the small-order table and S < L. |
| `ed25519-dalek` | 2.1.1 | RFC 8032 key derivation and deterministic pure-Ed25519 signing, with zeroized secrets. It is never used for verification. |
| `ryu-js` | 1.0.3 | ECMAScript Number-to-String (RFC 8785 section 3.2.2.3). Rust's own shortest float formatting breaks ties differently from ECMAScript. It prints 1424953923781206.25, an RFC 8785 Appendix B case, as `…206.3` instead of `…206.2`, so it cannot be used. `ryu-js` passes every Appendix B case and 20,000 random doubles against Python in the differential test. |
| `getrandom` | 0.2.x | The OS CSPRNG for the CLI: the 32 random bytes of `hornet-cpl keygen` and the `cpl:<uuid4>` ids of `hornet-cpl emit`. No crate features (`default-features = false`). |

Default features are disabled throughout. Base64url and hex are small,
hand-written and strict. `Cargo.lock` is committed and was resolved to
versions compatible with Rust 1.75
(`CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback`). The crate and its
tests build and pass on 1.75.

## Tests

- `tests/pel.rs`: the PEL 2.4 worked examples E1 to E6 and their rejections; the
  PEL 2.5 ranks, including `limit_exceeded` against the other codes; the depth
  boundary (256 accepted, 257 rejected, 10^6 does not overflow); the RFC 8785
  Appendix B numbers; and the hash worked examples of PEL 3.
- `tests/signing.rs`: RFC 8032 TEST 1/2/3; the strict base64url rules of PEL
  4.4; the point checks; CPL Examples A and B (`record_hash`); the PEL 4.5
  signing input and signature, reproduced byte for byte from the TEST 1 seed;
  the small-order forgery and the mixed-order signature; and every PEL 5.2
  signature step, with its code and path.
- `tests/trust.rs`: every `invalid_key_file` cause of PEL 5.1, every
  small-order encoding with and without the high bit, and inclusive windows.
- `tests/vectors.rs`: the whole 295-vector corpus is loaded through
  `MANIFEST.json`, with every file's sha256 and the counts checked. All 71
  `pel/` vectors must match. Every `record/` vector (37 positive, 119
  negative) must give exactly the expected PEL 5.3 report from
  `validate_record_bytes`, warnings included, compared as values and as
  canonical bytes, and the same report from `validate_record` on the parsed
  value. Every `chain/` vector (17 positive, 51 negative) must give exactly
  the expected CPL 4.6 report from `verify_bundle`, and the same report from
  `verify_bundle_value` on the parsed bundle. `every_vector_exactly` then
  computes, for all 295 entries, the actual result as canonical JSON bytes and
  compares it with the canonical bytes of the vector's `expected` object,
  naming any vector that differs.
- `tests/differential.rs`: a differential fuzz test against the Python SDK. It
  runs when `python3` can import `src/python/hornet_cpl`; otherwise it is
  skipped, or fails when `HCPL_REQUIRE_PYTHON=1` is set. By default it
  generates 4,000 random documents and 200 arrays of random doubles. Every
  input must produce the same canonical bytes or the same parse code. Set
  `HCPL_FUZZ_CASES` and `HCPL_FUZZ_SEED` to change the run.
- `tests/record.rs`: CPL Examples A and B (and other positives) round-trip
  byte for byte; unknown members at every level survive; the structural-parse
  codes and paths; `create` reproduces Example A (signed with the TEST 1 key it
  equals the published record); the emitter's codes and paths; the complete
  ordered findings of a record with 24 findings; every `Trust` form; and the
  fail-closed rule: 42 structural corruptions of Example A, each re-signed with
  a valid signature (which steps 6 to 13 alone accept), all fail validation at
  the record-model step.
- `tests/record_differential.rs`: a differential fuzz test against the Python
  SDK (same skip rules). By default 3,500 record documents: mutations of every
  positive `record/` vector (members deleted, replaced, renamed and added with
  vocabulary, timestamp, hash and id candidates; hashes recomputed; records
  re-signed with a pinned, unpinned or corrupted signature), text edits
  (duplicate names, lone surrogates, nesting around the limit, out-of-range and
  non-finite numbers, byte edits) and random bytes, each with a random key
  file, content and `require_signature`. The `validate_record_bytes` reports
  must have identical canonical bytes, the `check_record_model` finding lists
  must be identical, and `CPLRecord::from_json` must give the same record bytes
  or the same code and path. Then 300 emit inputs must give records with
  identical canonical bytes or the same code and path. Set `HCPL_FUZZ_RECORDS`,
  `HCPL_FUZZ_EMITS` and `HCPL_FUZZ_SEED` to change the run.
- `tests/never_panic.rs`: 20,000 random and mutated documents, key files and
  values; a panic hook asserts that nothing panics (the fail-closed guard would
  otherwise hide a panic). `HCPL_PANIC_CASES` changes the run.
- `tests/chain.rs`: the CPL 4.4 limits rules; the `collect` ancestry walk over
  a memory and a directory store, with every `CollectError` code; the CPL 5.1
  example rebuild (Example A's terminal record collected into a bundle, then
  verified with the real artifact); a signed 100,000-record chain under the
  default limits; the 68 `chain/` conformance vectors (positive and negative);
  and the never-panic guarantee of `verify_bundle` / `verify_bundle_value`.
- `tests/chain_differential.rs`: a differential test against the Python SDK
  (same skip rules). Every `chain/` conformance vector (bundle, key file,
  artifact, limits) plus a few mutated bundles of a signed one: the two
  `verify_bundle` reports must have identical canonical bytes. For `collect`,
  the terminal and its ancestry over a memory store: the two bundles must have
  identical canonical bytes, and a missing id or a cycle must fail with the
  same code. Set `HCPL_FUZZ_CHAIN` to change the mutation budget.
- `tests/cli.rs`: end-to-end tests of the `hornet-cpl` binary: the help text
  and every usage error, `hash` (all four kinds, stdin and the error paths),
  and the full `keygen` → `emit` → `verify` → `bundle` → `verify-chain` flow,
  including the 0600 private key file, a wrong artifact (exit 1) and an
  invalid key file on stdin (exit 2 with the report on stdout).

## Conformance

`tests/vectors.rs` gates the crate on the whole v0.2 conformance corpus
(295 vectors: 71 `pel/`, 156 `record/` and 68 `chain/`), loaded through
`MANIFEST.json` with every file's sha256 and the declared counts checked.
`every_vector_exactly` is the strongest check: for each entry it computes the
actual result as canonical JSON bytes and compares them with the canonical
bytes of the vector's `expected` object, so a pass means all 295 vectors match
byte for byte. The per-kind tests (`pel_vectors`,
`record_vectors_full_reports`, `chain_vectors_full_reports`) add the
value-level and parsed-value comparisons and the positive/negative counts.

## Interop

`examples/interop_side.rs` is the Rust half of the cross-language chain
interop in [`tests/interop/`](../../tests/interop). It reads one JSON request
from stdin and writes one JSON response to stdout, over the public API only:
`build` emits the same 20-record diamond DAG the other SDKs build and returns
the collected bundle as standard base64; `verify` returns the CPL 4.6 report
for each given bundle as canonical JSON. `tests/interop/run_interop.py`
builds this example with `cargo` and checks that the Rust bundle and reports
are byte-identical to the Python and TypeScript ones across 30 corruptions, 4
equivalent re-encodings and 3 artifact cases per SDK bundle.

## CI

`.github/workflows/ci.yml` runs a `rust` job (after `typescript`) on a
`stable` / `1.75` matrix: `cargo fmt --check`, `cargo clippy --all-targets
--locked -- -D warnings` (stable only) and `cargo test --locked`, with
`HCPL_REQUIRE_PYTHON=1` so the differential tests against the Python SDK run
rather than skip. The `interop` job also sets up Rust and runs the three-way
chain interop.

## Differences from the Python reference

No behavioural difference is known. Two earlier Python parser deviations from
PEL 2.2 rule 1 (Unicode whitespace around the document, and raw control
characters in a document deeper than the limit) were fixed in the Python SDK
(#95); `tests/differential.rs` still counts such cases separately, and finds
none.

API differences that follow from the language:

- `CPLRecord::with_signature_object` parses the signature object with the
  checks of `from_value`; Python's `with_signature(dict)` attaches any dict
  unchecked.
- `Trust` is an enum of the accepted trust inputs; Python's `load_trust` also
  accepts any object with a `get` or `resolve` method (here: implement
  `KeyLookup` or `KeyResolver`).
- `EmitRequest` takes vocabulary values as strings, which covers both the enum
  members and extension values that Python accepts.

## SDK stability in 1.0

The documented public SDK and CLI follow semantic versioning. The 1.x
verifiers continue to accept existing CPL wire 0.2 bundles and the frozen
signed fixtures. Verification dispatches by the declared wire version and
rejects unsupported versions.
