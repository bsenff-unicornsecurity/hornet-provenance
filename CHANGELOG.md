# Changelog

All notable changes to the HORNET Provenance are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0-rc.3] - 2026-12-02

Private candidate. CPL wire remains `0.2`.

- Require a service clock policy when validating a version 1 signing envelope.
- Freeze the synthetic AISOC probe as a cross-SDK compatibility fixture.
- Compare two exact-source payload builds before signing and record both digest
  sets in the signed candidate catalog.
- Align the Python signing extra with the pinned cryptography version described
  in the SBOM.

## [1.0.0] - Unreleased

First open-source release. SDK versions are `1.0.0` and the CPL wire version
remains `0.2`.

### Added

- Python, TypeScript, and Rust can verify a signed export inventory offline
  through the SDK and CLI, with a shared complete-versus-incomplete example.
- The tag build produces the canonical vendor ZIP and digest notes and cites
  the exact commit's successful SDK CI run.

- A packaged Cloudflare Worker example offers a browser demo, a versioned OpenAPI
  contract, and agent recipes for exact-byte verification with pinned trust.

- Reproducible vendor snapshot tooling builds a source ZIP and npm tarball
  from an exact revision, verifies extracted files, and emits artifact digests.
- Frozen signed CPL v0.2 and external Ed25519 bundles guard compatibility
  independently in Python, TypeScript, and Rust.
- TypeScript core validates remote signing inputs before an application
  authorizes signing, and includes parent-readiness, exact-replay, and
  signed export-inventory helpers.
- The three command lines and SDKs support the same opt-in signed scope
  checks. Scoped results preserve the normative chain report separately.
- An offline model-turn example records retries and tool results at precise
  capture boundaries.
- A local bundle disclosure review tool lists values and flags linkable fields.

- TypeScript supports a documented two-step signing path for external Ed25519
  signers. The example validates the attached signature with the expected public key
  before the record is stored. Synchronous emission accepts a fixed `signedAt` for
  byte-identical retries with captured inputs.

- The TypeScript `hornet-cpl/core` entry point exposes the receipt and verification
  APIs without loading Node filesystem or CLI helpers. CI runs the v0.2 corpus
  and non-extractable Ed25519 signing in local workerd.
- All three SDKs provide optional unchecked external-input coverage alongside
  successful bundle verification. The CPL 4.6 serialized report remains unchanged.
- TypeScript adds `chain.verifyScopedBundle` for opt-in checks of a signed extension
  field across the entire bundle, with an optional signer ID and a combined verdict.
- A synthetic case integration demonstrates private salted dispositions,
  corrections linked by `supersedes`, exact report verification, and reject-on-mismatch
  case and tenant policy.
- Registered extensions for operational provenance, inside the v0.2 wire format (no
  `cpl_version` change; decision recorded in `DECISIONS.md`): fifteen lifecycle
  operations (`x-hcpl-grant`, `x-hcpl-renew`, `x-hcpl-release`, ...) and five resource
  reference types (`x-hcpl-lease`, `x-hcpl-capability`, `x-hcpl-lane`,
  `x-hcpl-storage-object`, `x-hcpl-unresolved-record`) in CPL section 3.11, and the
  `x-hcpl-transition` extension for state transitions of a long-lived subject in CPL
  section 3.12, validated by all three SDKs. CPL section 3.10 states the first-class
  form each registration is intended to take in a later `cpl_version`. New
  `extensions` module (Python `hornet_cpl.extensions`, TypeScript `extensions`, Rust
  `hornet_cpl::extensions`) with the vocabulary, builders and accessors.
- `x-hcpl-relations` and `x-hcpl-iteration` (CPL section 3.13): the relation of each
  `cpl_record` parent (`derived_from`, `triggered_by`, `supersedes` or an extension
  value) and the loop and pass a record belongs to, so a verifier can tell a consumed
  parent from the review that triggered a new iteration. Chain verification is
  unchanged: every `cpl_record` input is still an edge. SDK accessors `parents` and
  `iteration_of`.
- `x-hcpl-profile` (CPL section 3.14): a record can declare the `chained-only` signing
  profile (unsigned, bound only by its chain) or `digest-only` content (withheld by
  design, with an optional reason). PEL section 5.2 step 6 uses the declaration: a
  record that declares `signed` and lacks a signature fails with `signature_missing`
  even when no signature is required (a stripped signature is detected), and a
  chained-only record under a required signature fails with the new code
  `profile_not_accepted`. Chain verification negotiates: `verify_bundle` /
  `verifyBundle` take accepted profiles (`accept_profiles`), the CLI `verify-chain`
  takes `--accept-profile chained-only`; only records that declare chained-only are
  accepted unsigned. Report shapes are unchanged.
- Legacy key identifiers (PEL section 4.2, note): `legacy_key_id` / `legacyKeyId`, the
  identifier v0.1 SDKs wrote for a key, `TrustStore.find_legacy` to map one to the
  pinned key it belongs to, and `hornet-cpl key-id --public-key PK [--legacy-compat]`.
- `collect_to` / `collectTo`: streams the bundle `collect` returns, byte for byte, while
  holding only record identifiers, fetching a page of records per store call when the
  store offers `get_many` / `getMany` (CPL section 5.3, note; store contract in
  `docs/FORMATS.md`). New collect error `store_changed`.
- `build_info()` / `buildInfo()` and `hornet-cpl version --build`: the implementation
  and the source commit of the build (TypeScript records it at `npm run build`, Rust at
  `cargo build`), and `verify-chain --build-info`, so a stale `dist/` or `target/` is
  visible in a cross-language check.
- Chain vectors may carry an optional `accept_profiles` member (test-vectors README,
  chain-vector schema).
- Conformance vectors for the registered extensions (`gen_transitions`,
  `gen_relations`, `gen_profiles`).

### Fixed

- The Python release verifier imports from the freshly installed wheel even when
  started from the source package directory.
- The source extraction instructions describe the Windows path length workaround.
- The release version guard and verifier distinguish Python's prerelease spelling
  from npm and Cargo. The release workflow places npm prereleases on `next`.

- PEL 2.2 rule 4 now applies to a number's value: a number with a fraction or
  exponent part whose magnitude is greater than 2^53 - 1 and less than 10^21
  (for example `1e16` or `9007199254740992.0`) is `integer_out_of_range`, because
  JCS writes it as an integer literal that the rule rejects. Previously such a
  record could be emitted and signed but failed verification from its own
  canonical bytes, and the Python and Rust value-level validators accepted it
  while the TypeScript one rejected it. All three SDKs now reject it when parsing
  text, validating a value, reading a key file and canonicalizing, and their
  emitters refuse it.
- Conformance vectors: seven new `pel/` negatives for rule 4. `pel-valid-int-as-double`,
  `pel-valid-round-to-even`, `pel-valid-boundary-1e21` and `pel-valid-e1-numbers`
  (and worked example E1) now use in-range values.
- Python: a document nested deeper than the limit that holds a non-ASCII digit
  (for example U+FF11) as a value is `invalid_json`, as in TypeScript and Rust;
  it was reported as `limit_exceeded`. New vector
  `pel-invalid-json-depth-257-non-ascii-digit`.
- The Python, npm and Rust packages ship `LICENSE` and `NOTICE`.
