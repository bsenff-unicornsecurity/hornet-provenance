# File formats used by the CLI

This document is informative. It describes the files the `hornet-cpl` command reads and
writes (Python SDK, `src/python/hornet_cpl/cli.py`). Most of them are defined by the
specifications, and this page points there; the private key file, the HMAC key file and
the emit spec are defined only by the CLI and are described here in full.

Run `hornet-cpl --help` for the command summary. Exit status: `0` success or a valid
record, `1` verification ran and failed, `2` a usage, input, I/O or configuration error
(including an invalid key file). The CLI reads no environment variables; every key and
file is passed as a path on the command line.
`hornet-cpl --version` (or `hornet-cpl version`) prints one line,
`hornet-cpl <SDK version> (cpl <CPL version>)`; the Python, TypeScript and Rust CLIs print
the same bytes. See [Build information](#build-information) for `--build`.

| File | Defined by | Written by | Read by |
|---|---|---|---|
| [Private key file](#private-key-file) | this page | `keygen --out-private` | `emit --sign-key` |
| [Key file (pinned public keys)](#key-file-pinned-public-keys) | [PEL section 5.1](specs/PEL.md#51-trust-store-pinned-keys) | `keygen --out-key-file` | `verify --keys` |
| [HMAC key file](#hmac-key-file) | this page | you | `emit --hmac-key-file`, `hash prompt --hmac-key-file` |
| [Emit spec](#emit-spec) | this page | you | `emit --spec` |
| [Record](#records) | [CPL section 3](specs/CPL.md#3-record-model) | `emit` (stdout) | `verify`, `hash record`, `record_file` in a spec |
| [Bundle](#bundles) | [CPL section 5.1](specs/CPL.md#51-bundle-format) | the chain API (`hornet_cpl.chain.collect`) | the chain API (`hornet_cpl.chain.verify_bundle`) |

## Private key file

An Ed25519 private key: the 32-byte seed of RFC 8032, as **one line** of unpadded
base64url (43 characters), followed by a line feed. Nothing else is in the file: no
header, no JSON, no PEM armour.

```text
nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A
```

(That example is the RFC 8032 TEST 1 seed, which is public: never use it to sign.)

Rules the loader applies:

- The file mode must give no access to group or others (write it with mode `0600`);
  otherwise it is rejected. The check is skipped on Windows.
- The file must contain exactly one non-empty line; surrounding whitespace on that line
  is ignored.
- The line must decode strictly as unpadded base64url (PEL section 4.4) to exactly 32
  bytes.

A file that breaks any rule is an input error (exit status 2), and the key is never
printed. `hornet-cpl keygen` creates the file with mode `0600` and refuses to overwrite an
existing file. Keep private keys out of repositories; only the key file below is public.

## Key file (pinned public keys)

The verifier's trust store: a JSON array of entries with `key_id`, `algorithm`
(`"ed25519"`), `public_key` and the optional `signer_id`, `not_before` and `not_after`.
The format and every loading rule are normative in
[PEL section 5.1](specs/PEL.md#51-trust-store-pinned-keys); `key_id` is derived from the
public key as in PEL section 4.2. A verifier trusts exactly the keys in its own key file;
keys carried inside a record or a bundle never confer trust.

`hornet-cpl keygen --out-private F --out-key-file F [--signer-id S] [--not-before T]
[--not-after T]` writes a key file with one entry, as JCS bytes plus a line feed. Setting
`--signer-id` pins the key to that `signer_id`, so the key cannot sign as anyone else. To
trust several signers, merge their entries into one array.

`hornet-cpl key-id --public-key PK` prints `key_id: "<key_id>"` for an unpadded
base64url public key. With `--legacy-compat` it adds `legacy_key_id: "<id>"`, the
identifier v0.1 SDKs wrote for the same key (the first 24 characters of the `key_id`,
[PEL section 4.2](specs/PEL.md#42-key-identifier)). Use it to map registry rows that
still hold legacy identifiers: derive each `key_id` from the row's public key. The SDKs
offer the same as `legacy_key_id` / `legacyKeyId` and `TrustStore.find_legacy` /
`findLegacy` / `find_legacy` (the keys of a loaded key file whose legacy identifier
matches).

## HMAC key file

The secret key for keyed prompt hashing (`hash_alg` `hmac-sha256`, decision D15,
[PEL section 3.6](specs/PEL.md#36-prompt-hashes)). The key is the **raw bytes of the whole
file**, used exactly as read: there is no encoding and no trimming, so a trailing line
feed would be part of the key. The file must hold at least 32 bytes, from a
cryptographically secure random source; PEL section 3.6 forbids the key from appearing in
any record or bundle.

```text
head -c 32 /dev/urandom > prompts.hmac && chmod 600 prompts.hmac
```

The CLI does not check the mode of this file, but it is a secret: protect it like a
private key. With `--hmac-key-file`, `emit` sets `transformation.hash_alg` to
`hmac-sha256` and computes `system_prompt_hash` and `input_hash` as
`hmac-sha256:<64 hex digits>`. The spec must then give `transformation.hash_key_id`, an
opaque name for the key that does not reveal it (CPL section 3.4). Destroying the key
makes the keyed hashes unlinkable to the prompts (crypto-shredding) while the records stay
verifiable; see [CPL section 8](specs/CPL.md#8-privacy). `hash prompt FILE
--hmac-key-file F` prints the keyed hash of a prompt.

## Emit spec

`hornet-cpl emit --spec F|-` reads a JSON object that describes one record, fills in what
it can compute, validates the result against the record model (CPL section 6), optionally
signs it, and prints the record as JCS bytes plus a line feed. The spec is parsed strictly
(PEL section 2.2: duplicate members and other reject rules apply) and is a **closed**
object: any member not listed below is an error (`invalid spec: unknown member`).

| Member | Type | Required | Meaning |
|---|---|---|---|
| `origin` | object | yes (the record requires it) | Copied as is; CPL section 3.2. |
| `content` | string | exactly one of `content`, `content_file` | The output content; its UTF-8 bytes are hashed into `integrity.content_hash`. |
| `content_file` | string (path) | exactly one of `content`, `content_file` | A file whose exact bytes are the output content. |
| `input_refs` | array | no (default `[]`) | Input references, resolved as described below, in order. |
| `transformation` | object | yes (the record requires `operation`) | Copied, then completed as described below. |
| `system_prompt` | string | no | Hashed into `transformation.system_prompt_hash`; the prompt is not stored. |
| `input_prompt` | string | no | Hashed into `transformation.input_hash`; the prompt is not stored. |
| `context` | object | no | Copied as is; CPL section 3.5. |
| `extensions` | object | no | Copied as is; CPL section 3.9. |
| `record_id` | string | no | Default: a fresh `cpl:` version-4 UUID. |
| `timestamp_utc` | string | no | Default: the current UTC time. Set it for a record of an operation that happened earlier. |

**`transformation`.** Give `operation` and, optionally, `parameters` (an object),
`description`, `hash_key_id`, and precomputed `system_prompt_hash` / `input_hash`. The CLI
always computes `parameters_hash` (over `parameters`, or the hash of the empty string when
there are none), so the spec must not contain it. The spec must not give
`system_prompt_hash` together with `system_prompt`, or `input_hash` together with
`input_prompt`, and must not give `hash_alg` when `--hmac-key-file` is used (the CLI sets
it). Any of these is `invalid spec: transformation`.

**`input_refs` entries.** Each entry is an object and uses at most one of `hash`,
`content`, `content_file` and `record_file`:

| Entry | Becomes |
|---|---|
| `{"ref_type": T, "ref_id": I, "hash": H}` | Copied as is. |
| `{"ref_type": T, "ref_id": I, "content": S}` | `hash` is the hash of the UTF-8 bytes of `S`; `content` is dropped. |
| `{"ref_type": T, "ref_id": I, "content_file": P}` | `hash` is the hash of the exact bytes of file `P`; `content_file` is dropped. |
| `{"record_file": P}` (no other member) | `{"ref_type": "cpl_record", "ref_id": <its record_id>, "hash": <its record_hash>}`. The file must hold a record whose `integrity.record_hash` matches the record hash recomputed over it. |

A malformed entry is `invalid spec: input_refs/<index>`. Remember that `input_refs` hashes
are never keyed: do not reference low-entropy personal data directly
([SECURITY-CONSIDERATIONS section 9](specs/SECURITY-CONSIDERATIONS.md#9-prompt-hash-dictionary-attacks)).

**Paths.** `content_file`, `input_refs[].content_file` and `record_file` are read relative
to the current working directory, not to the spec file.

**Result.** The completed record must pass record-model validation; otherwise `emit`
prints `hornet-cpl: error: invalid record: <code> "<path>"` and exits 2. With
`--sign-key F --signer-id S [--signed-at T]` the record is then signed (PEL section 4).

Example: a human review with a keyed prompt hash (needs `--hmac-key-file`):

```json
{
  "origin": {
    "producer_type": "human",
    "producer_id": "reviewer-7f3a",
    "producer_version": "n/a",
    "execution_environment": "local"
  },
  "input_refs": [{"record_file": "records/summary.json"}],
  "transformation": {"operation": "review", "hash_key_id": "prompts-2026-q3"},
  "input_prompt": "Please check the summary.",
  "content": "Approved."
}
```

The [README quickstart](../README.md#quickstart-5-minutes-no-services) shows two more
specs in use.

## Records

`emit` prints one record per run as its JCS bytes (PEL section 2) plus a line feed; store
it as a `.json` file. The record format is normative in
[CPL section 3](specs/CPL.md#3-record-model). `verify RECORD|-` accepts any JSON
serialization of a record, because verification canonicalizes what it receives.

## Bundles

A bundle holds a subject artifact's record and its complete ancestry; its format is
normative in [CPL section 5.1](specs/CPL.md#51-bundle-format). Bundle files are named
`<artifact file name>.provenance.json`, where the artifact file name is also the bundle's
`subject.name`: for example `summary.txt.provenance.json` for `summary.txt`, or
`hornet_cpl-0.2.0-py3-none-any.whl.provenance.json` for the wheel of this project's
release ([provenance/DESIGN.md section 9](../provenance/DESIGN.md#9-bundles-and-verification)).
One bundle covers one artifact.

Bundles are produced and verified with the SDK APIs (`collect` and `verify_bundle`) or
with the CLI commands `hornet-cpl bundle --subject F --store DIR -o F` and
`hornet-cpl verify-chain --bundle F --keys F [--artifact F] [--accept-profile chained-only]
[--json]`, which use the same exit statuses as `verify`. `--accept-profile chained-only`
accepts unsigned records that declare the chained-only profile
([CPL section 3.14](specs/CPL.md#314-profiles)); without it they fail with
`profile_not_accepted`.

### External input coverage

A bundle can verify successfully while the bytes of its external inputs remain
unchecked. Bundle verification checks their reference structure and the signed
record hashes. It compares artifact bytes only for the bundle's subject.
Compare any independently retained external input with its recorded hash
before presenting that input as verified.

SDK consumers can request a list of unchecked external references:

| SDK | Request | Result |
| --- | --- | --- |
| Python | `verify_bundle(bundle, trust, include_unchecked_inputs=True)` | `report.unchecked_inputs` |
| TypeScript | `verifyBundle(bundle, trust, { includeUncheckedInputs: true })` | `report.uncheckedInputs` |
| Rust | `chain::verify_bundle_with_coverage` | `BundleCoverageReport.unchecked_inputs` |

Each item identifies the record, the zero-based input index, the reference type
and its ID. An empty list means verification succeeded with no external inputs.
Absent coverage means verification failed or the caller used the default report.
The SDK coverage field is separate from the CPL 4.6 report that the CLI serializes.

### TypeScript verification with application scope

Use this wrapper when every receipt must carry the same application scope.
Supply the expected value from trusted application context.

```typescript
import { chain } from 'hornet-cpl/core';

const result = chain.verifyScopedBundle(bundleBytes, pinnedKeys, {
  artifact: reportBytes,
  scopePolicy: {
    extension: 'x-example-case-context',
    field: 'tenant_id',
    expectedValue: tenantId,
    signerId: 'receipt-service',
  },
});
if (!result.valid || !result.chain.artifactChecked) {
  throw new Error('Case export or receipt scope verification failed');
}
```

Every record must be signed and carry the expected field value. Supplying
`signerId` also requires that signer ID on every record. The wrapper's
`valid` combines the CPL and scope verdicts. `result.chain.toDict()` remains
the normative CPL report and `result.scopePolicy` carries the separate
application verdict. Check the expected terminal record independently.

The CLI accepts `--scope-extension`, `--scope-field`, and `--scope-value`
together, with optional `--required-signer`. The signer flag requires all three scope flags. With these flags, JSON output
is `{valid, chain, scopePolicy}`. The exit status is 0 for an accepted bundle,
1 for rejection, or 2 for an invalid option or trust file. The default report
format is compatible with existing consumers.

### Export inventory policy

Freeze the expected receipt IDs and record hashes at the case revision
being exported. Include all non-terminal records expected in the bundle,
including supporting parents. Sort by record ID and record the list on the
signed export receipt under `x-hcpl-export-inventory`. Each entry carries
`record_id` and `record_hash`. The export receipt itself is outside the
inventory because its hash depends on the signed inventory.

Use `verify-chain --verify-export-inventory --json` in the Python, TypeScript,
or Rust CLI. Add `--artifact` to check the exact exported bytes. The output
separates the overall `valid` verdict, normative `chain` report, and
`inventory` result. The SDKs expose `build_export_inventory` and
`verify_export_inventory` (`buildExportInventory` and `verifyExportInventory`
in `hornet-cpl/core`). The verifier compares the
signed declaration to the verified ancestors and reports missing IDs,
additional IDs, and mismatched hashes. The CPL chain result is reported
separately. Pass the exact artifact and require its verification when
accepting a delivered report. To verify completeness against the real
workflow, compare the signed declaration with the product's independently
retained material-event inventory. The chain alone cannot detect events
the producer never recorded in its inventory. Run the [complete and incomplete
examples](../examples/integrations/README.md#signed-export-inventory) offline.

### Collecting large bundles

`collect` holds every record of the bundle in memory. `collect_to` (TypeScript
`collectTo`, Rust `collect_to`) writes the same bytes, the JCS form of the bundle `collect`
returns, to a writer while holding only the record identifiers, and fetches records a
page at a time (`page_size`, default 256) when the record store has a batched lookup
(`get_many` / `getMany`; otherwise one `get` per record). See the note in
[CPL section 5.3](specs/CPL.md#53-producing-a-bundle). A store contract for adopters:

| Operation | Required | Contract |
|---|---|---|
| `get(record_id)` | yes | The stored record with that `record_id`, or nothing. |
| `get_many(record_ids)` | no | A map from each stored `record_id` among `record_ids` to its record; absent ids are left out. |

A store must return the same record for a `record_id` for the whole collection;
`collect_to` fails with `store_changed` when the second pass reads a record that is
absent or whose `record_hash` or parents differ from the first.

## Build information

`hornet-cpl version --build` prints the version line and then
`build: <implementation> <commit>`, where the implementation is `python`, `typescript` or
`rust` and the commit is the 40-hex source commit, or `unknown`. The Python SDK reads the
commit embedded in a candidate wheel, or the commit of the checkout it runs from. An
unstamped installation reports `unknown`. The
TypeScript SDK records it when `npm run build` runs and the Rust SDK when `cargo build`
compiles it, so a `dist/` or `target/` built before the last commit reports the older
commit. `hornet-cpl verify-chain ... --build-info` writes
`hornet-cpl: build: <implementation> <commit>` to stderr before verifying, so a log of a
cross-language check shows which builds produced each report. The SDK function is
`build_info()` / `buildInfo()` / `build_info()`, returning `implementation`,
`sdk_version`, `cpl_version` and `commit` (null when unknown).


## Export acceptance policy

Use `verify-chain` with `--scope-extension`, `--scope-field`, `--scope-value`,
`--required-signer`, `--verify-export-inventory`, `--expected-terminal-id`,
and `--expected-terminal-hash` to verify an export in one invocation. Pin the
expected terminal ID and record hash from the accepted case revision.
`--required-signer` can also be used by itself. The top-level `valid` says
whether all requested checks passed. The `chain` result describes the
underlying CPL verification.

With `--include-unchecked-inputs`, the report lists every external input
whose bytes were not compared. `--require-checked-content` also requires an
artifact and fails when the verifier reports any unchecked input. The CLI
compares the terminal artifact and validates record references. It has no
external-input byte resolver.


The combined policy output retains the existing `scopePolicy` and inventory
member names. The nested `chain` uses CPL's snake_case fields. A strict coverage
failure also sets the top-level `error_code` alongside `coverage_error`.
