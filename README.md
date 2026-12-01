# HORNET Provenance

<img src="media-kit/avatar.png" alt="HORNET Provenance mark" width="128">

![CI](https://github.com/bsenff-unicornsecurity/hornet-provenance/actions/workflows/ci.yml/badge.svg)

> Verifiable receipts for AI work.
> Verify signed provenance chains offline with an independently trusted public key.

AI output now comes from pipelines of models, tools, agents and people, and the record of
how an output was produced usually stays behind in mutable, vendor-specific logs that no
one outside the organisation can check. HORNET CPL is a small, open format for a
**provenance receipt**: one JSON record per step that says who or what produced an output,
from which inputs (each bound by hash), through which operation, and what came out. Each
record is canonicalized (RFC 8785), hashed (SHA-256), signed (Ed25519) and binds its parents
by hash, so the records form a tamper-evident chain that travels with the artifact and
verifies offline, with no call back to the producer and without revealing prompts, which
are only ever hashed. A chain **supports evidence for** record-keeping and traceability
obligations; it is not a compliance claim, a watermark or a proof that a model actually
ran. [docs/WHY.md](docs/WHY.md) makes the full case, and
[docs/CLAIMS.md](docs/CLAIMS.md) lists every claim next to what is deliberately **not**
claimed.

- **CPL** (Coordinate Provenance Layer): what a record says and how records chain into a
  verifiable DAG and a bundle. Spec: [docs/specs/CPL.md](docs/specs/CPL.md).
- **PEL** (Provenance Encoding Layer): canonical bytes, hashing, signing and verification.
  Spec: [docs/specs/PEL.md](docs/specs/PEL.md).

## Evaluate HORNET Provenance

- **Try an offline receipt chain** with the quickstart below.
- **Trace a logo through models and tools** with the [signed bootstrap example](examples/code-journey/README.md).
- **Try the hosted verifier locally** with the [Cloudflare Worker example](examples/verification-worker/README.md).
- **Evaluate from an agent or CI** with [AGENTS.md](AGENTS.md) and the [versioned OpenAPI contract](examples/verification-worker/openapi.json).

## Quickstart (5 minutes, no services)

You need Python 3.10 or later. From a clone of this repository, install the Python SDK and
the `hornet-cpl` command with the `sign` extra (the only dependency is `cryptography`, and
only for signing):

<!-- readme-test: install -->
```bash
python -m pip install "./src/python[sign]"
```

This source targets SDK version `1.0.0` for Python, npm, and Cargo and keeps CPL wire
version `0.2`.
Use the source install above for this checkout. The commands below work in any
empty directory.

### 1. Make a signing key

<!-- readme-test: run -->
```bash
hornet-cpl keygen --out-private signer.key --out-key-file keys.json --signer-id example-agent
```

`signer.key` is the private key (mode 0600; keep it secret). `keys.json` is the key file a
verifier pins: it holds only the public key, and a verifier trusts exactly the keys in its
own key file. Both formats are described in [docs/FORMATS.md](docs/FORMATS.md).

### 2. Emit two linked records

A model drafts a sentence from a document, and a second model summarizes the draft. Each
step is described by a small JSON spec (format: [docs/FORMATS.md](docs/FORMATS.md#emit-spec));
`hornet-cpl emit` hashes the content, the prompts and every input, then signs the record.

<!-- readme-test: run -->
```bash
mkdir -p records
printf 'CPL records bind every input by hash and are signed with Ed25519.\n' > draft.txt
cat > draft.spec.json <<'EOF'
{
  "origin": {
    "producer_type": "local_llm",
    "producer_id": "ollama:qwen3:8b",
    "producer_version": "0.9.0",
    "execution_environment": "local"
  },
  "input_refs": [
    {"ref_type": "document", "ref_id": "notes.md", "content": "CPL: signed, chained provenance receipts."}
  ],
  "transformation": {"operation": "generate", "parameters": {"temperature": 0.2}},
  "context": {"models_used": ["qwen3@8b"]},
  "system_prompt": "You are a precise technical writer.",
  "input_prompt": "Explain CPL in one sentence.",
  "content_file": "draft.txt"
}
EOF
hornet-cpl emit --spec draft.spec.json --sign-key signer.key --signer-id example-agent > records/draft.json
```

The second record references the first with `record_file`, which binds it by its
`record_hash`:

<!-- readme-test: run -->
```bash
printf 'CPL: signed, hash-chained receipts.\n' > summary.txt
cat > summary.spec.json <<'EOF'
{
  "origin": {
    "producer_type": "local_llm",
    "producer_id": "ollama:gemma3:4b",
    "producer_version": "0.9.0",
    "execution_environment": "local"
  },
  "input_refs": [{"record_file": "records/draft.json"}],
  "transformation": {"operation": "summarize"},
  "content_file": "summary.txt"
}
EOF
hornet-cpl emit --spec summary.spec.json --sign-key signer.key --signer-id example-agent > records/summary.json
```

Open `records/draft.json`: it carries `system_prompt_hash` and `input_hash`, never the
prompts themselves.

### 3. Verify each record

<!-- readme-test: run -->
```bash
hornet-cpl verify records/draft.json --keys keys.json --content draft.txt --require-signature
hornet-cpl verify records/summary.json --keys keys.json --content summary.txt --require-signature
```

Each prints a report that starts with `valid: true` and exits 0. Change one byte of the
content and verification fails with exit status 1:

<!-- readme-test: run -->
```bash
printf 'CPL: unsigned, unchained receipts.\n' > edited.txt
if hornet-cpl verify records/summary.json --keys keys.json --content edited.txt; then
  echo "unexpected: the edit was not detected"; exit 1
fi
```

```text
valid: false
error_code: "content_hash_mismatch"
error_path: "/integrity/content_hash"
...
```

### 4. Bundle the chain and verify it

A **bundle** carries the subject artifact's record and its complete ancestry, so a
third party can verify the whole chain with only the bundle, your public key file and the
artifact. Bundle files are named `<artifact file name>.provenance.json`.

<!-- readme-test: chain-cli -->
```bash
hornet-cpl bundle --subject records/summary.json --store records -o summary.txt.provenance.json
hornet-cpl verify-chain --bundle summary.txt.provenance.json --keys keys.json --artifact summary.txt
```

The same from Python:

<!-- readme-test: run -->
```python
import json
from pathlib import Path

from hornet_cpl import pel
from hornet_cpl.chain import DirectoryRecordStore, collect, verify_bundle

# Collect the summary record and its complete ancestry into one bundle.
subject = json.loads(Path("records/summary.json").read_bytes())
bundle = collect(subject, DirectoryRecordStore("records"), name="summary.txt")
Path("summary.txt.provenance.json").write_bytes(pel.canonicalize(bundle))

# Verify it offline: the bundle, the pinned key file and the artifact bytes.
report = verify_bundle(
    Path("summary.txt.provenance.json").read_bytes(),
    Path("keys.json").read_bytes(),
    artifact=Path("summary.txt").read_bytes(),
)
print("chain valid:", report.valid, "| records:", len(report.records))
assert report.valid and report.artifact_checked
```

A chain verifies only if it is complete (every `cpl_record` input is in the bundle and
hash-matches), acyclic, signed by keys in your key file, and bound to the artifact's bytes
([CPL section 4.5](docs/specs/CPL.md#45-chain-verification-algorithm)).

### The same from the Python API

The SDK emits, signs, chains and verifies without the CLI:

<!-- readme-test: run -->
```python
from hornet_cpl import CPLEmitter, CPLValidator, Signer, generate_keypair, key_id_for, pel
from hornet_cpl.chain import MemoryRecordStore, collect, verify_bundle

# A throwaway key; in production the private key lives in your secret store.
private_key, public_key = generate_keypair()
signer = Signer(private_key, signer_id="example-agent")
keys = pel.canonicalize([{"key_id": key_id_for(public_key), "algorithm": "ed25519",
                          "public_key": public_key, "signer_id": "example-agent"}])

emitter = CPLEmitter()
draft = "CPL records bind every input by hash and are signed with Ed25519."
draft_record = emitter.emit(
    producer_type="local_llm", producer_id="ollama:qwen3:8b", operation="generate",
    content=draft, parameters={"temperature": 0.2},
    system_prompt="You are a precise technical writer.",  # only the hash is stored
    input_prompt="Explain CPL in one sentence.",           # only the hash is stored
    signer=signer,
)
summary = "CPL: signed, hash-chained receipts."
summary_record = emitter.emit(
    producer_type="local_llm", producer_id="ollama:gemma3:4b", operation="summarize",
    content=summary, parent_records=[draft_record], signer=signer,
)

validator = CPLValidator(trust=keys, require_signature=True)
for record, content in ((draft_record, draft), (summary_record, summary)):
    report = validator.validate(pel.canonicalize(record.to_dict()), content=content.encode())
    assert report.valid and report.signed, report.to_dict()

store = MemoryRecordStore()
for record in (draft_record, summary_record):
    store.put(record)
bundle = collect(summary_record, store, name="summary.txt")
chain = verify_bundle(pel.canonicalize(bundle), keys, artifact=summary.encode())
assert chain.valid, chain.to_dict()
```

For real model and tool calls, see the
[integration examples](examples/integrations/README.md) (OpenAI-compatible endpoints,
the Anthropic Messages API and tool calls), and for a five-step multi-agent pipeline with
a human approval, see the [proof demos](demos/README.md).

## First open-source release readiness

Before tagging 1.0.0, review the publication tree and intended public Git history,
package ownership, registry publishing identities, and the required release
approver. Verify the literal historical CPL v0.2 bundles in all SDKs. Build
artifacts from the selected source revision, retain the SBOM and attestations,
and independently verify an artifact-bound signed release bundle for each
published file against pinned public keys. The Rust SDK is a source verifier
and conformance implementation for this release.

The [vendor build guide](scripts/release/VENDOR.md) describes the reproducible
handoff. See the [frozen compatibility fixtures](tests/compatibility/v0.2)
for the historical wire receipts used in release checks.

## Verify this release yourself

The release workflow requires signed CPL records for decisions, work, reviews, test runs and
builds. They chain from a genesis record to one release
record per published artifact ([provenance/DESIGN.md](provenance/DESIGN.md)). The unit of
publication is the artifact, so each published artifact (the wheel, the sdist and the npm
tarball) has its own bundle, named `<artifact file name>.provenance.json` and attached to
the release.

To verify an artifact:

1. Check out the tag that published the artifact. Its `provenance/keys.json` holds the
   pinned public keys. Never take trust from the `keys` copy inside a bundle; verifiers
   ignore it for trust.
2. Download the artifact and its `.provenance.json` bundle from the release page into the
   root of that checkout.
3. Run `verify-chain` on the wheel. Use the exact files from the release. The command
   below uses the 1.0 alpha wheel name.

<!-- readme-test: release -->
```bash
hornet-cpl verify-chain --bundle hornet_cpl-1.0.0-py3-none-any.whl.provenance.json \
  --keys provenance/keys.json --artifact hornet_cpl-1.0.0-py3-none-any.whl
```

The command exits 0 only if
the chain is complete, every record hash and signature checks against the pinned keys, and
the bundle's subject is the exact bytes of the artifact. The report lists the
**retroactive** records (work recorded after the fact from git and card metadata) and never
hides them. What a verifier cannot check is also stated: documents bound only by hash
verify only against the bytes of whoever holds them, and a signature attests what a
signer observed, not that a model ran ([DESIGN.md section 12](provenance/DESIGN.md#12-limitations-and-non-claims)).

## Evidence

Every claim is registered in [docs/CLAIMS.md](docs/CLAIMS.md) with the proof that backs
it and the result that would falsify it.

- **Tamper evidence:** the [tamper campaign](demos/tamper/RESULTS.md) runs 817 mutations
  against a signed five-record bundle. All 759 mutations that must be detected are
  detected (100%), each with its error code; the 58 that the specification accepts by
  design (for example reordering JSON members) are listed with the reason.
- **Overhead:** the [benchmarks](benchmarks/RESULTS.md) measure the pure-Python SDK at
  about 2,300 to 2,400 signed records per second, about 1.5 KB per record, and about
  0.9 ms per record to verify a whole chain, up to 100,000 records.
- **Integration cost:** the [integration examples](examples/integrations/README.md) add
  provenance to an OpenAI-compatible call, an Anthropic Messages call and a tool call in
  43, 27 and 21 counted lines.
- **Conformance:** the [test vectors](test-vectors/README.md) decide what a correct
  implementation does.

## Status

v0.2 is a draft specification with implementations in progress. v0.2 breaks the v0.1 wire
format on purpose, and v0.2 verifiers reject `cpl_version` `"0.1"`.

| Component | Status |
|---|---|
| Specifications ([CPL](docs/specs/CPL.md), [PEL](docs/specs/PEL.md), [security considerations](docs/specs/SECURITY-CONSIDERATIONS.md), [decisions](docs/specs/DECISIONS.md)) | Draft v0.2 |
| JSON Schema ([schemas/cpl-record.schema.json](schemas/cpl-record.schema.json)) | Draft v0.2 |
| Python SDK and CLI ([src/python](src/python/README.md)) | v0.2 records, signing, chains and bundles; CLI including `bundle` / `verify-chain` |
| TypeScript SDK ([src/typescript](src/typescript/README.md)) | v0.2 records, signing, chains and bundles; CLI identical to the Python CLI |
| Conformance vectors ([test-vectors](test-vectors/README.md)) | In progress |

Trust in v0.2 is pinned keys only: a verifier trusts exactly the public keys in its own
key file ([trust model](docs/architecture/TRUST_MODEL.md)). Certificate chains are a
future trust-model roadmap item.

## Extracting source snapshots on Windows

Use a short extraction path such as `C:\hcpl` if your ZIP tool encounters
the Windows path length limit. The conformance vector names include their
expected verdicts and can exceed the limit when extracted under a deep
checkout.

## Documentation

- [Why CPL](docs/WHY.md), [claims and non-claims](docs/CLAIMS.md) and
  [comparison with prior art](docs/COMPARISON.md) (W3C PROV, C2PA, in-toto/SLSA,
  OpenTelemetry and others)
- Specifications: [CPL](docs/specs/CPL.md), [PEL](docs/specs/PEL.md),
  [security considerations](docs/specs/SECURITY-CONSIDERATIONS.md),
  [decisions](docs/specs/DECISIONS.md)
- [File formats used by the CLI](docs/FORMATS.md): key files, HMAC key files, emit specs,
  bundle naming
- [Lexicon](docs/LEXICON.md), [architecture overview](docs/architecture/OVERVIEW.md),
  [trust model](docs/architecture/TRUST_MODEL.md)
- Packages: [Python](src/python/README.md), [TypeScript](src/typescript/README.md)
- Release provenance: [design](provenance/DESIGN.md) and
  [scripts](scripts/provenance/README.md)

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).
Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Changes are
listed in [CHANGELOG.md](CHANGELOG.md).

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
