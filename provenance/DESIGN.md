# Release Provenance Design

## 1. Purpose and Scope

The first release of this project ships with the provenance of how it was built: a chain of
CPL v0.2 records, from a genesis record grounded in the repository's starting state, through
operator decisions, card work done by agents, reviews, test runs and merges, to a release
record that binds the exact bytes of each published artifact (the Python wheel, the npm
tarball). This file is the design of that chain, normative for this repository, and of the
provenance/ directory that will hold its records, keys and bundles. Later changes implement
the design (an operator genesis script, live emission tooling, bundling at release); this
file defines the design only.

The chain is a chain of CPL v0.2 records. What a record says — the record model (CPL section
3, including input_refs at 3.3, integrity and signature at 3.6, the examples at 3.8, and
extensions and x-hcpl-retroactive at 3.9) — is normative in
[CPL.md](../docs/specs/CPL.md); chaining (section 4, retroactive records at 4.3 and the
verification algorithm at 4.5) and bundles (section 5, verifying a bundle at 5.4) are
normative there as well. How a record is made exact and tamper-evident — canonicalization
and hashing (PEL section 3, the record hash at 3.4), signing (PEL section 4, the signer
versus the producer at 4.1, key_id at 4.2, the signing input at 4.3), verification and the
key file (PEL section 5, the key file at 5.1) — is normative in
[PEL.md](../docs/specs/PEL.md); the trusted-timestamp member integrity.signature.timestamp_token
is defined at PEL section 7. The operator decisions D1 to D18 and the Amendments in
[DECISIONS.md](../docs/specs/DECISIONS.md) fix the custody, vocabulary and privacy rules the
chain follows, and the claims and non-claims in [CLAIMS.md](../docs/CLAIMS.md) bound what a
verifier can and cannot conclude from it.

## 2. Conventions

This document uses plain declarative English and none of the RFC 2119 keywords: the RFC 2119
words (their uppercase forms) do not appear anywhere in this document, and the plain
statements it makes are the rules. This document is normative for this repository's release
chain only; where it differs from CPL.md or PEL.md, those two files govern. Decision
identifiers (D1 to D18) and spec section numbers are cited freely; card keys appear only as
record data (for example an ask ref_id of the form ask:<card key>, or the key member of the
extension described below).

Records use only the v0.2 vocabulary of D9: the producer_type values local_llm, external_llm,
tool, orchestrator, agent and human; the operation values generate, summarize, translate,
plan, route, compose, retrieve, edit, review, verify, build, publish and decide; and the
ref_type values cpl_record, user_input, memory, document, tool_result, artifact and
attestation.

One repository extension carries all release-chain metadata: x-hornet-release. The vendor
segment is hornet, because the segment hcpl is reserved for the specification itself (CPL
3.9). Every release-chain record carries exactly this one extension, and its value is an
object with exactly two members:

- step: one of genesis, decision, run, work, review, verify, merge, build, release.
- key: a non-empty string: the card key, a decision identifier D1 through D18, or
  amendment-<n> for an Amendments paragraph (n counted from 1 in document order), the word
  genesis, or the artifact file name.

A validator that does not know x-hornet-release reports it as unknown_extension, a warning
only; validity is unaffected.

Producer naming (origin.producer_id) is fixed so that a record never names a machine:

- the operator is the pseudonym operator (D16);
- agents are <role>:<model id> with real model identifiers, for example
  build-agent:qwen3.8-27b-nvfp4-ninfer and review-agent:<model id>;
- tools use their package names (pytest, jest, python-build, npm);
- the orchestrator is build-orchestrator (the build orchestrator).

Machine identifiers (such as the names of machines) never appear in a record.
origin.execution_environment is local for operator machines and remote for CI; the other
vocabulary values are unused by this chain.

## 3. Record Shapes

This section gives the shape of each record in the release chain: producer_type and
operation, producer_id, the input_refs in order (with ref_type, the ref_id form and the
hash rule), the content (defined byte-for-byte in section 4), and the signer. Every record
carries the x-hornet-release extension with the step named here and the key given by the
rules of section 2, and its hashes follow [PEL.md](../docs/specs/PEL.md) section 3: a
cpl_record input_ref carries the referenced record's record_hash, and every other input_ref
carries the H of the exact bytes of the referenced input.

### 3.1 Genesis

- producer_type / operation: human / decide.
- producer_id: operator.
- Signer: the operator key.
- Inputs, in order:
  1. ref_type artifact, ref_id tree:<baseline commit>: the baseline commit is the 40-hex-digit
     git commit the release chain starts from, and the hash is the hash of the tree manifest
     of the baseline commit (recipe in section 4).
  2. ref_type document, ref_id review-report:2026-09-21: the 2026-09-21 review report.
  3. ref_type document, ref_id program-plan: the program plan.

  The review report and the plan are inputs by content hash only: their hashes bind the
  bytes, and the bytes need not be published.
- Content: the genesis statement, hashed over the JCS bytes (PEL section 2) of an object
  with exactly two members: baseline_commit (the 40 hex digits of the baseline commit) and
  statement (the genesis statement, text).
- The genesis record has no cpl_record input: it is the root of the chain. Its content and
  inputs are supplied by an operator script; this document defines their shape only, and
  the script is a later implementation.

### 3.2 Decision

- producer_type / operation: human / decide.
- producer_id: operator.
- Signer: the operator key.
- One record per decision, D1 to D18, and one per paragraph of the Amendments section of
  DECISIONS.md; the x-hornet-release key is the decision identifier or amendment-<n> (n
  counted from 1 in document order).
- Inputs, in order: the genesis record; a document input for [DECISIONS.md](../docs/specs/DECISIONS.md)
  at the recording commit (ref_id DECISIONS.md@<recording commit>); and, for an amendment,
  the decision records it refines.
- Content: the DECISIONS.md table row of Dn, or the amendment's paragraph lines (recipe in
  section 4).
- Decisions confirmed before live emission is on are recorded as retroactive records
  (section 8).

### 3.3 Run

- producer_type / operation: orchestrator / route.
- producer_id: build-orchestrator.
- Signer: the harness key.
- One record per build graph run.
- Inputs, in order: the card ask as a document input, ref_id ask:<card key>.
- Content: the result payload bytes, exactly as the build orchestrator returned them (the
  run's output is that payload).
- context.provider_refs carries exactly one entry with provider build-orchestrator and
  request_id the run identifier, for correlation with the orchestrator's logs (for a
  retroactive run whose request identifier was not preserved, see section 8).

### 3.4 Card Work

- producer_type / operation: agent / edit (or generate when the card only creates new
  files).
- producer_id: build-agent:<model id> with the real model identifier.
- Signer: the harness key.
- context.models_used lists the model as model_id@version.
- Inputs, in order: the ask document; the run record; the decision records the card depends
  on; the work records of the cards in the card's after list; and the record of its base
  state (the merge record of the merge commit's first parent, or the genesis record for the
  baseline).
- Content: the patch bytes of the card's squash merge (recipe in section 4).

### 3.5 Review and Verify

- Review. producer_type / operation: agent / review; producer_id review-agent:<model id>;
  signed by the harness. Inputs, in order: the work record, the run record. Content: the
  review report bytes.
- Verify. producer_type / operation: tool / verify; producer_id the test tool's package name
  (pytest for the Python suite, jest for the TypeScript suite); signed by the harness.
  Inputs, in order: the work records it tested. Content: the JUnit XML report bytes.
- Both records are signed by the harness when emitted live; when emitted retroactively
  (section 8) they are signed by the operator.

### 3.6 Merge

- producer_type / operation: human / decide.
- producer_id: operator.
- Signer: the operator key.
- Inputs, in order: the merge record of the first parent (the merge record of the merge
  commit's first parent, or the genesis record for the baseline); the work record; its
  review and verify records.
- Content: the tree manifest of the merge commit (recipe in section 4).
- Chaining each merge to the previous one makes every card reachable from the release
  commit: the merge chain is a spine from the genesis record to the release commit.

### 3.7 Build

- producer_type / operation: tool / build.
- producer_id: the build tool's package name (python-build for the wheel, npm for the
  tarball).
- execution_environment: remote (the build ran in CI).
- Signer: the operator key, after the operator checks the CI's SLSA provenance (D12).
- Inputs, in order: the merge record of the release commit; the SLSA provenance attestation
  (ref_type attestation, hash of the attestation bytes as downloaded); the CI verify
  records when present.
- Content: the artifact bytes.

### 3.8 Release

- producer_type / operation: human / publish.
- producer_id: operator.
- Signer: the operator key.
- One record per published artifact; it is the terminal record of that artifact's bundle.
- Inputs, in order: the build record.
- Content: the artifact bytes. Because the content is the artifact itself, the release
  record's content_hash equals the bundle subject content hash (CPL 4.2 and the steps 9
  and 10 of the chain verification algorithm at CPL 4.5).

## 4. Content Recipes

Every content and every non-record input is hashed per PEL section 3 over its exact bytes,
never re-serialized: the bytes a recipe names are the bytes that were delivered, and H is
computed over them.

- tree manifest of a commit C. For every blob of the tree of C (regular files, executables
  and symlinks, whose blob bytes are the link target) whose path is not under provenance/,
  one line: the 64 lowercase hex digits of the SHA-256 of the blob bytes, two spaces, the
  path, LF. Lines are sorted by path in byte order; the result is UTF-8; an empty tree
  gives empty bytes. Excluding provenance/ is what makes committing records afterwards
  non-circular: the manifest of a later commit cannot depend on records that record that
  commit.
- patch of a squash merge M. The stdout bytes of git diff --binary --no-color --no-ext-diff
  --no-textconv --no-renames --full-index -U3 --diff-algorithm=myers <P> <M> -- .
  ':(exclude)provenance', where P is M's first parent, run with GIT_CONFIG_GLOBAL=/dev/null
  and GIT_CONFIG_NOSYSTEM=1. These bytes depend on the git implementation (the diff
  algorithm is pinned, but the implementation is not), which is why the merge record also
  binds the version-independent tree manifest of the merge commit: the manifest is
  re-derivable from any git, and the patch is the human-readable evidence.
- ask. The UTF-8 bytes of the ask exactly as submitted, no newline added.
- decision. The DECISIONS.md table row of Dn, from its leading | to its trailing |, UTF-8,
  without line terminator. An amendment: its paragraph lines joined by LF, without a
  trailing LF.
- run payload, review report, JUnit report, SLSA attestation, artifact. The bytes as
  delivered: the payload exactly as the build orchestrator returned it, the report exactly
  as written, the attestation exactly as downloaded, and the artifact exactly as built.

## 5. What Is Not Recorded

The chain is publishable because it carries no sensitive material in the clear:

- no prompt beyond the ask's hash: the ask is bound as a document input by its hash;
- no chain-of-thought and no reasoning of any model;
- no secret: no private key, no token, no environment variable;
- no machine identifiers of any kind;
- no personal data in the clear (D16); human producer and signer identifiers are the
  pseudonyms of section 2.

The fields input_hash and system_prompt_hash are omitted from every record of this chain:
the ask is bound as a document input, and the prompts a harness wraps around it are not
recorded at all. This matters because of the dictionary-attack risk of unkeyed hashes
(D5): an unkeyed hash of short, guessable text can be recovered by trying candidates, so
CPL's mitigation for prompt text is keyed hashing, hmac-sha256 with a hash_key_id (D15,
PEL section 3.6), whose key can be destroyed to make the hashes unlinkable. The ask is
bound unkeyed on purpose: it is long, high-entropy text, and the dictionary attack that
D5 describes does not apply to it, while an unkeyed hash keeps the ask checkable by anyone
who holds the ask's bytes. The non-claims of CLAIMS.md state the same limit in public:
the chain proves what the signers attested, and no more.

## 6. Signers and Keys

The chain uses the pinned-key trust of D12 and PEL section 5: two Ed25519 roles, with
signer_id operator and signer_id harness; the ci role of the D12 key set is not used.

- The operator key signs the genesis, decision, merge, build and release records, and
  every retroactive record: the harness did not observe work done before live emission, so
  it does not sign that work.
- The harness key signs the live run, work, review and verify records.

The signer is not the producer (PEL 4.1): signer_id attests "I observed producer_id
produce this". A harness-signed work record says the harness observed the named
build-agent:<model id> produce the patch; it does not say the harness wrote it, and it
does not say which model the agent used beyond what origin and context carry.

Only public keys are pinned, in provenance/keys.json, a key file per PEL section 5 (5.1).
Its entries carry signer_id (so a key cannot sign as the other role; a key file that let
one key sign as both roles would blur the custody rules above) and not_before; key_id is
derived from each public key per PEL 4.2. The two entries, in outline (shown as text, not
a record):

```text
[
  {
    "key_id": "ed25519:<base64url of SHA-256 of the operator public key>",
    "algorithm": "ed25519",
    "public_key": "<base64url of the operator public key>",
    "signer_id": "operator",
    "not_before": "2026-09-22T00:00:00.000Z"
  },
  {
    "key_id": "ed25519:<base64url of SHA-256 of the harness public key>",
    "algorithm": "ed25519",
    "public_key": "<base64url of the harness public key>",
    "signer_id": "harness",
    "not_before": "2026-09-22T00:00:00.000Z"
  }
]
```

Private keys are generated offline and never enter the repository: no private key material
lives anywhere under provenance/ or in any other repository file. The signing tools read
their private key paths from the environment variables HCPL_OPERATOR_KEY_FILE and
HCPL_HARNESS_KEY_FILE and never print them. Revocation is removal of the entry from the
key file (PEL 5.2).

## 7. Trusted Timestamps

integrity.signature.timestamp_token is optional (PEL section 7, the D17 amendment that
moves the token out of extensions and into the signature): the operator obtains an
RFC 3161 token for the build and release records when a time-stamping authority is
available, and leaves the member absent otherwise. The token dates the signature: its
imprint is over the 64 raw signature bytes (PEL section 7.3), the token sits outside both
record_hash and the signing input, and it can be stripped and the record still verifies —
a relying party that needs trusted time applies its own policy to require a valid token.
On a retroactive record the token dates only the recording (the signing that created the
record from old evidence), not the event the record describes.

## 8. Retroactive Records

Work done before live emission is recorded by the operator's genesis script as retroactive
records (D13, CPL 3.9 and 4.3). The script adds the extension x-hcpl-retroactive with
exactly two members:

```text
"x-hcpl-retroactive": {"source": "git+board", "recorded_at": "<timestamp of the recording>"}
```

source names the evidence (git and the card metadata on the board), and recorded_at is
when the record was made. The three times of such a record are distinct and ordered:
timestamp_utc is the event time taken from the evidence (the merge commit time, the card
metadata), recorded_at is when the record was made, and signed_at is not earlier than
recorded_at. Every retroactive record is signed by the operator key, since the harness did
not observe the past work (section 6).

When the genesis script records a past build graph run as a retroactive run record and the
run's original request identifier was not preserved, it omits context.provider_refs (there
is no request_id to carry) and says in the record's description that the request identifier
was not preserved.

What such a record proves: the operator attested, at signing time, to evidence that git
and the card metadata hold, and the record binds the exact bytes it names (its content and
every input by hash). What it does not prove: which model produced the work; when the work
happened beyond git's forgeable commit times; that the evidence was not edited before
recording; or completeness of the evidence. Verifiers list retroactive records in the
report's retroactive_records and never hide them (CPL 4.3).

## 9. Bundles and Verification

The unit of publication is the artifact, and one bundle per published artifact is
produced (CPL 5.2 allows one subject per bundle):

- subject: name is the artifact file name (for example hornet_cpl-0.2.0-py3-none-any.whl
  or hornet-cpl-0.2.0.tgz), and content_hash is H(artifact bytes), which equals the
  release record's content_hash, because the release record's content is the artifact.
- records: the release record and its complete ancestry in topological order (Kahn's
  algorithm, ties broken by record_id), produced by hornet-cpl bundle.
- keys[]: informational only (a copy of the pinned public keys for convenience); verifiers
  never take trust from it.

A third party obtains provenance/keys.json from the tagged repository and never trusts
keys carried inside the bundle. Verification is then a single command (CPL 5.4):

```text
hornet-cpl verify-chain --bundle <artifact file name>.provenance.json --keys provenance/keys.json --artifact <artifact file name>
```

It exits with status 0 if and only if the report's valid is true. The report lists
retroactive_records (the record_ids of the retroactive records, in order). A verifier can
re-derive the artifact binding (H(artifact bytes) against the subject), every record
hash, the chain linkage and signatures, and the topological and ancestry structure, all
without any producer infrastructure. What it cannot check without the referenced bytes:
the documents bound only by hash (the ask, the review report, the plan, the
DECISIONS.md snapshot) — their hashes verify only against the bytes of whoever holds
them.

## 10. Directory Layout and Naming

- provenance/DESIGN.md: this file.
- provenance/keys.json: the pinned public keys only; no private key material anywhere in
  the repository (private keys live on the operator's machine, addressed by the
  HCPL_OPERATOR_KEY_FILE and HCPL_HARNESS_KEY_FILE paths).
- provenance/records/<uuid>.json: one record per file, named by the record_id without the
  cpl: prefix, UTF-8 JSON, one record's full JSON object per file.
- provenance/bundles/<artifact file name>.provenance.json: the bundle output for each
  published artifact (for example hornet_cpl-0.2.0-py3-none-any.whl.provenance.json), also
  attached to the release on the package registry and the repository release page.

Records under provenance/ are excluded from patches and tree manifests (section 4): the
'provenance' pathspec of the patch recipe and the provenance/ exclusion of the tree
manifest keep the chain from binding its own future bytes.

## 11. Example Chain

The examples below are complete CPL v0.2 records in topological order (every parent before
its children), forming one chain whose last record is a release record and of which every
other example is an ancestor. They are signed with the published RFC 8032 section 7.1
TEST 1 key (as operator) and TEST 2 key (as harness), which are never used for the real
chain, and the content and input bytes they bind are placeholders. Every record carries
the x-hornet-release extension with its step and key; the decision record is retroactive
(x-hcpl-retroactive, source git+board), signed by the operator with a signed_at not
earlier than its recorded_at, and none of the records carries a timestamp_token.

```json
{
  "cpl_version": "0.2",
  "record_id": "cpl:3f2a7c91-5b0e-4d6a-9c1f-0a2b3c4d5e6f",
  "timestamp_utc": "2026-09-22T09:00:00.000Z",
  "origin": {
    "producer_type": "human",
    "producer_id": "operator",
    "producer_version": "genesis-script@v1",
    "execution_environment": "local"
  },
  "input_refs": [
    {
      "ref_type": "artifact",
      "ref_id": "tree:3a5f1c9e8d2b406f1a7e5c3b9d0f2a4e6c8b1d3f",
      "hash": "sha256:f356276369ae7f9037d0b5b5e440813a3411896121d064a29f975ef2b9b81c87"
    },
    {
      "ref_type": "document",
      "ref_id": "review-report:2026-09-21",
      "hash": "sha256:29eb5390fd04deac930d9cd472751e90edc4a90944f45812015664e3af5e533f"
    },
    {
      "ref_type": "document",
      "ref_id": "program-plan",
      "hash": "sha256:50330a8901c70e033ba6ee256e85a83308366b3c422af4b5851d466a1521c9ce"
    }
  ],
  "transformation": {
    "operation": "decide",
    "parameters_hash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "description": "Genesis statement grounding the release chain in the baseline commit"
  },
  "integrity": {
    "content_hash": "sha256:73deeebcc2b98de589c6804c4fd720dca76e4aba857e95dae81f6c520f3ae7dd",
    "record_hash": "sha256:7144c4db18af05f3c4fc20bcfecbfddc32e0c3af2acb6fe6aec85f62574f3bd2",
    "signature": {
      "algorithm": "ed25519",
      "key_id": "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk",
      "signer_id": "operator",
      "signed_at": "2026-09-22T09:00:00.250Z",
      "value": "gU0zR7RdrNQTMKeByLIJSU--b3YWL2Y75K5uDiKQFTw9Q0zeubF0PO_vYIBR7z1aIUNUkXSDTmT6Cc7_bXzLCw"
    }
  },
  "extensions": {
    "x-hornet-release": {
      "step": "genesis",
      "key": "genesis"
    }
  },
  "context": {
    "planning_docs": [
      "program-plan"
    ]
  }
}
```

```json
{
  "cpl_version": "0.2",
  "record_id": "cpl:7b1e0d2c-8a4f-4e5b-b3d7-1f2e3d4c5b6a",
  "timestamp_utc": "2026-09-22T10:00:00.000Z",
  "origin": {
    "producer_type": "human",
    "producer_id": "operator",
    "producer_version": "decisions-log@v1",
    "execution_environment": "local"
  },
  "input_refs": [
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:3f2a7c91-5b0e-4d6a-9c1f-0a2b3c4d5e6f",
      "hash": "sha256:7144c4db18af05f3c4fc20bcfecbfddc32e0c3af2acb6fe6aec85f62574f3bd2"
    },
    {
      "ref_type": "document",
      "ref_id": "DECISIONS.md@recording-commit",
      "hash": "sha256:771587a9ff03b548b1e126c64f86803c251926ec7ebaa0d1e50a480fb0350a9b"
    }
  ],
  "transformation": {
    "operation": "decide",
    "parameters_hash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "description": "Operator decision D9 (vocabulary) as recorded in DECISIONS.md"
  },
  "integrity": {
    "content_hash": "sha256:28d3aa23a67bd7ffd6856ee19c77d271e24fc76359273607ddbad0d7e42ced1f",
    "record_hash": "sha256:55be7dd69586f2536a91efd01390c0e9879f2e3b15799647a35e6c9f7fc259c7",
    "signature": {
      "algorithm": "ed25519",
      "key_id": "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk",
      "signer_id": "operator",
      "signed_at": "2026-09-22T12:00:00.250Z",
      "value": "cRFxMh3HSraHwEHOl83eL-_HjXmIZE_pl47JgeJ4CTkHF3Ue1aVFMP73ilOOcD-jnVqUccRz9TFcORHcAI04CA"
    }
  },
  "extensions": {
    "x-hornet-release": {
      "step": "decision",
      "key": "D9"
    },
    "x-hcpl-retroactive": {
      "source": "git+board",
      "recorded_at": "2026-09-22T12:00:00.000Z"
    }
  }
}
```

```json
{
  "cpl_version": "0.2",
  "record_id": "cpl:9c4f2e1a-6d3b-4a7c-8e5f-2b3c4d5e6f7a",
  "timestamp_utc": "2026-09-22T14:00:00.000Z",
  "origin": {
    "producer_type": "orchestrator",
    "producer_id": "build-orchestrator",
    "producer_version": "build-orchestrator@v1",
    "execution_environment": "local"
  },
  "input_refs": [
    {
      "ref_type": "document",
      "ref_id": "ask:HCPL-85-1",
      "hash": "sha256:84cade4ae71890e3adc833836fb251d6fa812f173a8f347603a5f6e6463b8bfb"
    }
  ],
  "transformation": {
    "operation": "route",
    "parameters_hash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "description": "One build graph run of card HCPL-85-1"
  },
  "integrity": {
    "content_hash": "sha256:b94a60643b2fe95d07d6c4deb76e1de5dc93251a09277850bc17c65956d12b82",
    "record_hash": "sha256:2206f4b65a63646c59c0d8bd10f10052a41e89a06f7b2e7861f13870f9366a71",
    "signature": {
      "algorithm": "ed25519",
      "key_id": "ed25519:OfcT0KZEJT8EUpQhufUbmwiXnQgpWVnE85kO5hf1E58",
      "signer_id": "harness",
      "signed_at": "2026-09-22T14:00:00.250Z",
      "value": "rZ-G7Pd__GbPq10ZWm3YEyJpFrc_X5tSgdK-LKxx1GHauxpCSKWG_3PStRb6gKrxAHqXUUxntBVMrpvr50yCCw"
    }
  },
  "extensions": {
    "x-hornet-release": {
      "step": "run",
      "key": "HCPL-85-1"
    }
  },
  "context": {
    "provider_refs": [
      {
        "provider": "build-orchestrator",
        "request_id": "run-85-1-0001"
      }
    ]
  }
}
```

```json
{
  "cpl_version": "0.2",
  "record_id": "cpl:5e8d1f3c-2a9b-4c6e-a1d4-3c4d5e6f7a8b",
  "timestamp_utc": "2026-09-22T14:30:00.000Z",
  "origin": {
    "producer_type": "agent",
    "producer_id": "build-agent:qwen3.8-27b-nvfp4-ninfer",
    "producer_version": "qwen3.8-27b-nvfp4-ninfer@2026.09",
    "execution_environment": "local"
  },
  "input_refs": [
    {
      "ref_type": "document",
      "ref_id": "ask:HCPL-85-1",
      "hash": "sha256:84cade4ae71890e3adc833836fb251d6fa812f173a8f347603a5f6e6463b8bfb"
    },
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:9c4f2e1a-6d3b-4a7c-8e5f-2b3c4d5e6f7a",
      "hash": "sha256:2206f4b65a63646c59c0d8bd10f10052a41e89a06f7b2e7861f13870f9366a71"
    },
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:7b1e0d2c-8a4f-4e5b-b3d7-1f2e3d4c5b6a",
      "hash": "sha256:55be7dd69586f2536a91efd01390c0e9879f2e3b15799647a35e6c9f7fc259c7"
    },
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:3f2a7c91-5b0e-4d6a-9c1f-0a2b3c4d5e6f",
      "hash": "sha256:7144c4db18af05f3c4fc20bcfecbfddc32e0c3af2acb6fe6aec85f62574f3bd2"
    }
  ],
  "transformation": {
    "operation": "edit",
    "parameters_hash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "description": "Card work of HCPL-85-1: the patch bytes of the squash merge"
  },
  "integrity": {
    "content_hash": "sha256:a0d1d24537400a93c0fef34bda4b29f3359964bb7648654067df3a63c8bbe188",
    "record_hash": "sha256:b45948d5a2503b28028ec59cd2c0394526a34d69978468dfb7a14cf7e407a332",
    "signature": {
      "algorithm": "ed25519",
      "key_id": "ed25519:OfcT0KZEJT8EUpQhufUbmwiXnQgpWVnE85kO5hf1E58",
      "signer_id": "harness",
      "signed_at": "2026-09-22T14:30:00.250Z",
      "value": "s0DzOje86GtyxfO78RV8u6DSNLv-F9ORm7r8RTD43QmKGL3vstDLt9_Q5b-dnKLXHgInp0lNEdPWybLHOcXtAQ"
    }
  },
  "extensions": {
    "x-hornet-release": {
      "step": "work",
      "key": "HCPL-85-1"
    }
  },
  "context": {
    "models_used": [
      "qwen3.8-27b-nvfp4-ninfer@2026.09"
    ]
  }
}
```

```json
{
  "cpl_version": "0.2",
  "record_id": "cpl:1a6c9e4f-7d2b-4e8c-9f3a-4d5e6f7a8b9c",
  "timestamp_utc": "2026-09-22T15:00:00.000Z",
  "origin": {
    "producer_type": "agent",
    "producer_id": "review-agent:placeholder-review-model",
    "producer_version": "placeholder-review-model@2026.09",
    "execution_environment": "local"
  },
  "input_refs": [
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:5e8d1f3c-2a9b-4c6e-a1d4-3c4d5e6f7a8b",
      "hash": "sha256:b45948d5a2503b28028ec59cd2c0394526a34d69978468dfb7a14cf7e407a332"
    },
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:9c4f2e1a-6d3b-4a7c-8e5f-2b3c4d5e6f7a",
      "hash": "sha256:2206f4b65a63646c59c0d8bd10f10052a41e89a06f7b2e7861f13870f9366a71"
    }
  ],
  "transformation": {
    "operation": "review",
    "parameters_hash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "description": "Review of the HCPL-85-1 card work"
  },
  "integrity": {
    "content_hash": "sha256:372a3b4f42e131e993eda84fa9e6a803c17942115080cd3bf22852cea768b773",
    "record_hash": "sha256:2c396c2d7f0658bd2f4843bf9a51c0f9924dddc0d52559a5bcfc55a46bcd3780",
    "signature": {
      "algorithm": "ed25519",
      "key_id": "ed25519:OfcT0KZEJT8EUpQhufUbmwiXnQgpWVnE85kO5hf1E58",
      "signer_id": "harness",
      "signed_at": "2026-09-22T15:00:00.250Z",
      "value": "llmSsFtXGg8_ABDWEamCtxcCYiEd2XJwo-VIeDcShDSlGu_UY9rzOOrQpprhEp2a_qD_d18ruo8ATva6ceJuBA"
    }
  },
  "extensions": {
    "x-hornet-release": {
      "step": "review",
      "key": "HCPL-85-1"
    }
  },
  "context": {
    "models_used": [
      "placeholder-review-model@2026.09"
    ]
  }
}
```

```json
{
  "cpl_version": "0.2",
  "record_id": "cpl:6d3b8f2e-1c4a-4b7d-8e2f-5e6f7a8b9c0d",
  "timestamp_utc": "2026-09-22T15:15:00.000Z",
  "origin": {
    "producer_type": "tool",
    "producer_id": "pytest",
    "producer_version": "pytest@8.3.4",
    "execution_environment": "local"
  },
  "input_refs": [
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:5e8d1f3c-2a9b-4c6e-a1d4-3c4d5e6f7a8b",
      "hash": "sha256:b45948d5a2503b28028ec59cd2c0394526a34d69978468dfb7a14cf7e407a332"
    }
  ],
  "transformation": {
    "operation": "verify",
    "parameters_hash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "description": "Test run of the HCPL-85-1 card work (JUnit XML report)"
  },
  "integrity": {
    "content_hash": "sha256:d1197b551312dd1515f9d064196fda766ee09f0cbd02a9a8ce0349d7b54b547c",
    "record_hash": "sha256:43609cf98d48a6ab7ccf56295a1259db933411e97012fffed2c47b0c56c712af",
    "signature": {
      "algorithm": "ed25519",
      "key_id": "ed25519:OfcT0KZEJT8EUpQhufUbmwiXnQgpWVnE85kO5hf1E58",
      "signer_id": "harness",
      "signed_at": "2026-09-22T15:15:00.250Z",
      "value": "2Wj08aOlDm7YvxR1DCNmxHifpOt873qh-E4-g6S5cCtoRHt7W9CbWTzCw8QwpggXs5qTCsr-KYwBSqybXT4lCw"
    }
  },
  "extensions": {
    "x-hornet-release": {
      "step": "verify",
      "key": "HCPL-85-1"
    }
  },
  "context": {
    "tools_invoked": [
      "pytest@8.3.4"
    ]
  }
}
```

```json
{
  "cpl_version": "0.2",
  "record_id": "cpl:2c9e5a1d-8f3b-4d6c-a2e9-6f7a8b9c0d1e",
  "timestamp_utc": "2026-09-22T16:00:00.000Z",
  "origin": {
    "producer_type": "human",
    "producer_id": "operator",
    "producer_version": "git@2.45.0",
    "execution_environment": "local"
  },
  "input_refs": [
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:3f2a7c91-5b0e-4d6a-9c1f-0a2b3c4d5e6f",
      "hash": "sha256:7144c4db18af05f3c4fc20bcfecbfddc32e0c3af2acb6fe6aec85f62574f3bd2"
    },
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:5e8d1f3c-2a9b-4c6e-a1d4-3c4d5e6f7a8b",
      "hash": "sha256:b45948d5a2503b28028ec59cd2c0394526a34d69978468dfb7a14cf7e407a332"
    },
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:1a6c9e4f-7d2b-4e8c-9f3a-4d5e6f7a8b9c",
      "hash": "sha256:2c396c2d7f0658bd2f4843bf9a51c0f9924dddc0d52559a5bcfc55a46bcd3780"
    },
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:6d3b8f2e-1c4a-4b7d-8e2f-5e6f7a8b9c0d",
      "hash": "sha256:43609cf98d48a6ab7ccf56295a1259db933411e97012fffed2c47b0c56c712af"
    }
  ],
  "transformation": {
    "operation": "decide",
    "parameters_hash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "description": "Squash merge of HCPL-85-1; content is the tree manifest of the merge commit"
  },
  "integrity": {
    "content_hash": "sha256:5c4189f3068cff784014f166a8fa103d25e8c77b3e33ea5dfac324a33bcc5fa8",
    "record_hash": "sha256:7e4de104e1fcd097186605c9eea9fc512903328ef7f9152ce1140e8e296b1ddb",
    "signature": {
      "algorithm": "ed25519",
      "key_id": "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk",
      "signer_id": "operator",
      "signed_at": "2026-09-22T16:00:00.250Z",
      "value": "En4siksppWhimroK8NnZGKf8YNdn78yGxTHI97nCmlHuVHiax3UoyxaZqmYxnQDgPgTTUsivR2ISCC5AxY-JAA"
    }
  },
  "extensions": {
    "x-hornet-release": {
      "step": "merge",
      "key": "HCPL-85-1"
    }
  }
}
```

```json
{
  "cpl_version": "0.2",
  "record_id": "cpl:8f3b6d2c-4e1a-4c8b-9d5f-7a8b9c0d1e2f",
  "timestamp_utc": "2026-09-23T08:00:00.000Z",
  "origin": {
    "producer_type": "tool",
    "producer_id": "python-build",
    "producer_version": "python-build@1.2.2",
    "execution_environment": "remote"
  },
  "input_refs": [
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:2c9e5a1d-8f3b-4d6c-a2e9-6f7a8b9c0d1e",
      "hash": "sha256:7e4de104e1fcd097186605c9eea9fc512903328ef7f9152ce1140e8e296b1ddb"
    },
    {
      "ref_type": "attestation",
      "ref_id": "slsa:hornet-cpl-0.2.0",
      "hash": "sha256:532f3c0250f7590f5655d3881e3ed2054c511ec845ab43e8046609b360fd85ee"
    },
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:6d3b8f2e-1c4a-4b7d-8e2f-5e6f7a8b9c0d",
      "hash": "sha256:43609cf98d48a6ab7ccf56295a1259db933411e97012fffed2c47b0c56c712af"
    }
  ],
  "transformation": {
    "operation": "build",
    "parameters_hash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "description": "Python wheel built by CI; SLSA attestation checked before emission"
  },
  "integrity": {
    "content_hash": "sha256:53576f219df8561e29e9d7626146bbc1a04b03d810da335ca05f2a2617f4e6a8",
    "record_hash": "sha256:f7f20063e28b2cc1feac00d43188f64c721dec6090be5c47d562a30ae6399cda",
    "signature": {
      "algorithm": "ed25519",
      "key_id": "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk",
      "signer_id": "operator",
      "signed_at": "2026-09-23T08:00:00.250Z",
      "value": "BqeEmlMlyEWZe9t0VgLfc0XRzJ-_KkZYM-4zfD1atnnXIN7Vxx-2TR7FXjDNn1_odIVDIeefDkZnoRX0W-ydAg"
    }
  },
  "extensions": {
    "x-hornet-release": {
      "step": "build",
      "key": "hornet_cpl-0.2.0-py3-none-any.whl"
    }
  }
}
```

```json
{
  "cpl_version": "0.2",
  "record_id": "cpl:4e1a9c7f-3b8d-4f2a-8c4e-8b9c0d1e2f3a",
  "timestamp_utc": "2026-09-23T09:00:00.000Z",
  "origin": {
    "producer_type": "human",
    "producer_id": "operator",
    "producer_version": "release-manifest@v1",
    "execution_environment": "local"
  },
  "input_refs": [
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:8f3b6d2c-4e1a-4c8b-9d5f-7a8b9c0d1e2f",
      "hash": "sha256:f7f20063e28b2cc1feac00d43188f64c721dec6090be5c47d562a30ae6399cda"
    }
  ],
  "transformation": {
    "operation": "publish",
    "parameters_hash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "description": "Published artifact; content hash equals the bundle subject content hash"
  },
  "integrity": {
    "content_hash": "sha256:53576f219df8561e29e9d7626146bbc1a04b03d810da335ca05f2a2617f4e6a8",
    "record_hash": "sha256:6da83d973b37fe0e3c2a85bbd1304a9b6a05ee8dd6fda9a45b86f80066c543e3",
    "signature": {
      "algorithm": "ed25519",
      "key_id": "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk",
      "signer_id": "operator",
      "signed_at": "2026-09-23T09:00:00.250Z",
      "value": "ZgymPPavCrrqjJqYmAZVb6RbtPnUEpnYi-BUBSEmNp_bdRKEGZRTeBdWGpXD3qaQ8vO1SRdN72kudJPBLwujBA"
    }
  },
  "extensions": {
    "x-hornet-release": {
      "step": "release",
      "key": "hornet_cpl-0.2.0-py3-none-any.whl"
    }
  }
}
```


## 12. Limitations and Non-Claims

The chain has limits, and the non-claims of [CLAIMS.md](../docs/CLAIMS.md) are published
beside the claims on purpose:

- A chain does not prove a model ran. It proves that a trusted signer attested to the
  record; the signer is not the producer, and a harness-signed record attests an
  observation, not the model's interior.
- signed_at is not a trusted time: it is the signer's claim, and trusted time comes only
  from the optional RFC 3161 token (section 7).
- Documents bound only by hash (the ask, the review report, the plan, the DECISIONS.md
  snapshot) are checkable only by holders of their bytes.
- A chain supports evidence for how the release was made (the D18 wording: it supports
  evidence for, and is never stated to comply with, any obligation), and nothing here is
  a conformity assessment; CPL signatures are not eIDAS qualified electronic signatures or
  seals, and CPL is not an in-content watermark.
