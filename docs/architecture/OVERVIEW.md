# HORNET CPL Architecture Overview

This document is informative. It describes what the v0.2 specification defines; the
normative text lives in [CPL.md](../specs/CPL.md) and [PEL.md](../specs/PEL.md).
The Python and TypeScript SDKs are being aligned with v0.2; where this document and
the specs differ, the specs govern.

## 1. What HORNET CPL Is

HORNET CPL is a provenance receipt format for AI work. Each meaningful step of that
work emits a JSON record that says who produced an output, from which hash-bound
inputs, by which operation, and what the output's content hashes to. Records carry an
optional Ed25519 signature, chain into a directed acyclic graph, and verify offline —
without the producer's systems, its prompts, or any network access.

The design rests on five pillars:

- model-agnostic: one format for local models, hosted APIs, agents and people
- provider-agnostic: the format does not depend on any vendor's infrastructure
- tool-agnostic: tool calls, retrievals and build outputs are first-class inputs
- privacy-preserving: records exclude prompts, chain-of-thought and personal data by
  design; what is carried instead is hashes
- cryptographically verifiable: SHA-256 hashes bind every input and output, and a
  signature attests to the whole record

## 2. Layers: HORNET, CPL and PEL

| Layer | Role |
|---|---|
| HORNET | The framework: Hierarchical Origin & Reasoning Network for Encoded Traceability. It provides the overall context in which provenance records are produced and verified. |
| CPL | The Coordinate Provenance Layer: what a record says, how records chain, bundles, and validation. Defined in [CPL.md](../specs/CPL.md). |
| PEL | The Provenance Encoding Layer: canonical bytes (RFC 8785 JCS), hashing, the signing input, encodings, and verification. Defined in [PEL.md](../specs/PEL.md). |

Each normative statement appears in exactly one file: CPL is the home of the record
model, chaining, bundles and privacy; PEL is the home of canonicalization, hashing,
signing and verification. Operator decisions D1-D18 that shaped v0.2 are recorded in
[DECISIONS.md](../specs/DECISIONS.md), and the record format is described in JSON
Schema form by [cpl-record.schema.json](../../schemas/cpl-record.schema.json) under
`schemas/`.

## 3. Record Structure

A CPL record is a single immutable JSON object (CPL section 3). It is built from five
blocks plus a few top-level scalars:

- `origin` — who or what produced the output: `producer_type`, `producer_id`,
  `producer_version`, `execution_environment`
- `input_refs` — the inputs that contributed to the output, each with a `hash`
- `transformation` — the operation performed, with parameters and their hashes
- `context` — optional additional metadata (models used, tools invoked, and more)
- `integrity` — `content_hash` of the output, the `record_hash` of the record itself,
   and an optional `signature`, which can carry an optional `timestamp_token`

The top-level scalars `cpl_version`, `record_id` and `timestamp_utc` identify the
record; with the optional `extensions` object they complete the shape. Together
`cpl_version`, `record_id` and `record_hash` form the record's coordinate, written
(cpl_version, record_id, record_hash). A `cpl_record` input reference carries its
parent's `record_id` and `record_hash`, so linkage is by record hash (CPL section 3.7).

The v0.2 vocabulary (CPL sections 3.2, 3.3 and 3.4, per decision D9) covers producers
beyond models: `producer_type` includes `agent` and `human`; `operation` includes
`edit`, `review`, `verify`, `build`, `publish` and `decide`; and `ref_type` includes
`artifact` and `attestation` alongside `cpl_record`, `user_input`, `memory`,
`document` and `tool_result`. All three enums also accept extension values of the form
x-<vendor>-<name>.

CPL Example A, copied from section 3.8, shows a complete signed record:

```json
{
  "cpl_version": "0.2",
  "record_id": "cpl:550e8400-e29b-41d4-a716-446655440000",
  "timestamp_utc": "2026-01-19T10:30:00.000Z",
  "origin": {
    "producer_type": "local_llm",
    "producer_id": "ollama:qwen3:30b",
    "producer_version": "q4_k_m",
    "execution_environment": "local"
  },
  "input_refs": [
    {
      "ref_type": "user_input",
      "ref_id": "request:abc123",
      "hash": "sha256:75f0c25f4b15c766fb42220b45d3208ee62b0a3938c86daa05bdb3ab890d961a"
    }
  ],
  "transformation": {
    "operation": "generate",
    "parameters": {
      "temperature": 0.7,
      "max_tokens": 256
    },
    "parameters_hash": "sha256:4efc543d232404524c3a985c097b25b4601811b0f824244122e678f12c34580f"
  },
  "context": {
    "models_used": ["qwen3:30b@q4_k_m"]
  },
  "integrity": {
    "content_hash": "sha256:81257cfded38b375d5ed057ff0aacf47b2ff991751eae65b128d62cc6e381d55",
    "record_hash": "sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b",
    "signature": {
      "algorithm": "ed25519",
      "key_id": "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk",
      "signer_id": "example-signer",
      "signed_at": "2026-01-19T10:30:00.250Z",
      "value": "zN1N1TfqX3LWscSncfjteMYmGyMi27nC3H-9VvgsybTahy7CGJNveHSi2I3QmBD8xUjoyo9sUrrPhJcqL8AjDA"
    }
  }
}
```

## 4. Chains and Bundles

Records chain into a directed acyclic graph (CPL section 4). Every input of a record is
listed in `input_refs` with a `hash`: for a `cpl_record` input the hash is the parent
record's `record_hash`, and for every other input type it is the SHA-256 of the exact
bytes of that input (CPL section 3.3, decision D3). A diamond shape — one record
reachable through two different paths — is a normal, allowed part of a chain:

```
        [user input]   [document]
             \            /
              \          /
               [record A]
                /       \
               /         \
        [record B]     [record C]
               \         /
                \       /
             [record D]   <- terminal record (the subject)
```

A `hornet-cpl-bundle` (CPL section 5) packages one subject — the terminal record
together with the artifact whose bytes hash to its `content_hash` — and the complete
ancestry of that terminal record, each record exactly once, in topological order, so
the terminal record comes last. The bundle is one JSON object: `bundle_version`,
`subject` (name plus content hash), `records`, and an optional `keys` array that is
informational only ([TRUST_MODEL.md](./TRUST_MODEL.md), section 7).

## 5. Verification

Verification is defined in PEL section 5 (single record) and CPL section 4.5 (chain),
and it is fail-closed: the first failing step ends verification, and anything that
does not explicitly pass yields a failure, never a success.

A single record is verified by the procedure in PEL section 5.2, in this order: parse
the document under the strict parse rules (PEL section 2.2); validate the record model
(CPL section 6); recompute and compare the `parameters_hash`, the `record_hash` and,
only when content bytes are supplied, the `content_hash`; then, when a signature is
present, check the algorithm, strictly decode the signature value, look the key up
among the verifier's pinned keys (PEL section 5.1), compare the signer, check the
key's validity window, and verify the Ed25519 signature over the signing input
(PEL section 4.3). Trust comes from the verifier's own key file; nothing inside the
record confers trust. The trust rules in detail are in [TRUST_MODEL.md](./TRUST_MODEL.md).

A chain is verified by the algorithm in CPL section 4.5, in this order: apply limits;
verify every record individually (a chain requires every record to be signed); reject
duplicate record identifiers; check completeness (every `cpl_record` reference resolves
to a record in the set); check acyclicity; check hash linkage (each reference's hash
equals the referenced record's `record_hash`); check topological order; check for
orphans; bind the subject (the terminal record's `content_hash` equals the claimed
subject hash) and, when artifact bytes are supplied, bind the artifact to the same
hash; and finally report any retroactive records distinctly — they are valid, not
failures.

The outcome of either procedure is a report, not an exception: a JSON object with a
`valid` flag, an `error_code` and an `error_path` when it fails (CPL section 4.6,
PEL section 5.3), plus a per-record breakdown and the limits that were applied.

## 6. Integration: What the Integrator Owns

CPL defines the record format and the bundle format, and nothing else. Transport and
storage of records belong to the integrator. How records are stored, transported,
indexed, discovered and retained, and how private keys are held, are decisions of the
integrating system: records fit in any database, object store, or plain files, and CPL
is deliberately neutral about which one. A practical flow is that records are emitted
alongside the work as it happens, and then collected into a `hornet-cpl-bundle` for
the subject when a verifiable proof of that subject is needed. The normative
procedures for producing and verifying bundles are in CPL section 5; the Python and
TypeScript SDKs are being aligned with v0.2 and the specs are the reference.

## 7. Emission Guidelines

When to emit:

| Event | Emit? | Rationale |
|---|---|---|
| LLM completion call | Yes | A discrete generation event with clear provenance |
| Tool or function call | Yes | A distinct external interaction to track |
| Streaming response | On completion | The record is created when the stream finishes |
| Composition or merge | Yes | New derived content from multiple sources |
| RAG retrieval | Yes | Memory sources contribute to the output |
| Routing decision | Optional | An audit trail of routing logic, if wanted |
| Retry with the same parameters | Optional | A retry may be noted in the context block |
| Internal transformation | Optional | Depends on audit requirements |

The rule of thumb: if content could be attributed differently, it needs a record.

Timing: synchronous emission is preferred — create the record immediately after the
operation. Work that is recorded after the fact, for example back-filled from git or
board evidence, is marked with the `x-hcpl-retroactive` extension (CPL section 3.9,
decision D13) instead of an ad-hoc batch timestamp; such records remain valid and are
reported distinctly by verifiers. For streaming responses, the record is created on
completion and the `content_hash` is computed over the complete assembled output.

## 8. Extending CPL

The record is closed except in one place: the top-level `extensions` object (CPL
section 3.9, decision D7). Every other object in the record accepts no unlisted
members. Extension names match `x-<vendor>-<name>` — the one registered extension is
`x-hcpl-retroactive` — and the vendor segment `hcpl` is reserved for the
specification. Extension values may be any JSON value and are covered by the
`record_hash` and the signature. Trusted timestamps are not an extension, because
`extensions` is covered by the `record_hash` and the signature; an optional RFC 3161
time-stamp token is carried in `integrity.signature.timestamp_token` instead
(PEL section 7). A well-formed extension name that a verifier does not recognize
produces the warning `unknown_extension`, which does not affect validity; verifiers
and SDKs preserve unknown extensions on round-trip, because dropping one changes the
canonical bytes and breaks verification.

## 9. What CPL Does Not Claim

The signature on a record is an attestation, not a guarantee about the world. The
signer is not the producer: `signer_id` attests that it observed `producer_id`
produce the record (decision D12). `signed_at` is not a trusted time, and the chain
does not prove that a model actually ran, that the content is accurate, or that work
done outside the recorded process happened. CPL signatures are not eIDAS qualified
electronic signatures or seals, CPL is not an in-content watermark, and nothing in the
specification is a conformity assessment: CPL supports evidence for a regulatory or
internal obligation without claiming to comply with it. The full register of claims
and non-claims, each with its falsification test, is in [CLAIMS.md](../CLAIMS.md).

## 10. Related Documents

- [CPL.md](../specs/CPL.md) — the record model, chaining, bundles and validation
- [PEL.md](../specs/PEL.md) — canonicalization, hashing, signing and verification
- [DECISIONS.md](../specs/DECISIONS.md) — operator decisions D1-D18 governing v0.2
- [TRUST_MODEL.md](./TRUST_MODEL.md) — pinned-key trust, signatures and keys
- [CLAIMS.md](../CLAIMS.md) — the claims register and the non-claims
- [LEXICON.md](../LEXICON.md) — terminology definitions
