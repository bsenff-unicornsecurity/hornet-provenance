# Claims register

Every public claim about HORNET CPL is registered here as falsifiable: each claim names
the proof artifact that must back it and the falsification test — the observable result
that would prove the claim false. A claim's status is `open` until its proof artifact
exists and passes its test; this file is updated as proofs land. Claims without a proof
are not made, and the non-claims below are published beside the claims on purpose.
Claim ids (K1 to K8) and non-claim ids (NC1 to NC11) are stable; the
project documentation refers to them.

## Claims

| ID | Claim | Proof artifact (planned path or link) | Falsification test (what result would prove the claim false) | Status |
|---|---|---|---|---|
| K1 | Tamper evidence after signing: any change made after signing to the content, a record, or the ancestry of a signed chain is detected. The chain does not attest that the content was true when it was signed (see NC8). | `demos/tamper/` mutation-campaign report (100% detected, with the error code per mutation) plus the negative vectors under `test-vectors/`. | Any mutation of content, a record field, or the ancestry of a signed chain verifies successfully instead of failing. | open |
| K2 | Complete ancestry within the recorded process: a verifying bundle accounts for every input the producer recorded, by hash, with no dangling reference; it does not prove the completeness of work done outside the recorded process (see NC2). | The chain vectors under `test-vectors/v0.2/chain/` and the release bundle. | Any record references an input whose hash is absent from the bundle, or any hash in the bundle is unresolved. | open |
| K3 | Independent verifiability: the in-repo Python and TypeScript implementations agree byte-for-byte on the shared vectors, and verification needs no producer infrastructure. Both are SDKs of this one project; the Rust implementation (decision D11) is pending, and cross-organisation independence (a third, externally maintained implementation) is a planned extension that is not yet evidenced. | The interop CI job (`tests/interop/run_interop.py`, Python and TypeScript) and the offline verification of the release; later, the Rust SDK in the same job. | Two implementations disagree on the canonical bytes or the verification result of a shared vector, or verification requires the producer's systems or a network connection. | open |
| K4 | Privacy by construction: records carry no prompts or reasoning in the clear. A chain published in the default (unkeyed) hashing mode may still carry pseudonymised personal data in the form of input and content hashes, which are personal data and require the keyed hashing mode of decision D15 before publication (see NC4 and NC9). | The published release chain. | A published record contains a prompt or reasoning in the clear, or a published chain that contains personal data uses unkeyed hashes. | open |
| K5 | Model/vendor/tool neutrality: one format across local LLMs, cloud APIs, tools and humans. | The release chain and the integration examples in `examples/integrations/`. | Together they do not include, in the same record format and checked by the same verifier, at least one record from each of a `local_llm`, an `external_llm`, a `tool` and a `human` producer, or any of these producers needs a member outside the schema other than an `x-` extension. | open |
| K6 | Low overhead: emitting, signing, and verifying records is cheap relative to the work they record, with these thresholds: verification at most 1 ms per record in the Python SDK and 0.2 ms in the TypeScript SDK, emit+sign at least 2,000 records/s in the Python SDK, and at most 2 MiB of bundle per 1,000 records. | `benchmarks/RESULTS.md` (measured at 100,000 records: 0.95 ms and 0.15 ms per record verified, 2,320 records/s emit+sign in Python, 1.4 MiB per 1,000 records), plus a published run against a real-world trace that includes the runtime of the recorded work. | A re-run of the benchmarks exceeds any threshold above, or on a published real-world trace the verify-chain time exceeds 1% of the median runtime of the recorded work. | open |
| K7 | Low integration cost: a minimal emit-plus-verify wrapper around a model or tool call takes at most 50 lines of integration code. | The integration examples in `examples/integrations/` with the lines-of-integration-code figure counted by `examples/integrations/count_lines.py` (currently 43, 27 and 21 lines), published with the release. | `count_lines.py` reports more than 50 lines for any example, or a minimal emit-plus-verify wrapper needs more lines than the published count. | open |
| K8 | Composability: a CPL chain references a valid SLSA provenance v1.2 build attestation as a hash-bound `attestation` input. | The release chain, with the CI's SLSA attestation as an `attestation` input (decision D12), plus an offline check that the referenced bytes are an in-toto Statement v1 with predicateType `https://slsa.dev/provenance/v1` whose signature verifies and whose subject digest matches the build output recorded in the chain. | The release chain has no such `attestation` input, the input's `hash` is not the SHA-256 of the attestation bytes, or the attestation does not verify, is not SLSA provenance v1.2, or names a subject digest the chain does not record. | open |

## Non-claims

The following are deliberately **not** claimed, and are published beside the claims:

- **NC1** — A chain does not prove a model actually ran. It proves only that a
  trusted signer attested to the record; the signer is not the producer
  (`signer_id` attests "I observed `producer_id` produce this").
- **NC2** — A chain does not prove the completeness of work done outside the
  recorded process. It covers only what is recorded.
- **NC3** — `signed_at` is not a trusted timestamp. Trusted time comes only from
  the optional RFC 3161 time-stamp token carried in
  `integrity.signature.timestamp_token` (decision D17, as amended; PEL section 7),
  not by `signed_at` itself.
- **NC4** — Unsalted prompt hashes can be dictionary-attacked (decision D5).
  Keyed hashing (decision D15) is the mitigation.
- **NC5** — CPL signatures are not eIDAS qualified electronic signatures or seals.
- **NC6** — CPL is not an in-content watermark.
- **NC7** — Nothing here is a conformity assessment. CPL **supports evidence for** a
  regulatory or internal obligation; it is not stated to **comply** with it.
- **NC8** — A CPL chain is tamper-evident with respect to modification after
  signing; it does not attest that the content was true at creation, because in
  the release chain the operator signs its own records, so original authenticity
  rests on the trust placed in the operator's key.
- **NC9** — A chain published in the default unkeyed hashing mode may be
  recoverable by dictionary attack where prompts or hashed inputs are guessable;
  publishing a chain that contains personal data requires the keyed hashing mode
  (decision D15), which the format provides but does not make mandatory.
- **NC10** — CPL's portability claim depends on every verifier implementing
  RFC 8785 JCS identically; the canonicalization layer is part of the trust
  boundary, and a divergence between implementations is a verification failure,
  not a transport error. This differs from DSSE-style envelopes, which sign the
  exact bytes presented and avoid canonicalization to reduce attack surface.
- **NC11** — CPL is a second integration on top of an organisation's telemetry,
  not a replacement for it: the OpenTelemetry GenAI conventions (capture of
  message content is opt-in, and the conventions are in Development status)
  already provide LLM observability; CPL adds the signed, chained attestation
  that unsigned telemetry cannot carry, and an organisation must adopt both for
  observability plus evidence.

## Dogfooding findings

Protocol gaps found by applying CPL to its own release are logged here as they are
found, with the decision that closed each.

- **F-G1** — `input_refs` carried no hash, so non-CPL inputs (documents, user input,
  tool results) were not bound and chains could not be complete. Fixed by decision D3
  (every `input_refs[]` entry carries a `hash`; `integrity.parent_hashes` removed,
  with `input_refs` as the single source of truth for linkage).
- **F-G2** — The vocabulary could not describe real agent work: no `agent` or `human`
  producer, no `edit`/`review`/`verify`/`build`/`publish`/`decide` operation, and no
  `artifact` or `attestation` reference type. Fixed by decision D9 (vocabulary
  extension with `x-<vendor>-<name>` extension values).
