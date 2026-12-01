# HORNET CPL vs. Prior Art

HORNET CPL ([CPL spec](specs/CPL.md)) is an execution-level, model-external provenance
layer for AI applications: immutable records forming a hash-chained DAG, each record
binding an `origin`, `input_refs`, `transformation` and `integrity` block, with
optional Ed25519 signatures over canonical bytes. This document compares CPL
with ten prior-art technologies. Each section states the alternative's strongest
case honestly, then shows how CPL composes with it. "Canonical bytes" below means:
the format defines a byte-level canonical serialization suitable for hashing and
signing.

Sources cited per row are primary (official spec or project pages).

## W3C PROV (PROV-DM / PROV-O)

PROV-DM (the PROV Data Model) and PROV-O (the OWL Ontology) are W3C Recommendations
defining a vocabulary for provenance: entities, activities, agents and the relations
between them. PROV-DM spec: https://www.w3.org/TR/prov-dm/ — PROV-O spec:
https://www.w3.org/TR/prov-o/

- **Scope:** A general-purpose provenance *vocabulary* (entities, activities, agents,
  communication, attribution, derivation, responsibility). It describes *what*
  provenance claims can be expressed; it is not an execution framework, a wire format,
  or a verification protocol. Strongest case: it is the most expressive,
  standards-backed way to *represent* provenance claims, and PROV-O is directly
  queryable in SPARQL against knowledge graphs.
- **Trust model:** Trust is asserted, not verified. PROV statements carry no
  signatures; a statement's trustworthiness is whatever the consuming system chooses
  to believe. Trust anchors must come from outside PROV itself (who published the
  graph, who signed it, etc.).
- **Canonical bytes:** No. PROV is a modeling/ontology artifact (RDF, OWL); there is
  no canonical byte serialization of a "PROV record". PROV-J serializes triples as
  JSON, but JSON ordering of RDF sets is not canonical.
- **Signatures:** None defined by PROV; RDF datasets can be signed externally
  (e.g. RDFa/JSON-LD signature extensions), but that is out of scope of PROV itself.
- **Chain/DAG semantics:** PROV's `wasDerivedFrom` (direct/indirect) and `used`
  relations form a provenance graph (a DAG in typical use), but the model has no
  notion of an ordered, hash-linked chain; nothing in the model forces each node to
  reference its parents by hash.
- **Trust model:** (repeated for clarity) trust is by-the-reader; PROV provides
  vocabulary only, no verification.
- **Privacy stance:** Neutral. PROV statements carry whatever the author put in them;
  nothing in PROV excludes PII or prompts.
- **How CPL composes with it:** CPL records map cleanly onto PROV-O (see the
  appendix mapping): a CPL record is a `prov:Activity` that `prov:wasGeneratedBy` a
  `prov:Entity`; `input_refs` map to `prov:used`; parent linkage maps to
  `prov:wasDerivedFrom`; `origin` maps to `prov:wasAssociatedWith` (the activity to a
  `prov:Agent`). A CPL chain can be exported as a PROV-O graph so that existing
   knowledge-graph tooling can query AI provenance, while CPL keeps its hash-chained,
   verifiable core.
- **PROV-first adoption:** An organisation that already queries PROV-O can adopt CPL
  by exporting a CPL chain to PROV-O and signing the export; the CPL-to-PROV-O export
  is defined, the reverse is not, so a PROV-first shop must still emit CPL records at
  the execution site.

## C2PA (Content Credentials / Coalition for Content Provenance and Authenticity)

C2PA: https://c2pa.org/ — C2PA specifications overview:
https://c2pa.org/specifications — C2PA spec 2.4 (manifests, cassettes):
https://spec.c2pa.org/specifications/specifications/2.4/ — C2PA org (Rust, Python
and other SDKs): https://github.com/c2pa

- **Scope:** Binds a *manifest* (metadata + signatures) to media files (image,
  audio, video, PDF), usually embedded in the file but optionally stored externally,
  describing the file's processing history (cassettes). Strongest
  case: it is the only widely-deployed, in-content provenance format for media; Adobe,
  Microsoft, Google, BBC and others ship C2PA support. It directly addresses the
  "AI-generated media" attribution problem at the file level.
- **Trust model:** Signature-chain based: each manifest is signed; a verification
  tool walks the manifest chain and checks X.509 certificate chains. Trust is in the
  signing key's certificate path (CAs) and the integrity of the embedded manifest.
- **Canonical bytes:** Yes — a manifest is a signed CBOR/JSON structure with a
  defined serialization; signatures cover the canonical bytes of the manifest.
- **Signatures:** Yes — X.509 certificate chains over the manifest (RSA/ECDSA).
- **Chain/DAG semantics:** A linear (or small DAG of) *manifest* chain: each new
  manifest supersedes the previous one; prior manifests are embedded and re-signed.
  It is file-attached, not a graph of arbitrary execution records.
- **Trust model:** (repeated for clarity) trust anchors are X.509 CAs and the
  certificate policy of the C2PA ecosystem; unsigned manifests are treated as
  "trust not established".
- **Privacy stance:** The manifest intentionally records *what tool produced the
  media* (e.g. "generated by Adobe Firefly") but excludes the raw inputs and
  prompts; it is metadata about provenance, not about content.
- **How CPL composes with it:** A CPL record can reference a C2PA manifest as a
  hash-bound `input_ref` (`ref_type: attestation`, D9): the manifest's hash is the
  `input_refs[].hash`, so the CPL chain records "this output used an image with C2PA
  manifest `sha256:...`". C2PA then answers "was the media authentic?" and CPL
   answers "which execution step consumed it and produced this result" — complementary
   layers, no collision.
- **Side-car and text (C2PA 2.4):** C2PA 2.4 also defines external manifests (a
  side-car `.c2pa` file, section 11.4) and embedding of manifests into unstructured
  text; CPL's side-car shape is therefore not unique to text artefacts. CPL's
  difference is the execution-level record - a step that names models, tools and
  hashed inputs - which C2PA cassettes do not express.

## in-toto (supply-chain integrity framework)

in-toto: https://in-toto.io/ — in-toto spec (v1): https://github.com/in-toto/attestation —
slsa-framework (which embeds in-toto): https://github.com/slsa-framework/slsa

- **Scope:** Software supply-chain integrity: *layouts* (expected build steps) vs.
  *ledgers* (actual steps), with hash manifests of artifacts at each step. Strongest
  case: in-toto is the most battle-tested step-by-step build attestation format; it
  detects both substitution (artifact was tampered) and omission (a step was skipped).
  It is the reference for "was this build done exactly the way it claims?".
- **Trust model:** Artifact manifests are signed by per-step keys (typically a step
  key + a material key); trust is in the signers' keys and the declared layout.
  Verifiers check signatures and hash chains against the expected layout.
- **Canonical bytes:** Yes — in-toto metadata (v1) is a canonical JSON document
  (sorted keys, specific normalization) that is signed; the spec defines the exact
  canonicalization.
- **Signatures:** Yes — Ed25519 or RSA/ECDSA over the canonical metadata JSON;
  multiple signatures per artifact are supported.
- **Chain/DAG semantics:** A DAG of build steps (the layout graph) with artifacts as
  nodes; the *ledger* is the observed execution of that graph. Hashes link artifacts
  to their producing steps, but the graph structure comes from the layout, not from
  a self-contained record chain.
- **Trust model:** (repeated for clarity) trust = signers' keys + declared layout;
  a verifier must trust the layout author's key.
- **Privacy stance:** Neutral-to-verbose: in-toto metadata records file hashes,
  step names, and (in v0.9+) environment info; it does not exclude any PII you put in
  an artifact, but the format itself carries no prompts or reasoning.
- **How CPL composes with it:** An AI build step (e.g. "LLM-generated source code was
  committed") can be an in-toto step whose *evidence* includes a CPL chain: the
  in-toto artifact manifest lists the CPL bundle hash as an input. Conversely, a CPL
  record's `input_refs` can cite an in-toto attestation (`ref_type: attestation`, D9)
  with its hash, so the CPL chain records "this model training input came from a
  build step attested by in-toto key `X`". Each system keeps its lane: in-toto
  verifies the *build*, CPL verifies the *execution lineage*.

## SLSA provenance (SLSA v1.2 / provenance attestation)

SLSA: https://slsa.dev/spec/v1.2/provenance (provenance spec v1.2, the current version;
the v1.0 spec is marked Retired) — SLSA GitHub (provenance attestation spec, in-toto
v1 based): https://github.com/slsa-framework/slsa — in-toto attestation base:
https://github.com/in-toto/attestation

- **Scope:** A *policy* + attestation format for build provenance: given a build
  system, attest that a specific build instruction was followed, with inputs,
  dependencies, and build environment. Strongest case: SLSA is the de-facto standard
  provenance *level* framework (L1–L3) that Google's Artifact Registry, OpenSSF, and
  most CI/CD attestation tooling implement; it is the strongest "did the build do
  what it claimed?" standard in supply chain today.
- **Trust model:** An SLSA provenance attestation is a signed in-toto statement
  (see in-toto above); trust is in the *issuer* of the attestation (the build
  system's key) and the SLSA level claims. SLSA does not run your build; it defines
  what a good attestation contains and how to score it.
- **Canonical bytes:** Yes — the attestation is a signed in-toto v1 statement,
  which has canonical JSON serialization; the signature covers those bytes.
- **Signatures:** Yes — same as in-toto (Ed25519/RSA/ECDSA over canonical JSON).
- **Chain/DAG semantics:** The *inputs* of a provenance statement form a DAG
  (dependency graph); the statement itself is a single signed document describing one
  build. There is no self-contained multi-record chain inside the format.
- **Trust model:** (repeated for clarity) trust = the build system's attestation key
  + the SLSA level; verifiers map keys to build systems they trust.
- **Privacy stance:** Provenance statements record build metadata (materials,
  environment, invoker) but not source-code contents beyond what the builder chooses
  to include; the format is neutral on PII.
- **How CPL composes with it:** A CPL chain that *consumes* a model artifact can cite
  the SLSA attestation as a hash-bound input: `input_refs` entry with
  `ref_type: attestation` (D9), `ref_id` = the attestation's in-toto identity, `hash`
  = the attestation's signature-covered bytes' `sha256:`. A verifier can then check
  both: (a) the SLSA attestation is valid and says "this model was built this way",
   and (b) the CPL chain says "this inference run used that model and these inputs".
   The two attestations bind to the same artifact by hash.
- **The predicate question:** in-toto Statement v1
  (https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) already
  carries digested `subject` artifacts with a typed `predicateType` and `predicate`,
  and new domains are added as new predicate types; the question for AI generation is
  therefore which predicate types it needs, not whether a new envelope is needed.

## Sigstore (signed software: Fulcio, Rekor, Cosign)

Sigstore: https://www.sigstore.dev/ — Sigstore project GitHub:
https://github.com/sigstore/sigstore — Fulcio (OIDC signing service):
https://github.com/sigstore/fulcio — Rekor (transparency log):
https://github.com/sigstore/rekor — Cosign CLI: https://github.com/sigstore/cosign

- **Scope:** An *ecosystem* for signing artifacts without managing long-lived keys:
  short-lived OIDC-issued certificates (Fulcio), a public transparency log (Rekor),
  and `cosign` for signing/verifying. Strongest case: Sigstore is the strongest
  "no key management" signing story in software supply chain — you get X.509
  certificates bound to your identity (Git identity, CI identity) for ~hours, and
  Rekor gives a tamper-evident public log. It is the reference for "sign without a
  long-lived key, verify against a public log".
- **Trust model:** Trust is *delegated to the transparency log + the identity
  issuer*: you verify that the certificate was issued by Fulcio for the OIDC
  identity, and that a Rekor entry exists. There is no CA hierarchy you run; there
  is the Rekor log's root key.
- **Canonical bytes:** Partial — Sigstore signs *bytes* (a digest + metadata
  structure); the signed structure (the `sigstore` envelope: certificate + signature
  + public key) has a defined format, but the *content* being signed is whatever
  digest you pass. The envelope itself is canonicalized for Rekor.
- **Signatures:** Yes — X.509 certificate chains (Fulcio-issued) + ECDSA/RSA
  signatures; entries are appended to Rekor.
- **Chain/DAG semantics:** None — Sigstore is a *signing + logging* system, not a
  graph format. A Rekor transparency log is a Merkle-anchored append-only log,
  which is a chain, but of *log entries*, not of execution records.
- **Trust model:** (repeated for clarity) trust = Rekor root key + the OIDC identity
  claims in the certificate; verifiers do not trust a long-lived key.
- **Privacy stance:** The transparency log is *public by design* — Rekor entries
  are world-readable. You can sign an artifact whose *name* is a hash, but the log
  entry is public; Sigstore is not a private attestation channel.
- **How CPL composes with it:** A CPL record's optional `signature` can be a
  Sigstore-produced signature (certificate + Rekor entry), so that verifying a CPL
  record reduces to: (1) check the Rekor entry exists (transparency), (2) check the
  OIDC identity matches the expected producer. This gives CPL a "sign without
  running a CA" path, and a CPL chain can additionally cite a Sigstore/Rekor entry
  for an upstream artifact as a hash-bound `input_ref`.

## OpenTelemetry GenAI semantic conventions

OpenTelemetry GenAI semantic conventions (which now live in their own repository,
status: Development):
https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/README.md —
OpenTelemetry spec: https://opentelemetry.io/docs/specs/otel/ — OTel GitHub:
https://github.com/open-telemetry/opentelemetry-specification

- **Scope:** Tracing/metrics/events semantic conventions for *telemetry* of
  generative-AI systems: spans for LLM calls, token usage, model IDs, prompt/response
  *lengths* (not contents, per the spec's privacy guidance). Strongest case: OTel is
  the industry's de-facto telemetry standard; adopting its GenAI conventions means
  your LLM calls show up in every existing APM (Jaeger, Datadog, Tempo) without
  custom ingestion, and the conventions are actively maintained by CNCF.
- **Trust model:** None — OTel is a *telemetry* standard: it has no signatures, no
  trust anchors, no notion of a verifier. It is designed for observability dashboards
  that trust the collector pipeline, not for cross-organization attestation.
- **Canonical bytes:** No. OTel data is protobuf/JSON wire data (OTLP); there is no
  canonical-bytes definition for "this span set" suitable for cross-party hashing.
  OTLP protobuf is deterministic per message, but span *sets* are unordered and
  batched.
- **Signatures:** None. OTel does not define signatures on spans/metrics.
- **Chain/DAG semantics:** Spans form a trace tree (parent/child span IDs), which
  is a DAG, but it is a *telemetry* DAG, not a provenance DAG — spans are
  observations, not attestations. There is no hash-linking between spans.
- **Trust model:** (repeated for clarity) trust = "the collector pipeline didn't lie";
  no cryptographic trust.
- **Privacy stance:** Explicitly privacy-aware: the GenAI conventions record token
  *counts*, model *ids*, and error codes, and deliberately omit prompt/response
  *content* by default (content attributes are opt-in and flagged). This is
  philosophically aligned with CPL's "hash, don't carry" stance.
- **How CPL composes with it:** OTel is the *ingestion* layer, CPL is the
  *attestation* layer. An AI service emits OTel spans (token usage, model id,
  latency) AND a CPL record (integrity hash of the output, parent links, signature).
  The OTel span's `span.id` can be recorded in the CPL record's `context`
  (`provider_refs` or a `x-otel-span` extension), and the CPL `record_id` can be an
  OTel resource/attribute on the span. Correlation is bidirectional: a dashboard
  jump from an OTel span to the CPL record, and a CPL verifier jump to the OTel
  trace for performance context. The [OpenTelemetry example](../examples/otel/README.md)
  converts an exported GenAI trace into signed, chained CPL records, one per
  GenAI span, with the span ids in the `x-otel-span` extension.

## CycloneDX ML-BOM (SBOM for ML)

CycloneDX: https://cyclonedx.org/ — CycloneDX ML-BOM extension (v1.2+) spec:
https://github.com/CycloneDX/specification — CycloneDX core (SBOM 1.5/1.6):
https://github.com/CycloneDX/cyclonedx-core-java

- **Scope:** Software Bill of Materials; the ML-BOM extension adds ML components
  (models, datasets, features, algorithms) as first-class SBOM entries. Strongest
  case: CycloneDX is the most widely-adopted SBOM format (OWASP, CISA, US EO 14028
  named formats), and the ML-BOM extension is the only mainstream SBOM extension that
  treats *models* as components with metadata (framework, accuracy, training data
  references). It answers "what is in this system?" not "how did this run happen?".
- **Trust model:** An SBOM is a *declarative* inventory: it has no built-in
  signatures (though CycloneDX 1.4+ supports `signature` elements). Trust is in the
  SBOM's issuer and (optionally) its signature; there is no execution-trust model.
- **Canonical bytes:** No. CycloneDX is XML or JSON; there is no canonical-bytes
  definition for hashing the whole document (key ordering, whitespace in XML).
- **Signatures:** Optional — `signature` element (XAdES / XML-DSig in XML; base64 in
  JSON) is defined but not required; most ML-BOMs ship unsigned.
- **Chain/DAG semantics:** A BOM is a *flat-ish dependency graph* (component →
  dependency), not an execution chain. The ML-BOM's model component references
  datasets and features, forming a small DAG, but there is no ordered, hash-linked
  run history.
- **Trust model:** (repeated for clarity) trust = the SBOM's issuer + optional
  signature; no execution-level trust.
- **Privacy stance:** An SBOM lists component names, versions, and hashes; it is
  intentionally non-content — no prompts, no model weights (just references).
- **How CPL composes with it:** A CPL record's `context` can cite the ML-BOM that
  describes the model it ran: `models_used` entry `qwen3:30b@q4_k_m` corresponds to a
  CycloneDX ML component `bom-ref`. A verifier checking "was this run done with the
  declared model?" cross-references the CPL record's `producer_id`/`models_used`
  against the ML-BOM component hash. The BOM says "the model exists and is this
  version"; the CPL chain says "this execution used that model in this sequence".

## SPDX 3.0 AI profile

SPDX: https://spdx.org/ — SPDX 3.0 spec (SPDX 3.0 spec repo, AI/ML model
extensions): https://github.com/spdx/spdx-spec — SPDX specifications (3.0 model
and JSON schema): https://spdx.org/specifications — SPDX 3.0 model (JSON schema,
JSON-LD context): https://spdx.org/schema/3.0/spdx-json-schema.json — SPDX 3.0
RDF model: https://spdx.org/rdf/3.0/spdx-model.ttl — SPDX tooling
(tools-python, spec-parser, examples): https://github.com/spdx/tools-python —
https://github.com/spdx/spec-parser — https://github.com/spdx/spdx-examples

- **Scope:** A *license and software-origin* standard (SBOM + license metadata) with
  an AI/ML profile (AI-specific profile in SPDX 3.0) that extends SBOM fields for
  model, dataset, and training-data metadata. Strongest case: SPDX is the *other*
  mainstream SBOM format (alongside CycloneDX) and has the deepest legal/license
  metadata; the AI profile targets "what are the licensing terms of this model and
  its training data?".
- **Trust model:** Same as CycloneDX: declarative, optionally signed. SPDX 3.0's
  data model supports signatures, but trust is in the document's issuer, not in any
  execution chain.
- **Canonical bytes:** No. SPDX 3.0 is a data model (JSON-LD / RDF-ish); there is no
  canonical-bytes definition for the whole document.
- **Signatures:** Optional (SPDX 3.0 supports `signature` on elements); most
  SBOMs ship unsigned.
- **Chain/DAG semantics:** A BOM graph (element → dependsOn → element), with the AI
  profile adding model/dataset elements; no ordered execution chain.
- **Trust model:** (repeated for clarity) trust = the document's issuer + optional
  signature; no execution-level trust.
- **Privacy stance:** A BOM lists names, versions, licenses, hashes; it is
  non-content by design — no prompts, no weights, no PII in the BOM itself.
- **How CPL composes with it:** Same shape as CycloneDX: a CPL record's `context`
  cites the SPDX 3.0 AI-profile element (SPDXID of the model element) that the run
  used. A legal/compliance check ("was the model's license compatible with our
  deployment?") consults the SPDX AI profile; the CPL chain provides the execution
  evidence that the run actually used that model. SPDX answers *licensing*, CPL
  answers *lineage*.

## Model Cards (Mitchell et al., 2019; TensorFlow model-card format)

Model Cards: https://arxiv.org/abs/1910.07208 (Mitchell et al., "Model Cards for
Model Reporting") — Google PAI / Vertex AI generative-AI model docs:
https://cloud.google.com/vertex-ai/docs/generative-ai/learn/overview — Hugging Face
model cards (de-facto standard): https://huggingface.co/docs/hub/models — Hugging
Face repositories: https://huggingface.co/docs/hub/repositories

- **Scope:** A *documentation* convention: a structured report (intended use,
  evaluation, limitations, biases, training data) that accompanies a model. Strongest
  case: model cards are the most widely-understood "model résumé" in ML; every major
  hub (Hugging Face, Vertex, SageMaker) has a card format, and they are the human-
  readable complement to any SBOM. They answer "what should a user know about this
  model before using it?".
- **Trust model:** None — a model card is an *assertion* by the model's publisher;
  it is not signed, not verified, not a formal attestation. Trust is in the
  publisher's good faith (and, on Hugging Face, in the hub's curation).
- **Canonical bytes:** No. Model cards are free-form (YAML front-matter + Markdown,
  or JSON on Hugging Face); no canonical serialization.
- **Signatures:** None. (Hugging Face signs *files* with Sigstore-style keys, but
  the card itself is not signed.)
- **Chain/DAG semantics:** None — a card is a single document about a model, not a
  graph of executions.
- **Trust model:** (repeated for clarity) trust = the publisher; the card is
  advisory, not cryptographic.
- **Privacy stance:** A well-written card summarizes data sources and biases
  *without* reproducing raw data; it is a privacy-*summary*, not a privacy-*mechanism*.
- **How CPL composes with it:** A CPL record that *invokes* a model can reference
  that model's card in `context` (`models_used` + an extension `x-model-card`), so
  that a compliance reviewer can answer "what were the documented limitations of
  the model used in this run?" by following the link. The card is a hash-bound
  document (its `sha256:` in an `input_ref` of `ref_type: document`, D9), so the
  CPL chain records "this run used the model whose card was `sha256:...`".

## IETF SCITT (RFC 9943)

SCITT, An Architecture for Trustworthy and Transparent Digital Supply Chains
(RFC 9943, June 2026, Proposed Standard): https://www.rfc-editor.org/rfc/rfc9943.html

- **Scope:** SCITT registers Signed Statements with a Transparency Service, which
  returns Receipts. Strongest case: for cross-organisation trust, a signed statement
  is paired with a publicly checkable Receipt, giving public ordering and
  availability without trusting the sender's infrastructure.
- **How CPL composes with it:** CPL is the offline, self-contained complement. A
  deployment may use both: SCITT for the checkable "existed at time T" fact, CPL for
  the offline execution-level record. The trade-off is availability and ordering
  (SCITT) against offline verification with no service (CPL).

## Closing remarks

No prior art covers CPL's niche: a *cross-provider, model-external, execution-level*
provenance DAG with canonical-bytes hashing and optional signatures, that is
deliberately prompt- and PII-free. PROV gives the *vocabulary* but no bytes; C2PA
gives *in-media* manifests but only for media; in-toto/SLSA give *build* attestation
but only for builds; Sigstore gives *signing without keys* but no execution graph;
OTel gives *telemetry* but no trust; CycloneDX/SPDX give *inventory* but not
lineage; model cards give *documentation* but no verification. CPL is designed to be
the connective tissue: each of these systems can appear as a hash-bound
`input_ref` inside a CPL chain, so a verifier can walk from an AI output back to the
model (CycloneDX/SPDX), the build (in-toto/SLSA), the media (C2PA), the signer
(Sigstore), and the telemetry (OTel), all inside one verifiable DAG.

## Summary table

| Technology | Scope | Trust model | Canonical bytes | Signatures | Chain/DAG | Privacy stance | CPL composes by |
|---|---|---|---|---|---|---|---|
| W3C PROV (PROV-DM/PROV-O) | Provenance *vocabulary* (entities/activities/agents) | Asserted by reader; no built-in verification | No | None (external RDF signing out of scope) | Graph of relations; no hash-chain | Neutral (carries whatever author puts in) | CPL record → `prov:Activity` + `prov:Entity` (see appendix); PROV-O export of a CPL chain |
| C2PA | In-media *manifest* (image/audio/video provenance) | X.509 cert-chain over signed manifests | Yes (canonicalized CBOR/JSON manifest) | Yes (X.509 chains) | Linear manifest supersession chain | Records tool, excludes prompts/inputs | CPL `input_ref` (`attestation`) cites C2PA manifest hash |
| in-toto | Software *build-step* attestation | Step keys + declared layout | Yes (canonical JSON, signed) | Yes (Ed25519/RSA/ECDSA) | Layout DAG + ledger of observed steps | Neutral (hashes + step names, no prompts) | in-toto step cites CPL bundle hash; CPL `input_ref` cites in-toto attestation hash |
| SLSA provenance | *Build provenance* policy + attestation | Build-system's attestation key + SLSA level | Yes (in-toto v1 statement) | Yes (in-toto signers) | Input DAG inside one statement | Neutral (build metadata, no source contents) | CPL `input_ref` (`attestation`) cites SLSA attestation hash; both bind to same artifact |
| Sigstore | *Signing + transparency* (Fulcio/Rekor/Cosign) | Rekor root key + OIDC identity; no long-lived keys | Partial (signed envelope is canonical; content is caller's digest) | Yes (X.509 Fulcio certs + Rekor log) | Rekor Merkle log (append-only), not execution graph | Public transparency log (world-readable entries) | CPL `signature` via Fulcio cert + Rekor entry; CPL `input_ref` cites Rekor entry |
| OpenTelemetry GenAI | *Telemetry* of LLM calls (spans, token counts) | None (observability, not attestation) | No (OTLP protobuf/JSON, no canonical bytes for a span set) | None | Trace tree (span DAG), no hash-linking | Deliberately excludes prompt/response content | Bidirectional correlation: OTel `span.id` ↔ CPL `record_id` |
| CycloneDX ML-BOM | *SBOM* incl. ML components (models, datasets) | Issuer + optional signature | No (XML/JSON, no canonical whole-doc bytes) | Optional (`signature` element) | Dependency graph, no execution chain | Non-content (names, versions, hashes) | CPL `context.models_used` cites ML-BOM component; cross-check by hash |
| SPDX 3.0 AI profile | *SBOM + license* metadata with AI extension | Issuer + optional signature | No (JSON-LD/RDF data model) | Optional (element `signature`) | BOM graph, no execution chain | Non-content (licenses, hashes, names) | CPL `context` cites SPDX AI-profile SPDXID; legal check cross-refs |
| Model cards | *Documentation* report for a model | Publisher's good faith; no signature | No (YAML/Markdown or JSON, free-form) | None | None (single document) | Summarizes data/bias without reproducing raw data | CPL `input_ref` (`document`) cites model-card hash; compliance reviewer follows link |
| IETF SCITT (RFC 9943) | *Transparency* for signed statements | Transparency Service Receipts | Not assessed here | Signed Statements | Public ordering of registered statements, not an execution graph | Not assessed here | A CPL chain is registered as a Signed Statement; the Receipt gives the "existed at time T" fact |

## Appendix: CPL to PROV-O mapping

A CPL record maps onto PROV-O (https://www.w3.org/TR/prov-o/) as follows. PROV-DM
(https://www.w3.org/TR/prov-dm/) is the data-model companion; PROV-O is the OWL
ontology that PROV-DM instantiates. The mapping is at the *claim* level: a CPL chain
can be exported as a PROV-O graph for SPARQL querying, while CPL retains its
hash-chained, verifiable core.

| CPL element | PROV-O mapping | Notes |
|---|---|---|
| A CPL record (the whole record) | `prov:Activity` that `prov:wasGeneratedBy` a `prov:Entity` (the output content) | The record is the *activity*; the `content_hash`-identified output is the *entity* it generated |
| `input_refs` (each entry) | `prov:used` (the activity *used* the referenced entity) | `ref_type` distinguishes entity kinds; the `hash` field (D9) is the PROV entity's identifying hash |
| Parent linkage (a record's `input_refs` entry of `ref_type: cpl_record`) | `prov:wasDerivedFrom` (the generated entity was derived from the parent's entity) | This is the DAG edge in PROV terms |
| `origin` (the `producer_id` / `producer_type`) | `prov:wasAssociatedWith` — the activity was associated with a `prov:Agent` | The producer is a PROV agent; `producer_type` is the agent's kind |
| `transformation.operation` (e.g. `generate`, `summarize`) | `prov:type` on the `prov:Activity` | The operation is an activity *type*, not a time-bound event; PROV's time-bound relations are out of scope here |
| `transformation.parameters_hash` | A `prov:Entity` (the parameter set) that the activity `prov:used` | The hash is the entity's identifier; the activity used that parameter entity |
| `integrity.content_hash` | The `prov:Entity`'s identifier (the generated output) | PROV has no hash notion; the hash is carried as the entity's IRI/identifier |
| `integrity.signature` | Out of scope for PROV | Signatures are not a PROV relation; they are carried by CPL's own verification, or by an external signing layer (e.g. Sigstore) |
| `context.models_used` | `prov:wasAttributedTo` a `prov:Agent` (the model) | Models are agents in PROV terms |
| `context.tools_invoked` | `prov:used` (the activity used the tool as an entity) | Tools are used-entities |
| `context.memory_sources` | `prov:wasInfluencedBy` (loose) or a `prov:used` of a memory entity | Memory is a soft influence; `prov:used` is the stronger claim |

The mapping is intentionally many-to-one: PROV-O is more expressive (it has
`wasCommunicated` and other relations) and CPL's execution-level model is more
concrete (hash-chained, signed, canonical bytes). The export direction is
*CPL → PROV-O*, not the reverse: a PROV-O graph does not carry enough structure to
reconstruct a CPL record, but a CPL chain always yields a well-formed PROV-O graph.
