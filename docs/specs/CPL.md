# CPL Specification (v0.2)

> **Status:** Draft (v0.2) — created 2026-09-22.
> This file is the normative home for *what a record says*: the record model, chaining,
> bundles, validation and privacy. How a record is canonicalized, hashed, signed and
> verified is normative in [`PEL.md`](./PEL.md) so that each normative statement appears
> in exactly one file.
>
> Keywords **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT** and **MAY** are to be
> interpreted as described in RFC 2119.
>
> Operator decisions D1–D18 ([`DECISIONS.md`](./DECISIONS.md)) are applied throughout
> this document; no section still awaits a v0.2 rewrite.

## 1. Purpose and Scope

The Coordinate Provenance Layer (CPL) defines a model-external, execution-level
provenance system for AI applications. CPL provides end-to-end, verifiable lineage across
LLM usage regardless of provider or infrastructure.

CPL tracks provenance for:

- Direct calls to local models (Ollama, vLLM, etc.)
- Calls to external API providers (OpenAI, Anthropic, etc.)
- Orchestration-routed calls through multi-model systems
- Tool-augmented generations (MCP, function calling, etc.)
- Summarization, transformation, and recomposition chains
- Memory-augmented retrieval and RAG workflows

> **Design principle:** CPL is an execution contract, not a research abstraction. CPL
> answers provenance questions **without exposing chain-of-thought**.

CPL is built on five pillars: model-agnostic, provider-agnostic, tool-agnostic,
privacy-preserving (excludes prompts, chain-of-thought and PII by design), and
cryptographically verifiable (SHA-256 integrity with optional signatures).

CPL is designed as an **external contract** — a portable format for cross-system
provenance exchange, audit exports, and interoperability between different AI
platforms. Records MAY be extended only through the top-level `extensions`
object ([3.9](#39-extensions)); every other object in the record is closed.

The JSON Schema at
[`schemas/cpl-record.schema.json`](../../schemas/cpl-record.schema.json) expresses the
v0.2 record model of section 3; where it and this document differ, this document governs.

## 2. Non-Goals

CPL does **not**:

- Expose chain-of-thought or internal reasoning
- Explain why a model made a decision
- Replace RAG or memory systems
- Enforce trust between organizations
- Define a global industry standard (yet)
- Act as a general audit log, workflow engine, secret store, or data-transport mechanism;
  it does not define how records are stored, transported, or discovered

Records do not make regulatory or legal claims. CPL supports evidence for audit and
governance processes; it never "complies with" a regulation on anyone's behalf. In
particular:

- A CPL signature is not an eIDAS qualified electronic signature or qualified
  electronic seal.
- CPL is not an in-content watermark: records travel alongside the artifact and do not
  modify it.
- Nothing in this specification is a conformity assessment or a certification.

## 3. Record Model

Each meaningful execution emits **content** (human-consumable output) and a **CPL
record** (machine-verifiable provenance metadata). CPL records are **immutable** and form
a **directed acyclic graph (DAG)**.

```
Request → [CPL Record 1] → Processing → [CPL Record 2] → Response
              ↓                              ↓
         Parent refs                    Parent refs
```

A CPL record is a single JSON object. The model comprises **five blocks** — `origin`,
`input_refs`, `transformation`, `context` and `integrity` — plus three top-level scalar
fields (`cpl_version`, `record_id`, `timestamp_utc`) that form the record's coordinate
and metadata, not a sixth block.

A record is one JSON object with the required members `cpl_version`, `record_id`,
`timestamp_utc`, `origin`, `input_refs`, `transformation` and `integrity`, and the
optional members `context` and `extensions`. Closed-world rule: an object defined in
this section MUST NOT contain members other than those listed for it, except inside
the values of `extensions` members and inside `transformation.parameters.provider_specific`
(violations: `unknown_field`, [6](#6-validation)).

### 3.1 Top-Level Scalar Fields

| Field | Type | Required | Description |
|---|---|---|---|
| `cpl_version` | string | yes | Exactly `"0.2"` (see [3.10](#310-versioning)). |
| `record_id` | string | yes | `"cpl:"` plus a lowercase RFC 9562 version-4 UUID, pattern `^cpl:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, generated from a cryptographically secure random source. Producers MUST NOT reuse a `record_id`. |
| `timestamp_utc` | string | yes | Time at which the recorded operation occurred. For a record emitted live this is normally the time of record creation; for a retroactive record (`x-hcpl-retroactive`, [3.9](#39-extensions)) it is the time of the original operation, and `recorded_at` gives the time the record was created. |

**Timestamp rule.** Every timestamp in this specification — `timestamp_utc`,
`signed_at`, `recorded_at`, and the validity bounds of a key — follows this rule,
stated here once and referenced elsewhere. A timestamp is RFC 3339 in UTC, pattern
`TS = ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`: exactly
three fractional-second digits, uppercase `T` and `Z`, and no numeric offset. It
MUST be a valid calendar date and time with seconds 00 to 59 (no leap second);
violations are `invalid_timestamp`. Example: `2026-01-19T10:30:00.000Z`. Timestamps
in this format sort chronologically as strings.

### 3.2 `origin` Block

Describes who or what produced the output. `origin` is a closed object. Every
member of `origin` is required; a missing member is `missing_field`
([6](#6-validation)). An unlisted member MUST NOT appear in `origin`
(`unknown_field`, [6](#6-validation)).

| Field | Type | Required | Description |
|---|---|---|---|
| `producer_type` | enum or extension | yes | One of `local_llm`, `external_llm`, `tool`, `orchestrator`, `agent` (an autonomous software agent acting with delegated authority), `human` (a person; `producer_id` MUST be pseudonymous), or an extension value matching `EXT` (3.9). |
| `producer_id` | string | yes | Non-empty stable identifier of the producer. |
| `producer_version` | string | yes | Non-empty version string or commit hash. |
| `execution_environment` | enum | yes | One of `local`, `remote`, `hybrid`; no extension values. |

### 3.3 `input_refs` Block

Lists the inputs that contributed to the output. `input_refs` is a REQUIRED array; it
MAY be empty for a root record, but its absence is `missing_field` ([6](#6-validation)).
Each entry in `input_refs[]` has exactly these members, and nothing else; an
unlisted member MUST NOT appear in an entry (`unknown_field`, [6](#6-validation)).

| Field | Type | Required | Description |
|---|---|---|---|
| `ref_type` | enum or extension | yes | One of `cpl_record`, `user_input`, `memory`, `document`, `tool_result`, `artifact` (a file or build output), `attestation` (a third-party statement about an input, for example an in-toto/SLSA provenance attestation or a C2PA manifest), or an extension value matching `EXT` (3.9). |
| `ref_id` | string | yes | Non-empty identifier of the referenced entity. |
| `hash` | string | yes | Pattern `HASH`. |

`hash` binds the referenced input, computed per [PEL.md](./PEL.md) section 3:

| `ref_type` | `ref_id` | `hash` |
|---|---|---|
| `cpl_record` | the referenced record's `record_id` | MUST equal the referenced record's `integrity.record_hash` |
| every other type | identifier of the input | `H` of the exact bytes of the referenced input |

Two entries MUST NOT have the same `(ref_type, ref_id)` pair; violations are
`duplicate_input_ref` ([6](#6-validation)). Entry order is significant: it is covered
by `record_hash`, and producers SHOULD list inputs in the order they were consumed.
`input_refs` is the single source of truth for linkage; the v0.1
`integrity.parent_hashes` is removed.

### 3.4 `transformation` Block

Describes the operation performed. `transformation` is a closed object. Every
member of `transformation` is either required or explicitly marked optional; a
missing required member is `missing_field` ([6](#6-validation)). An unlisted
member MUST NOT appear in `transformation` (`unknown_field`, [6](#6-validation)).

| Field | Type | Required | Description |
|---|---|---|---|
| `operation` | enum or extension | yes | One of `generate`, `summarize`, `translate`, `plan`, `route`, `compose`, `retrieve`, `edit`, `review`, `verify`, `build`, `publish`, `decide`, or an extension value matching `EXT` (3.9). |
| `parameters` | object | no | Closed object of explicit model parameters: `temperature` (number, 0 to 2), `top_p` (number, 0 to 1), `top_k` (integer, >= 0), `max_tokens` (integer, >= 1), `seed` (integer), `stop_sequences` (array of strings), `provider_specific` (object, open — the only open object in the record). "Integer" means a JSON number with an integral value within +/-(2^53-1); larger values (such as 64-bit seeds) MUST be carried as strings inside `provider_specific`. A `stop_sequences` element that is not a string is `invalid_field` at the element's own path (for example `/transformation/parameters/stop_sequences/1`, [6.2](#62-error-model)). |
| `parameters_hash` | string | yes | Pattern `HASH`, computed per [PEL.md](./PEL.md) section 3; `EMPTY_HASH` when `parameters` is absent. |
| `system_prompt_hash` | string | no | Computed per [PEL.md](./PEL.md) section 3; omitted when there is no system prompt. |
| `input_hash` | string | no | Computed per [PEL.md](./PEL.md) section 3; omitted when there is no user input. |
| `hash_alg` | string | no | `"sha256"` (the default when absent) or `"hmac-sha256"` (keyed prompt hashing). When `hash_alg` is `"hmac-sha256"`, each present prompt hash MUST match `^hmac-sha256:[0-9a-f]{64}$` and `hash_key_id` MUST be present; otherwise each present prompt hash MUST match `HASH` and `hash_key_id` MUST be absent. Violations of these rules are `invalid_field`: a missing or forbidden `hash_key_id` is reported at `/transformation/hash_key_id`, and a prompt hash that does not match the mode at its own path. |
| `hash_key_id` | string | no | Pattern `^[A-Za-z0-9._:-]{1,128}$`; an opaque identifier of the producer's HMAC key that MUST NOT reveal the key. |
| `description` | string | no | Human-readable description of the transformation. |

**Provider-Specific Parameters:**

The `provider_specific` object contains parameters unique to the provider indicated by
`origin.producer_type` and `origin.producer_id`:

```jsonc
"provider_specific": {
  // OpenAI
  "frequency_penalty": 0.5,
  "presence_penalty": 0.2,
  "logit_bias": { "50256": -100 },
  "response_format": { "type": "json_object" },

  // Anthropic
  "metadata": { "user_id": "..." },

  // Ollama
  "num_ctx": 131072,
  "mirostat": 2,
  "mirostat_tau": 5.0
}
```

Hash values MUST be computed as defined in [`PEL.md`](./PEL.md) section 3. LLM outputs
are non-deterministic: the parameters and their hash support **audit evidence**
("Was temperature=0 used as required?"), not reproduction. Unkeyed prompt hashes of
guessable text are open to dictionary attack (PEL section 3).

### 3.5 `context` Block

Optional additional metadata. `context` is a closed object; all fields are optional.
When `context` is present, a member not listed below MUST NOT appear
(`unknown_field`, [6](#6-validation)).

| Field | Type | Description |
|---|---|---|
| `models_used` | array of string | Models that contributed (`model_id@version`). |
| `datasets` | array of string | Training-data references. |
| `planning_docs` | array of string | Planning documents used. |
| `memory_sources` | array of string | Memory systems accessed (`type:identifier`). |
| `tools_invoked` | array of string | Tools called (`tool_id@version`). |
| `provider_refs` | array of object | Entries have exactly `provider` and `request_id` (non-empty strings), for correlation with provider logs. |

A member of the wrong JSON type is `invalid_field` at the member's path; an array
element of the wrong type is `invalid_field` at the element's own path (for example
`/context/models_used/1`). The same element-path rule applies to every array-valued
member of the record ([6.2](#62-error-model)).

### 3.6 `integrity` Block

Carries the cryptographic integrity data for the record. `integrity` is a closed
object. `content_hash` and `record_hash` are required; a missing member MUST NOT be
omitted (`missing_field`, [6](#6-validation)). An unlisted member MUST NOT appear
in `integrity` (`unknown_field`, [6](#6-validation)).

| Field | Type | Required | Description |
|---|---|---|---|
| `content_hash` | string | yes | `sha256:` of the output content (PEL section 3). |
| `record_hash` | string | yes | Computed per [PEL.md](./PEL.md) section 3. |
| `signature` | object | no | Optional signature (below). |

This section is the ONLY normative field table for the signature object
([PEL.md](./PEL.md) section 4 defines the encodings and the signing input). When
present, `signature` has exactly these members:

| Field | Type | Required | Description |
|---|---|---|---|
| `algorithm` | string | yes | Non-empty string; v0.2 signers use `"ed25519"` (PEL section 4). |
| `key_id` | string | yes | Non-empty string (PEL section 4). |
| `signer_id` | string | yes | Non-empty string naming the party that signed; it MAY differ from `origin.producer_id` (the signer attests that it observed the producer produce this record), and it MUST be pseudonymous for a human signer. |
| `signed_at` | string | yes | Timestamp per [3.1](#31-top-level-scalar-fields). |
| `value` | string | yes | Base64url signature value (PEL section 4). |
| `timestamp_token` | string | no | An RFC 3161 time-stamp token over the signature: base64url without padding, matching `^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-]{2,3})?$` and at least 64 characters long (otherwise `invalid_field`), content defined in PEL section 7. Producers MUST set a value that decodes strictly per PEL section 7.3; record validation checks only the pattern and the minimum length. Validators MUST NOT reject a record because of the token's content. A value that violates this syntax is `invalid_field` at `/integrity/signature/timestamp_token` during record validation; a value that satisfies it never changes the verification result (PEL section 7.5). |

No other members. The v0.1 members `integrity.parent_hashes` and
`signature.certificate_chain` are removed and are rejected as unknown members. An
unsigned record can verify on its own (PEL section 5), but chain verification
([4](#4-chaining)) requires every record to be signed.

The 64-character minimum is a floor, not an estimate: every DER `TimeStampToken` contains
at least the 32-byte SHA-256 `hashedMessage`, the `id-signedData` and `id-sha256` object
identifiers and a `genTime`, more than 48 bytes in all, so the floor rejects empty and
placeholder values without constraining real tokens.

### 3.7 Record Coordinate

A **CPL coordinate** is the minimal tuple that uniquely identifies a provenance record:

```
(cpl_version, record_id, record_hash)
# e.g. ("0.2", "cpl:550e8400-e29b-41d4-a716-446655440000", "sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b")
```

A `cpl_record` input reference MUST carry its parent's `record_id` (as `ref_id`) and
`record_hash` (as `hash`) ([3.3](#33-input_refs-block)).

### 3.8 Example Records

**Example A** (root generation, signed):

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

**Example B** (composition of Example A with a tool result, marked retroactive, signed):

```json
{
  "cpl_version": "0.2",
  "record_id": "cpl:660e8400-e29b-41d4-a716-446655440001",
  "timestamp_utc": "2026-01-19T10:31:00.000Z",
  "origin": {
    "producer_type": "orchestrator",
    "producer_id": "example-orchestrator",
    "producer_version": "v2.1.0",
    "execution_environment": "local"
  },
  "input_refs": [
    {
      "ref_type": "cpl_record",
      "ref_id": "cpl:550e8400-e29b-41d4-a716-446655440000",
      "hash": "sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b"
    },
    {
      "ref_type": "tool_result",
      "ref_id": "search:query123",
      "hash": "sha256:5021e624e752b001ce3e3846e8f158ed4aeb93a4c9a72fdb35a0c5b14a0eea84"
    }
  ],
  "transformation": {
    "operation": "compose",
    "parameters_hash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "description": "Combined the model response with search results"
  },
  "context": {
    "tools_invoked": ["search@v1.2"]
  },
  "extensions": {
    "x-hcpl-retroactive": {
      "source": "git+board",
      "recorded_at": "2026-01-20T09:00:00.000Z"
    }
  },
  "integrity": {
    "content_hash": "sha256:1832ff37faf1128bafd344ce792dacdb44cb425d5443a60ca5a71e329bacb516",
    "record_hash": "sha256:2cc6fcffb3e210324ecd972e31fa416c8c2ae8b98549cd43aaec2fcb83289832",
    "signature": {
      "algorithm": "ed25519",
      "key_id": "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk",
      "signer_id": "example-signer",
      "signed_at": "2026-01-20T09:00:00.000Z",
      "value": "6bh9tq0TyzYEHkaQ2diU-8s5KqH1UfI4aXZeLN59fDGk79Eo-KtQYJ_6Ow0plnDZdQjF8GN15YC3jQUo83_VAw"
    }
  }
}
```

Both examples are signed with the RFC 8032 section 7.1 TEST 1 key
(`key_id` `ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk`). Example A's user
input is the UTF-8 text `"Summarize the release notes."` and its content is
`"Release 0.2 binds every input by hash."`. Example B's tool result is the bytes
`{"results":[]}` and its content is
`"Release 0.2 binds every input by hash. No search results were found."` (no
trailing newlines).

### 3.9 Extensions

The top-level `extensions` object is the **only open object** in a record. It is
optional; when present it MUST contain at least one member. Each member name MUST
match the pattern `EXT = ^x-[a-z0-9]+(-[a-z0-9]+)+$` (the form
`x-<vendor>-<name>`); a member name that does not match is `invalid_field`
([6](#6-validation)). The vendor segment `"hcpl"` is reserved for this
specification. Extension values may be any JSON value. Extensions are covered by
`record_hash` and the signature.

The extension names registered in v0.2:

| Extension | Value schema | Purpose |
|---|---|---|
| `x-hcpl-retroactive` | an object with exactly `source` (non-empty string naming the evidence, for example `"git+board"`) and `recorded_at` (a timestamp per [3.1](#31-top-level-scalar-fields), the time the record was created) | Marks a record created after the fact from other evidence. Such records are valid and verifiers MUST report them distinctly ([4](#4-chaining)). In a retroactive record `timestamp_utc` stays the time of the original operation ([3.1](#31-top-level-scalar-fields)) while `recorded_at` is the time the record was created. |
| `x-hcpl-transition` | an object, [3.12](#312-state-transitions) | Marks a record as one state transition of a long-lived subject (a lease, a capability, a storage object) and names the subject and the states. |
| `x-hcpl-relations` | an object, [3.13](#313-input-relations-and-iterations) | States how each `cpl_record` parent relates to the record: consumed (`derived_from`), caused it (`triggered_by`) or replaced by it (`supersedes`). |
| `x-hcpl-iteration` | an object, [3.13](#313-input-relations-and-iterations) | Places the record in a pass of a loop: the loop's identifier and the iteration number. |
| `x-hcpl-profile` | an object, [3.14](#314-profiles) | Declares a profile other than the default: an unsigned record bound only by its chain (`chained-only`), or content kept only as its digest (`digest-only`). |
| `x-hcpl-release-source` | an object with `commit`, `tree`, and `manifest_sha256` strings | Binds the release source Git commit and tree object IDs (40 lowercase hexadecimal digits each) and the PEL SHA-256 digest of the committed-source manifest distributed alongside the release. All three members are required. |

Trusted timestamps (D17) are not carried in `extensions`: `extensions` is covered by `record_hash` and the signature, so a token placed there would change the bytes it attests. They are carried in `integrity.signature.timestamp_token` ([3.6](#36-integrity-block)), as defined in PEL section 7.

A well-formed `extensions` key that a validator does not know produces the warning
`unknown_extension` ([6](#6-validation)), which does not affect validity. SDKs MUST
preserve all members they do not understand, including extensions, on round-trip;
discarding them changes the canonical bytes and therefore the `record_hash`.
Extension values of `producer_type`, `operation` and `ref_type` use the same `EXT`
syntax and are accepted without a warning. The extension values with the vendor
segment `hcpl` that this specification registers are listed in
[3.11](#311-registered-extension-values).

### 3.10 Versioning

`cpl_version` identifies the wire format (record model, canonicalization, hashing and
signing encodings) and changes only when the wire format changes. Every such change,
including adding a vocabulary term, MUST increment `cpl_version`; registering a new
extension name does not, and neither does registering an extension value of
`producer_type`, `operation` or `ref_type` with the reserved vendor segment `hcpl`
([3.11](#311-registered-extension-values)): a v0.2 implementation that predates the
registration already accepts every such value, and accepts a registered extension
name with the warning `unknown_extension`. An implementation MUST reject a record whose `cpl_version`
it does not implement (`unsupported_version`, [6](#6-validation)); a v0.2
implementation MUST reject `"0.1"` records: there is no v0.1 compatibility and no
automatic upgrade (v0.1 history is carried forward only by issuing new v0.2
records).

SDK package versions follow semantic versioning independently of `cpl_version`.

**Promotion path (informative).** The `x-hcpl-*` registrations of
[3.11](#311-registered-extension-values) and later sections let v0.2 producers state
what the closed record model has no member for, without a wire change. If a later
`cpl_version` makes them first-class, the intended mapping is the one below; until
then producers use the registered form, and a producer that used a private extension
for the same purpose (an `x-<vendor>-*` operation, ref type or extension) migrates to
the registered form within v0.2.

| v0.2 registered form | First-class form intended for a later `cpl_version` |
|---|---|
| `operation` `x-hcpl-<op>` (3.11) | `operation` `<op>` in the vocabulary of 3.4 |
| `ref_type` `x-hcpl-<type>` (3.11) | `ref_type` `<type>` in the vocabulary of 3.3, with `-` written as `_` |
| `extensions["x-hcpl-transition"]` (3.12) | a top-level `subject` object with the same members |
| `extensions["x-hcpl-relations"]` (3.13) | a `relation` member of each `cpl_record` entry of `input_refs`, `derived_from` when absent |
| `extensions["x-hcpl-iteration"]` (3.13) | a top-level `iteration` object with the same members |
| `extensions["x-hcpl-profile"]` (3.14) | an `integrity.profile` object with the same members |

### 3.11 Registered Extension Values

The vendor segment `hcpl` is reserved for this specification (3.9). The values below
are registered extension values: they match `EXT`, so every v0.2 validator accepts
them, and this section gives them a fixed meaning. A producer that means one of these
SHOULD use the registered value rather than a private one. An `x-hcpl-*` value that is
not registered here is still accepted (it matches `EXT`) but has no defined meaning.

**Lifecycle operations** (`transformation.operation`). They record a change to a
resource that AI work uses or produces, rather than a transformation of content, and
are normally used with `x-hcpl-transition` ([3.12](#312-state-transitions)):

| Value | Meaning |
|---|---|
| `x-hcpl-create` | The subject was brought into existence. |
| `x-hcpl-provision` | A resource or capability was installed or made ready on a host. |
| `x-hcpl-advertise` | A producer or host announced a capability or resource as available. |
| `x-hcpl-grant` | A lease or permission on a resource was granted. |
| `x-hcpl-deny` | A request for a lease or permission was refused. |
| `x-hcpl-renew` | The term of a lease was extended. |
| `x-hcpl-attach` | The subject was bound to another subject (for example a storage object to a lease). |
| `x-hcpl-update` | The state or contents of the subject changed in place. |
| `x-hcpl-retain` | The subject was kept beyond its default lifetime. |
| `x-hcpl-release` | The holder gave a lease up. |
| `x-hcpl-expire` | A lease or subject reached the end of its term. |
| `x-hcpl-revoke` | An authority withdrew a lease or permission before the end of its term. |
| `x-hcpl-evict` | A holder was removed to free the resource for another. |
| `x-hcpl-delete` | The subject was removed. |
| `x-hcpl-transition` | Any other change of the subject's state. |

**Resource reference types** (`input_refs[].ref_type`):

| Value | `ref_id` | Meaning |
|---|---|---|
| `x-hcpl-lease` | the lease identifier | A time-bounded grant of a resource to a holder. |
| `x-hcpl-capability` | the capability identifier | A declared ability of a producer or host (a model, a tool, a hardware class). |
| `x-hcpl-lane` | the lane identifier | An execution lane that runs AI work: a model endpoint, a worker slot or a queue. |
| `x-hcpl-storage-object` | the object identifier | A stored object that AI work reads or writes. |
| `x-hcpl-unresolved-record` | a `record_id` | A CPL record that the producer names but whose `record_hash` it could not obtain. |

The `hash` of a resource reference follows 3.3: `H` of the exact bytes of the
referenced input. A producer that binds the state of the resource hashes a
serialization of that state; a producer that binds only its identity uses the UTF-8
bytes of `ref_id` (an *identity binding*), which proves nothing about the resource
beyond its name. An `x-hcpl-unresolved-record` reference is an identity binding of a
`record_id`. It is not an edge ([4.2](#42-definitions)): chain verification ignores
it, and a producer SHOULD use a `cpl_record` reference instead whenever the record's
`record_hash` is available.

### 3.12 State Transitions

A long-lived *subject* — a lease, a capability, a storage object — changes state over
time. Each change is one record whose `extensions` carry `x-hcpl-transition`; the
records about one subject form its history. The value is an object with exactly these
members:

| Member | Type | Required | Description |
|---|---|---|---|
| `subject_type` | string | yes | The `ref_type` of the subject's input reference: a vocabulary value of 3.3 or an extension value matching `EXT`, normally one of the resource reference types of 3.11. |
| `subject_id` | string | yes | Non-empty identifier of the subject, the `ref_id` of its input reference. |
| `from` | string or null | yes | The state before the transition, non-empty; null when the subject did not exist before. |
| `to` | string or null | yes | The state after the transition, non-empty; null when the subject no longer exists. |
| `sequence` | integer | no | The position of this transition in the subject's history, at least 1. |

Rules, checked by record-model validation ([6](#6-validation)); every violation is
`invalid_field` (a missing or unlisted member is `missing_field` or `unknown_field`)
at the path of the member under `/extensions/x-hcpl-transition`:

- `input_refs` MUST contain an entry whose `ref_type` equals `subject_type` and whose
  `ref_id` equals `subject_id` (the *subject reference*), so the subject is bound by
  hash like every other input; its absence is reported at
  `/extensions/x-hcpl-transition/subject_id`. This rule is checked only when
  `subject_type` and `subject_id` are themselves valid and `input_refs` is an array.
- `sequence` is an integer as defined in [3.4](#34-transformation-block).

Conventions (not checked by a validator):

- `transformation.operation` SHOULD be a lifecycle operation of 3.11.
- The record's content SHOULD be the JCS bytes ([PEL.md](./PEL.md) section 2) of a
  *transition document*: a JSON object whose members include `operation` and
  `subject_type`, `subject_id`, `from` and `to` with the values of the record, so that
  `integrity.content_hash` is `H` of that document. A producer MAY add further members
  (for example the actor, a reason or the time); they are bound by the content hash
  and, like every member a producer writes, MUST NOT carry personal data in the clear
  or secrets ([8.1](#81-privacy-considerations)).
- Each transition record after the first for a subject SHOULD reference the subject's
  previous transition record as a `cpl_record` input with the relation `supersedes`
  ([3.13](#313-input-relations-and-iterations)), so that the history is a hash-linked
  chain; when that record's `record_hash` is not available, the producer
  references it as `x-hcpl-unresolved-record` (3.11).
- When `sequence` is present it SHOULD be one greater than the `sequence` of the
  subject's previous transition. Consumers order a subject's history by `sequence`
  when present, otherwise by the chain and then by `timestamp_utc`.

Example (`extensions` of a lease grant whose input references include
`{"ref_type": "x-hcpl-lease", "ref_id": "lease:7f3a", "hash": ...}`):

```json
{
  "x-hcpl-transition": {
    "subject_type": "x-hcpl-lease",
    "subject_id": "lease:7f3a",
    "from": null,
    "to": "granted",
    "sequence": 1
  }
}
```

### 3.13 Input Relations and Iterations

Every `cpl_record` input is an edge ([4.2](#42-definitions)), and an edge on its own
says only that the parent contributed. When AI work loops — a review rejects a draft
and the step runs again — a verifier also needs to know which parent was consumed,
which one caused the step to run, and which earlier result the new one replaces. Two
registered extensions state this.

**`x-hcpl-relations`** is an object with at least one member. Each member name is the
`ref_id` of a `cpl_record` entry of the record's `input_refs`, and its value is the
relation of that parent to the record:

| Relation | Meaning |
|---|---|
| `derived_from` | The parent's output is an input of this record. This is the meaning of every `cpl_record` input that has no member in `x-hcpl-relations`. |
| `triggered_by` | The parent caused this record's operation to run — for example a review that rejected the previous iteration of a loop, or a failure that started a repair — whether or not its output is also consumed. |
| `supersedes` | This record replaces the parent as the current result of the same step, or as the current state of the same subject: a later iteration of a loop, or a later transition of the same subject ([3.12](#312-state-transitions)). |
| an extension value matching `EXT` | A producer-defined relation. |

**`x-hcpl-iteration`** is an object with exactly these members:

| Member | Type | Required | Description |
|---|---|---|---|
| `loop_id` | string | yes | Non-empty identifier of the loop, stable across its iterations (for example the name of the loop's back edge or of the step that repeats). |
| `iteration` | integer | yes | The pass of the loop this record belongs to, at least 1 for the first pass. |

Rules, checked by record-model validation ([6](#6-validation)); every violation is
`invalid_field` (a missing or unlisted member of `x-hcpl-iteration` is `missing_field`
or `unknown_field`):

- `x-hcpl-relations` is an object with at least one member (path
  `/extensions/x-hcpl-relations`).
- Each member name of `x-hcpl-relations` equals the `ref_id` of an `input_refs` entry
  whose `ref_type` is `cpl_record`, and each value is a relation of the table above
  (path `/extensions/x-hcpl-relations/<name>`, the name escaped per RFC 6901). The
  name rule is checked only when `input_refs` is an array.
- `loop_id` is a non-empty string and `iteration` is an integer as defined in
  [3.4](#34-transformation-block), at least 1 (paths under
  `/extensions/x-hcpl-iteration`).

Relations do not change chain verification ([4.5](#45-chain-verification-algorithm)):
every `cpl_record` input is an edge whatever its relation, so a loop's records form a
DAG whose earlier iterations are ancestors of the later ones and stay in the bundle.

Conventions (not checked by a validator): a record of iteration *n* greater than 1
SHOULD reference the record that caused the new pass with `triggered_by` and the
record of iteration *n* − 1 of the same step with `supersedes`, and SHOULD carry
`x-hcpl-iteration` with the same `loop_id`.

Example (`extensions` of the second execution of a reviewed step, whose `input_refs`
reference the plan, the first execution and the rejecting review):

```json
{
  "x-hcpl-iteration": {"loop_id": "review-loop", "iteration": 2},
  "x-hcpl-relations": {
    "cpl:00000002-0000-4000-8000-000000000002": "supersedes",
    "cpl:00000003-0000-4000-8000-000000000003": "triggered_by"
  }
}
```

### 3.14 Profiles

A *profile* is what a producer promises about a record beyond the record model:
whether it is signed, and whether its content is kept. The default v0.2 profile is a
signed record whose content the producer can supply. A producer that departs from it
SHOULD say so in the record, where the statement is covered by `record_hash` and by
every descendant's `input_refs` binding: a profile cannot be changed after the fact
without breaking the chain.

**`x-hcpl-profile`** is an object with at least one of these members:

| Member | Type | Description |
|---|---|---|
| `signing` | string | `"signed"`: the record carries a signature. `"chained-only"`: the producer does not sign the record; it is bound to its chain only by `record_hash` and by its descendants' `input_refs`. |
| `content` | string | `"full"`: the producer keeps the content and can supply it to a verifier. `"digest-only"`: the producer deliberately does not keep or publish the content; `integrity.content_hash` is the only evidence of it. |
| `content_reason` | string | Non-empty reason the content is digest-only, for example `"policy"`, `"size"` or `"not_canonical"`; present only with `content` `"digest-only"`. |

Rules, checked by record-model validation ([6](#6-validation)); every violation is
`invalid_field` at the path of the member under `/extensions/x-hcpl-profile` (an
unlisted member is `unknown_field`):

- The value is an object with at least one member (path `/extensions/x-hcpl-profile`).
- `signing` is `"signed"` or `"chained-only"`; `content` is `"full"` or
  `"digest-only"`; `content_reason` is a non-empty string and is present only when
  `content` is `"digest-only"`.
- A record whose `signing` is `"chained-only"` MUST NOT carry `integrity.signature`
  (reported at `/extensions/x-hcpl-profile/signing`).

Verification ([PEL.md](./PEL.md) section 5.2, step 6):

- A record that declares `signing` `"signed"` and carries no signature fails with
  `signature_missing` even when the caller does not require a signature: removing a
  signature, which `record_hash` does not cover, is detected.
- A record that declares `signing` `"chained-only"` carries no signature. When the
  caller requires a signature it fails with `profile_not_accepted`, so a verifier
  that does not accept the profile says why instead of reporting a missing signature;
  otherwise it verifies with `signed` false.
- A record without `x-hcpl-profile` behaves as in v0.2 before this registration.

*Profile negotiation.* A chain verifier accepts the signed profile always and the
chained-only profile only when it is configured to
([4.5](#45-chain-verification-algorithm) step 2). The verifier states what it
accepts; each record states what it is; a record outside the accepted set fails with
`profile_not_accepted`. A record that declares nothing is never treated as
chained-only, so accepting the profile cannot downgrade a record that did not ask for
it. The verification report lists `signed` per record, so a valid chain that contains
chained-only records is reported distinctly.

A `"digest-only"` declaration tells a verifier that content bytes are *withheld*:
they will not be supplied, by design. A record without it whose content is not
supplied is merely *absent* from this verification. Content checks (PEL section 5.2,
step 5) are unchanged: when content bytes are supplied they are checked whatever the
profile.

## 4. Chaining

### 4.1 Propagation Rules

CPL records form a directed acyclic graph (DAG) under the edges defined in
[4.2](#42-definitions). The propagation rules are:

1. **Every meaningful step emits a record.** No silent processing: every meaningful
   transformation creates a record.
2. **Every input is listed in `input_refs`, CPL or not.** Each input, regardless of
   `ref_type`, is listed in `input_refs` with its `hash` ([3.3](#33-input_refs-block)),
   so parents are bound by `record_hash` and never by content hash.
3. **External outputs are wrapped, not trusted.** Content from external providers
   receives a record with `producer_type: external_llm` and the provider's
   identifiers — verifiers track what the provider claimed, not that the claim is
   trusted.
4. **Memory sources are recorded.** When memory systems (RAG, vector databases,
   caches) contribute, the record SHOULD include references in `memory_sources`
   ([3.5](#35-context-block)). Retrieval acceleration cannot erase attribution.

### 4.2 Definitions

- **Edge.** Record C has an edge to record P when an `input_refs` entry of C has
  `ref_type` `cpl_record` and `ref_id` equal to P's `record_id`; P is a parent of C.
  An *ancestor* of C is any record reachable by the transitive closure of parent.
- **Chain.** The directed graph of a set of records under these edges. A valid chain
  is a DAG; diamonds — a record reachable by two paths — are allowed. Sibling records
  with identical content are distinct records: distinct `record_id`, hence distinct
  `record_hash`.
- **Root.** A record with no `cpl_record` inputs; its non-CPL inputs are still
  hash-bound ([3.3](#33-input_refs-block)).
- **Terminal record.** The single record of which every other record in the chain is
  an ancestor. The *subject* is the terminal record together with the artifact whose
  bytes hash to the terminal record's `integrity.content_hash`.
- **Complete.** Every `cpl_record` input of every record resolves, by `ref_id`, to a
  record in the set, and the input's `hash` equals that record's `record_hash`.

### 4.3 Retroactive Records

A record whose `extensions` contain `x-hcpl-retroactive` ([3.9](#39-extensions)) is
retroactive. Retroactive records are valid; verifiers MUST report them distinctly
([4.6](#46-verification-report)) and MUST NOT hide them or treat them as failures.
In a retroactive record, `timestamp_utc` is the time the recorded operation occurred
and `recorded_at` is the time the record was created.

### 4.4 Limits

Default limits:

| Limit | Default | Notes |
|---|---|---|
| `max_bundle_bytes` | 268435456 (256 MiB) | Applied by bundle verification in section 5. |
| `max_records` | 100000 | Maximum records in a chain. |
| `max_record_bytes` | 1048576 (1 MiB) | Measured as the length of the record's JCS bytes. |
| `max_input_refs` | 1024 | Entries in one record's `input_refs`. |
| `max_nesting_depth` | 256 | Nesting depth of a parsed document (record, bundle or key file), defined below; applied when the document is parsed (PEL section 2.2). |

A verifier MUST accept every input within these defaults, MAY be configured with other
limits, and MUST report the limits it applied ([4.6](#46-verification-report)).
Exceeding a limit is `limit_exceeded`.

`max_nesting_depth` MAY be configured lower than 256 but MUST NOT be configured higher; 256 is also the limit of PEL section 2.2 for canonicalization. A verifier given a `max_nesting_depth` greater than 256 MUST treat it as a configuration error and MUST NOT verify.

The per-record checks of [4.5](#45-chain-verification-algorithm) (step 1 and the PEL section 5.2 procedure of step 2) use the same effective `max_nesting_depth` as the bundle parse.

**Nesting depth.** The nesting depth of a JSON value is 0 for a scalar (a string, number,
`true`, `false` or `null`) and 1 plus the largest depth of its elements or member values
for an array or object, so an empty array or object has depth 1; member names do not
count. The nesting depth of a document is the depth of its top-level value. `"x"` has
depth 0, `[]` and `[1]` have depth 1, and `[[1]]`, `{"a":{"b":1}}` and `{"a":[1]}` have
depth 2. A text of 256 `[`, then `0`, then 256 `]` has depth 256 and is accepted, as is
256 `[` followed by 256 `]`; with 257 of each it has depth 257 and is rejected. Example
A ([3.8](#38-example-records)) has depth 3. The depth is the largest number of arrays
and objects open at once, so a parser can meet this limit by counting open arrays and
objects and stopping when the count reaches `max_nesting_depth` + 1, or by parsing
iteratively. A verifier MUST accept every document whose nesting depth is at most
`max_nesting_depth` and MUST reject a deeper document with `limit_exceeded` before
canonicalizing it; implementations MUST NOT fail with a stack overflow or recursion error
on input of any depth. `max_nesting_depth` is applied when a document is parsed (PEL
section 2.2), with error path `""`, and not by step 1 of
[4.5](#45-chain-verification-algorithm); a key file that exceeds it fails with
`invalid_key_file` (PEL section 5.1).

Note (informative): a bundle adds two levels of nesting, the bundle object and its
`records` array, so a record whose nesting depth is 255 or 256 is valid on its own but
cannot be carried in a bundle verified under the default `max_nesting_depth`.

### 4.5 Chain Verification Algorithm

Inputs: a non-empty ordered list R of record values (already parsed per PEL section
2.2), a loaded trust store T (PEL section 5.1), the subject content hash S, optional
artifact bytes, limits, and the set of accepted profiles (the signing profiles of
[3.14](#314-profiles) the verifier accepts: `signed` always, and `chained-only` only
when the verifier is configured to accept it; by default `signed` alone). The algorithm MUST be iterative (no recursion; a chain of
`max_records` records MUST NOT exhaust the call stack) and MUST return a report
([4.6](#46-verification-report)) rather than throw. The steps, in order; the first
failing step ends verification (fail closed):

1. **Limits.** `len(R) > max_records` (path `/records`); a record's `input_refs` has
   more than `max_input_refs` entries (path `/records/<i>/input_refs`); a record's JCS
   length is greater than `max_record_bytes` (path `/records/<i>`):
   `limit_exceeded`, first by index.
2. **Per-record verification.** Run PEL section 5.2 steps 2 to 12 on every record, in
   list order, with trust store T, `require_signature` set and no content bytes;
   `require_signature` is not set for a record that declares the signing profile
   `chained-only` ([3.14](#314-profiles)) when the accepted profiles include
   `chained-only`. All records are verified (so the report is complete); if any fails,
   the chain fails with the error_code of the lowest-index failing record, and
   error_path `"/records/<i>"` followed by that record's error_path. Key trust
   (`unknown_key`, `signer_mismatch`, `key_outside_validity`, `signature_missing`) and
   profile acceptance (`profile_not_accepted`) are enforced here.
3. **Unique identifiers.** Two records MUST NOT share a `record_id`; if any two do:
   `duplicate_record_id` (path `/records/<j>/record_id`, where j is the smallest index
   whose `record_id` also occurs at a lower index; for the `record_id` sequence X, Y,
   Y, X, j is 2).
4. **Completeness.** Every `cpl_record` `input_refs` entry k of record i MUST have a
   `ref_id` equal to some record's `record_id`: `missing_ancestor` (path
   `/records/<i>/input_refs/<k>/ref_id`).
5. **Acyclicity.** Remove records with Kahn's algorithm (repeatedly remove records
   with no unremoved parents); if any record remains, the graph has a cycle
   (self-references included): `cycle_detected` (path `/records`).
6. **Hash linkage.** Every `cpl_record` entry's `hash` MUST equal the referenced
   record's `integrity.record_hash` (already proven equal to the recomputed value by
   step 2): `input_hash_mismatch` (path `/records/<i>/input_refs/<k>/hash`).
7. **Topological order.** Every parent MUST appear at a lower index than its child; a
   child out of order is a violation:
   `not_topological` (path `/records/<i>`, the first child out of order).
8. **Orphans.** The terminal record is the last element of R; every other record MUST
   be an ancestor of it (compute ancestors iteratively from the last record):
   `orphan_record` (path `/records/<i>`, lowest index that is not an ancestor).
9. **Subject binding.** The terminal record's `integrity.content_hash` MUST equal S:
   `subject_mismatch` (path `/subject/content_hash`).
10. **Artifact binding**, only when artifact bytes are supplied: H(artifact bytes) per
    PEL section 3.2 MUST equal S: `artifact_mismatch` (path `/subject/content_hash`).
11. **Report retroactive records** ([4.3](#43-retroactive-records)); this step never
    fails.

The order is used for these reasons: limits bound the work before any hashing;
completeness and acyclicity are checked on `ref_id` edges before hash linkage so that a
cycle is reported as `cycle_detected` (a hash-bound cycle is otherwise
unconstructible); ordering and orphan checks rely on the DAG.

### 4.6 Verification Report

The report is a JSON object with exactly: `valid` (boolean); `error_code` (string or
null); `error_path` (an RFC 6901 JSON Pointer string into the bundle, or null when
valid or when the code is `invalid_key_file`); `records` (array with one entry per
element of R in order when step 2 was reached, otherwise empty);
`retroactive_records` (record_ids of retroactive records in list order when step 2 was
reached, otherwise empty); `artifact_checked` (true only when artifact bytes were
supplied and step 10 was reached); `limits` (object with the five applied limits by
the names of [4.4](#44-limits)). Each `records` entry is the PEL section 5.3 result of
that record plus `record_id` (the record's `record_id` when it is a string, otherwise
null) and `retroactive` (boolean). Reports are compared as JSON values (member order
and whitespace are not significant); two conforming verifiers MUST produce equal
reports for the same inputs.

Example: the valid two-record chain of CPL Examples A and B
([3.8](#38-example-records)) — B is retroactive; both records are signed with
`key_id` `ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk` and have record
hashes `sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b`
(A) and `sha256:2cc6fcffb3e210324ecd972e31fa416c8c2ae8b98549cd43aaec2fcb83289832`
(B):

```json
{
  "valid": true,
  "error_code": null,
  "error_path": null,
  "records": [
    {
      "record_id": "cpl:550e8400-e29b-41d4-a716-446655440000",
      "retroactive": false,
      "valid": true,
      "error_code": null,
      "error_path": null,
      "record_hash": "sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b",
      "signed": true,
      "key_id": "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk",
      "warnings": []
    },
    {
      "record_id": "cpl:660e8400-e29b-41d4-a716-446655440001",
      "retroactive": true,
      "valid": true,
      "error_code": null,
      "error_path": null,
      "record_hash": "sha256:2cc6fcffb3e210324ecd972e31fa416c8c2ae8b98549cd43aaec2fcb83289832",
      "signed": true,
      "key_id": "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk",
      "warnings": []
    }
  ],
  "retroactive_records": ["cpl:660e8400-e29b-41d4-a716-446655440001"],
  "artifact_checked": false,
  "limits": {
    "max_bundle_bytes": 268435456,
    "max_records": 100000,
    "max_record_bytes": 1048576,
    "max_input_refs": 1024,
    "max_nesting_depth": 256
  }
}
```

### 4.7 Chain Error Codes

| Code | Step | Condition | Path |
|---|---|---|---|
| `limit_exceeded` | 1 | An input exceeds an applied limit ([4.4](#44-limits)) | `/records`, `/records/<i>/input_refs`, or `/records/<i>` |
| `duplicate_record_id` | 3 | Two records share the same `record_id` | `/records/<j>/record_id` |
| `missing_ancestor` | 4 | A `cpl_record` `ref_id` does not resolve to a record in R | `/records/<i>/input_refs/<k>/ref_id` |
| `cycle_detected` | 5 | The parent graph contains a cycle (self-references included) | `/records` |
| `input_hash_mismatch` | 6 | A `cpl_record` entry's `hash` differs from the referenced record's `integrity.record_hash` | `/records/<i>/input_refs/<k>/hash` |
| `not_topological` | 7 | A parent appears at a higher index than its child | `/records/<i>` |
| `orphan_record` | 8 | A record is not an ancestor of the terminal record | `/records/<i>` |
| `subject_mismatch` | 9 | The terminal record's `integrity.content_hash` differs from S | `/subject/content_hash` |
| `artifact_mismatch` | 10 | H(artifact bytes) per PEL section 3.2 differs from S | `/subject/content_hash` |

Per-record failures in step 2 report the record's own code (CPL section 6.3, PEL
sections 2.5, 3.7, 5.4).

## 5. Bundles

### 5.1 Bundle Format

A hornet-cpl-bundle is one JSON object with exactly these members; other members MUST NOT
be present:

- `bundle_version` (required): the string `"0.2"`. It identifies the bundle format and
  changes only when the bundle format changes.
- `subject` (required): an object with exactly two members, `name` and
  `content_hash`; other members MUST NOT be present. `name` MUST be a non-empty
  string and is informational; it SHOULD be the artifact's file name and MUST NOT
  affect verification. `content_hash` MUST match the pattern
  `^sha256:[0-9a-f]{64}$`; it is the H of the artifact bytes (H is defined in
  PEL section 3.2).
- `records` (required): a non-empty array of record objects embedded as JSON values,
  not as strings. Each element MUST be an object.
- `keys` (optional): an array of key-file entries in the PEL section 5.1 shape. When
  present, each entry MUST have that shape.

Files SHOULD be named `<name>.provenance.json`. Example bundle (contains Examples A
and B of [3.8](#38-example-records)):

```json
{
  "bundle_version": "0.2",
  "subject": {
    "name": "release-notes.txt",
    "content_hash": "sha256:1832ff37faf1128bafd344ce792dacdb44cb425d5443a60ca5a71e329bacb516"
  },
  "records": [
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
    },
    {
      "cpl_version": "0.2",
      "record_id": "cpl:660e8400-e29b-41d4-a716-446655440001",
      "timestamp_utc": "2026-01-19T10:31:00.000Z",
      "origin": {
        "producer_type": "orchestrator",
        "producer_id": "example-orchestrator",
        "producer_version": "v2.1.0",
        "execution_environment": "local"
      },
      "input_refs": [
        {
          "ref_type": "cpl_record",
          "ref_id": "cpl:550e8400-e29b-41d4-a716-446655440000",
          "hash": "sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b"
        },
        {
          "ref_type": "tool_result",
          "ref_id": "search:query123",
          "hash": "sha256:5021e624e752b001ce3e3846e8f158ed4aeb93a4c9a72fdb35a0c5b14a0eea84"
        }
      ],
      "transformation": {
        "operation": "compose",
        "parameters_hash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "description": "Combined the model response with search results"
      },
      "context": {
        "tools_invoked": ["search@v1.2"]
      },
      "extensions": {
        "x-hcpl-retroactive": {
          "source": "git+board",
          "recorded_at": "2026-01-20T09:00:00.000Z"
        }
      },
      "integrity": {
        "content_hash": "sha256:1832ff37faf1128bafd344ce792dacdb44cb425d5443a60ca5a71e329bacb516",
        "record_hash": "sha256:2cc6fcffb3e210324ecd972e31fa416c8c2ae8b98549cd43aaec2fcb83289832",
        "signature": {
          "algorithm": "ed25519",
          "key_id": "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk",
          "signer_id": "example-signer",
          "signed_at": "2026-01-20T09:00:00.000Z",
          "value": "6bh9tq0TyzYEHkaQ2diU-8s5KqH1UfI4aXZeLN59fDGk79Eo-KtQYJ_6Ow0plnDZdQjF8GN15YC3jQUo83_VAw"
        }
      }
    }
  ]
}
```

### 5.2 Bundle Rules

- One subject per bundle: a bundle MUST NOT describe several artifacts.
- `records` MUST contain the terminal record and its complete ancestry, each record
  exactly once, in topological order (every record after all records it references),
  so the terminal record is last. A bundle MUST NOT omit any ancestor of the
  terminal record.
- A bundle MUST NOT contain orphan records (records that are not the terminal record
  or one of its ancestors); verifiers MUST reject them (`orphan_record`,
  [4.5](#45-chain-verification-algorithm)).
- `keys[]` is informational only: verifiers MUST NOT use it for trust (trust comes
  from the verifier's key file, [PEL](PEL.md) section 5.1) and MUST NOT let it
  override the verifier's key file. Verifiers MUST still validate the shape of each
  `keys` entry and MAY report it.

### 5.3 Producing a Bundle

Starting from the terminal record, collect ancestors iteratively by following
`cpl_record` input_refs through the producer's record store; fail if any is missing.
Producers SHOULD order records by Kahn's algorithm from the roots, breaking ties by
ascending `record_id`, so the same chain always yields the same bundle bytes;
verifiers MUST accept any topological order and MUST NOT require a specific one. The
CLI command `hornet-cpl bundle` implements this section.

Note (informative): collection fails with `missing_ancestor` when a referenced record
is not in the producer's store, and with `cycle_detected` when the references form a
cycle. The terminal record is given, so it is always present: a reference back to it
from one of its ancestors (or from itself) is a cycle, `cycle_detected`, even when the
store does not hold the terminal record, and the terminal record as given is used,
never a copy looked up in the store. For `cycle_detected` the record named is the
smallest `record_id`, in Unicode code point order, among the records the ordering
could not place.

Note (informative): collection needs every ancestor of the terminal record, so a large
chain is costly to collect in memory or over a remote store. A producer's record store
needs one operation, a lookup of a record by `record_id` that returns the record or
nothing, and can offer a batched lookup of several `record_id`s at once. With these an
SDK can collect in two passes that hold only the record identifiers in memory: the
first walks the ancestry a page of lookups at a time and keeps each record's
`cpl_record` parents and `record_hash`, which is enough for the ordering above; the
second reads the records again in that order and writes the bundle's canonical bytes
as they arrive. The bytes are those of the bundle collected in memory. A record that
is absent or differs from the first pass by the time of the second fails collection
(`store_changed`); nothing in a bundle written so far can be trusted then.

### 5.4 Verifying a Bundle

Inputs: the bundle bytes, the verifier's key file, optional artifact bytes, limits,
and the accepted profiles ([4.5](#45-chain-verification-algorithm)). Steps in order; the first failure ends verification (fail closed):

1. Load the key file (PEL section 5.1): `invalid_key_file`.
2. Bundle size greater than `max_bundle_bytes` ([4.4](#44-limits)):
   `limit_exceeded` (path `""`).
3. Parse the bundle per PEL section 2.2: the PEL section 2.5 codes (path `""`).
4. If the top-level value is not an object: `invalid_bundle` (path `""`). Otherwise,
   `bundle_version` absent, not a string, or not `"0.2"`:
   `unsupported_bundle_version` (path `/bundle_version`).
5. Shape: a required member is missing, an unknown member is present, `subject` or
   `records` do not have the shape of
   [5.1](#51-bundle-format) (`records` empty or not an array, an element not an
   object), or a `keys` entry is malformed: `invalid_bundle` (path to the offending
   member). When there are several violations, the one reported is the first in
   document order ([6.2](#62-error-model)); a malformed `keys` entry is reported at the
   entry's path `/keys/<i>`, and two `keys` entries with the same `key_id` are
   malformed, reported at the later entry's path. Record contents are not checked
   here; [4.5](#45-chain-verification-algorithm)
   step 2 checks them.
6. Run the chain verification algorithm ([4.5](#45-chain-verification-algorithm)) with
   R = `records`, T = the loaded key file (never `bundle.keys`), S =
   `subject.content_hash`, the artifact bytes and the accepted profiles.

Artifact binding: the verifier reads the artifact file as raw bytes in binary mode
with no transformation (no newline conversion, no decompression, no byte order mark
removal) and compares H(bytes) with `subject.content_hash` ([4.5](#45-chain-verification-algorithm)
step 10); step 9 separately binds the terminal record's `content_hash` to the same
value, so the artifact is the terminal record's output. When verification fails before
[4.5](#45-chain-verification-algorithm) is reached, the report ([4.6](#46-verification-report))
has `records` `[]`, `retroactive_records` `[]`, and `artifact_checked` `false`. The
CLI command `hornet-cpl verify-chain --bundle <file> --keys <key file>
[--artifact <file>] [--accept-profile chained-only]` implements this section and exits with status 0 if and only if
the report's `valid` is true.

### 5.5 Bundle Error Codes

| Code | Step | Condition |
|---|---|---|
| `unsupported_bundle_version` | 4 | `bundle_version` is absent, not a string, or not `"0.2"` |
| `invalid_bundle` | 4, 5 | The top-level value is not an object (step 4), or a bundle shape violation of [5.1](#51-bundle-format) (step 5) |

Complete bundle precedence: `invalid_key_file`, `limit_exceeded` (bundle size), the
PEL section 2.5 parse codes, `invalid_bundle` (top-level value not an object),
`unsupported_bundle_version`, `invalid_bundle`, then the
[4.7](#47-chain-error-codes) order.

## 6. Validation

### 6.1 Record model validation

The record model checks are the stage-2 checks of the verification procedure
(PEL section 5), in this order:

1. The top-level value is not an object. This MUST be reported first, with code
   `invalid_field` and path `""`, and takes precedence over every other stage-2
   code.
2. `cpl_version` is absent, is not a string, or is not `"0.2"`. The violation is
   `unsupported_version`.
3. All other rules of [3](#3-record-model).

### 6.2 Error model

Each finding has a `code` (a registered code), a `path` (an RFC 6901 JSON Pointer
into the checked document; `""` is the whole document, and for a missing member the
pointer to where it would be), and a `severity` (`"error"` or `"warning"`).
Human-readable messages are optional and are not part of conformance. A document is
valid if and only if it has no error findings.

The primary error reported MUST be chosen by stage order (PEL section 5), then by
the order of the codes in the stage's code table, then by document order:
depth-first traversal visiting object members in JCS member order and array
elements by ascending index, with a member's own finding before findings inside its
value. Warnings are listed in document order.

**Element paths.** When a member whose value must be an array is an array, each
element that does not satisfy the member's element rule (for example a non-string in
an array of strings) is a finding at that element's own path, `<member path>/<index>`,
and never at the member's path. This holds for every array-valued member of the
record, including the `context` lists (for example `/context/models_used/1`) and
`transformation.parameters.stop_sequences` (for example
`/transformation/parameters/stop_sequences/1`). A member that is not an array is
reported at the member's path, and findings inside an element that is an object (an
`input_refs` or `provider_refs` entry) are reported at their own paths within that
element.

All codes in CPL.md and PEL.md are lowercase snake_case (`^[a-z0-9_]+$`).

### 6.3 Record model codes

The record model codes are, in precedence order:

| Code | Raised when |
|---|---|
| `unsupported_version` | `cpl_version` is absent, is not a string, or is not `"0.2"`. |
| `missing_field` | A required member listed in section 3 is absent. |
| `unknown_field` | An object defined in section 3 carries a member other than those listed for it. |
| `invalid_field` | A value has the wrong JSON type, a value is not in the vocabulary and is not an extension value, a pattern or range rule is violated, an extension name is malformed, or the `hash_alg`/`hash_key_id` rules of [3.4](#34-transformation-block) are violated; an invalid `record_id` is reported as `invalid_field`. |
| `invalid_timestamp` | A timestamp does not match `TS` ([3.1](#31-top-level-scalar-fields)) or is not a valid calendar date and time. |
| `duplicate_input_ref` | Two `input_refs[]` entries share the same `(ref_type, ref_id)` pair ([3.3](#33-input_refs-block)). The path is `/input_refs/<j>`, where j is the smallest index whose pair also occurs at a lower index; only entries that are objects with string `ref_type` and `ref_id` are compared. |
| `unknown_extension` | An `extensions` key matches `EXT` but is not registered in [3.9](#39-extensions). This finding has severity `"warning"` and does not affect validity. |

Parse codes are defined in PEL section 2.5, hash codes in PEL section 3, and
signature and key codes in PEL section 5; chain codes in [4](#4-chaining) and
bundle codes in [5](#5-bundles) of this document.

### 6.4 Signature and hash verificat

A record is fully verified by the procedure of PEL section 5; trust comes from
pinned keys (PEL section 5). Signature and hash verification is fully specified
by PEL section 5.

## 7. Standardization Path

CPL is intentionally designed to be:

- Model-agnostic
- Provider-agnostic
- Tool-agnostic

This positions it as a candidate for industry-wide provenance standards. The schema may
evolve based on:

- Feedback from other implementations
- Emerging standards efforts
- Real-world usage patterns

Schema changes increment `cpl_version`. v0.2 is a breaking change from v0.1; v0.2
implementations MUST reject cpl_version "0.1" (see section 3.10).

## 8. Privacy

CPL **excludes** by default: original prompts, chain-of-thought reasoning, internal
deliberation, and user PII.

Privacy-preserving audit (without content exposure):

| Field | Contains | Enables |
|---|---|---|
| `parameters_hash` | `sha256:` of parameters | Verify claimed configuration |
| `input_hash` | `sha256:` of prompt/input | Correlate requests without exposure |
| `content_hash` | `sha256:` of output | Verify content integrity |

These hashes support audit questions ("Were the required parameters used?")
without revealing actual values. Organizations MAY retain original data separately
with access controls, using hashes for correlation.

### 8.1 Privacy Considerations

This subsection applies decisions D15 and D16 ([`DECISIONS.md`](./DECISIONS.md)). It is
informative except for the one requirement stated in 8.1.1; the requirements it
refers to are normative where they are stated. It is written with data-protection
regimes such as the GDPR in mind. CPL supports evidence for data-protection
obligations; nothing here is a legal assessment. The security consequences are in
[`SECURITY-CONSIDERATIONS.md`](./SECURITY-CONSIDERATIONS.md) sections 9 and 14.

#### 8.1.1 No personal data in the clear

Records MUST NOT carry personal data in the clear.

This covers every member a producer writes, not only the content and the prompts, which
a record never holds. The members most likely to carry personal data by accident are
`producer_id` and `signer_id`, `input_refs[].ref_id`, `transformation.description`,
`transformation.parameters.provider_specific` (for example a provider's end-user
identifier), `context.provider_refs`, `context.memory_sources` and extension values.
A `human` producer's `producer_id` and a human signer's `signer_id` are pseudonymous, as
required by [3.2](#32-origin-block) and [3.6](#36-integrity-block).
A pseudonym is still personal data for whoever can map it back to the person, so the
mapping belongs outside the records, under the producer's access control.

#### 8.1.2 Hashes of personal data are personal data

A record binds its content, its inputs and its prompts by hash. A hash is a deterministic
function of its input: when the input comes from a small or guessable set, and personal
data usually does, anyone who can enumerate candidates can recover it by hashing each
candidate and comparing (decision D5; PEL section 3.6). Hashing therefore pseudonymises
personal data; it does not anonymise it. A `content_hash`, an `input_refs[].hash` or an
unkeyed prompt hash over personal data is to be handled as personal data.

#### 8.1.3 Keyed hashing and crypto-shredding

In the keyed mode of decision D15 (`transformation.hash_alg` `hmac-sha256` with a
`hash_key_id`, [3.4](#34-transformation-block); PEL section 3.6), `system_prompt_hash`
and `input_hash` are HMAC-SHA256 digests under a secret key that the producer holds and
that never appears in a record or bundle. Without the key, the digests cannot be tested
against guesses. PEL section 3.6 states when producers should use this mode.

Destroying the key (crypto-shredding) makes those digests permanently unlinkable to the
prompts, while every record stays well-formed, immutable and verifiable. Only prompt
hashes are keyed: `content_hash` and `input_refs[].hash` never are, so an input that
would be guessable is better referenced as a container that includes secret random salt
(SECURITY-CONSIDERATIONS section 9 states the recommendation); deleting the salt and the
container later has the same effect as destroying a key. Using a separate key per
retention scope lets a producer shred one scope without touching the others
(SECURITY-CONSIDERATIONS section 14).

#### 8.1.4 Erasure and immutability

Records are immutable: changing any member that `record_hash` covers breaks the record's
`record_hash`, its signature and every descendant's `input_refs` binding. A request to erase personal
data therefore cannot be met by editing records in place. It is met by one or more of:

- deleting the records and bundles that carry the data, in every system that holds them.
  Deleting a record makes every bundle of its descendants incomplete (a missing ancestor,
  [4.7](#47-chain-error-codes)), so erasure removes evidence as well as data;
- destroying the HMAC key or the salt that makes a hash linkable (8.1.3), which keeps the
  chain verifiable;
- deleting the referenced inputs (documents, user input, tool results) that records bind
  only by hash; the records keep verifying, and the hashes can no longer be checked
  against those bytes.

The design that keeps erasure cheap is the one that 8.1.1 to 8.1.3 describe: no personal
data in records, pseudonymous identifiers whose mapping lives elsewhere, and keyed or
salted hashes wherever the hashed data is personal.

#### 8.1.5 Retention

Records and bundles are evidence and are kept as long as that evidence is needed; the
referenced inputs, the pseudonym mappings, the HMAC keys and the salts each have their
own retention period, which is normally shorter. Aligning each key with a retention scope
lets a producer end the linkability of a whole scope by destroying one key. Nothing in
CPL deletes anything: storage, transport and retention are the integrator's concern
([2](#2-non-goals)).

#### 8.1.6 What a verifier learns from a bundle

A bundle is designed to be handed to third parties, and it discloses everything its
records say in the clear:

- who and what took part: every `producer_type`, `producer_id` and `producer_version`,
  the models, tools, datasets, planning documents and memory sources in `context`, and
  every `signer_id` and `key_id`;
- what was done and when: every operation, description, parameter set, provider request
  identifier and timestamp, and the shape of the work, meaning how many steps there
  were and which inputs fed which step;
- the identifiers of all inputs (`ref_id`) and their hashes, the content hashes and
  the prompt hashes; any of these can be used to confirm a guess of the hashed bytes
  unless they are keyed or salted (8.1.2, 8.1.3).

A bundle does not disclose the content, the prompts or the bytes of any input. A
producer that publishes a bundle is publishing all of the above and chooses its
identifiers, descriptions and hashing mode with that in mind.

## 9. Related Documents

- [Lexicon](../LEXICON.md) — CPL terminology definitions
- [Architecture Overview](../architecture/OVERVIEW.md) — design goals and integration patterns
- [Trust Model](../architecture/TRUST_MODEL.md) — pinned-key trust and verification
- [DECISIONS](./DECISIONS.md) — operator decisions D1–D18 governing v0.2
