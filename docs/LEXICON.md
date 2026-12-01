# CPL Lexicon

> Standardized terminology for the Coordinate Provenance Layer specification (v0.2).

---

## Core Concepts

**CPL (Coordinate Provenance Layer)** - A model-external provenance layer that emits structured metadata alongside AI-generated content. Designed to be model-agnostic, provider-agnostic, and tool-agnostic. CPL enables verifiable provenance signatures without exposing chain-of-thought.

**HORNET** - *Hierarchical Origin & Reasoning Network for Encoded Traceability*. The broader provenance framework that CPL is part of. HORNET encompasses both the portable CPL format and system-specific internal tracking.

**CPL Record** - Immutable provenance entry forming a directed acyclic graph (DAG). Contains five blocks:
- Origin (producer type, ID, version, environment)
- Input references (parent CPL records, user inputs, etc.)
- Transformation metadata (operation, parameters hash)
- Context (models, datasets, tools invoked)
- Integrity (content hash, record hash, optional signature)

The three top-level scalar fields (`cpl_version`, `record_id`, `timestamp_utc`) are the
record coordinate and metadata — not a sixth block.

**CPL Coordinate** - The minimal tuple that uniquely identifies a provenance record (CPL section 3.7):
```
(cpl_version, record_id, record_hash)
```
Example: `("0.2", "cpl:550e8400-e29b-41d4-a716-446655440000", "sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b")`
(CPL Example A).

**PEL (Provenance Encoding Layer)** - The encoding mechanism used by CPL to structure and cryptographically secure provenance data. Includes RFC 8785 canonicalization, the content, parameters, prompt and record hashes (SHA-256), and optional Ed25519 signatures. Normative specification: `docs/specs/PEL.md` (canonicalization, hashing, signing, registries, verification).

---

## Record Structure

**Origin Block** - Describes what produced the output:
- `producer_type` - Category of producer (local_llm, external_llm, tool, orchestrator, agent, human, or an `x-<vendor>-<name>` extension value)
- `producer_id` - Stable identifier for the producer
- `producer_version` - Version string or commit hash
- `execution_environment` - Where execution occurred (local, remote, hybrid)

**Input References** - Array of references to inputs that contributed to the output:
- `ref_type` - Type of reference (cpl_record, user_input, memory, document, tool_result, artifact, attestation, or an extension value)
- `ref_id` - Identifier for the referenced entity; the referenced record's `record_id` when `ref_type` is `cpl_record`
- `hash` - The hash binding the input: the referenced record's `record_hash` for `cpl_record`, otherwise the SHA-256 of the input's exact bytes

**Transformation Block** - Describes what operation was performed:
- `operation` - Type of transformation (generate, summarize, translate, plan, route, compose, retrieve, edit, review, verify, build, publish, decide, or an extension value)
- `parameters` - Optional object containing explicit model parameters
- `parameters_hash` - SHA-256 of parameters object (for audit evidence)
- `system_prompt_hash` - SHA-256 of system prompt (for audit without exposure)
- `input_hash` - SHA-256 of user input/prompt (for audit without exposure)
- `description` - Optional human-readable description

**Context Block** - Additional metadata about the operation:
- `models_used` - Models that contributed (format: `model_id@version`)
- `datasets` - Training data references
- `planning_docs` - Planning documents used
- `memory_sources` - Memory systems accessed
- `tools_invoked` - Tools called during processing
- `provider_refs` - External provider reference IDs for log correlation

**Integrity Block** - Cryptographic verification data:
- `content_hash` - SHA-256 hash of the output content
- `record_hash` - SHA-256 of the canonical record without its signature (PEL section 3.4)
- `signature` - Optional Ed25519 signature

---

## Producer Types

| Type | Description |
|------|-------------|
| `local_llm` | Local model via Ollama, vLLM, or similar local inference |
| `external_llm` | External API provider (OpenAI, Anthropic, etc.) |
| `tool` | MCP tool, function call, or external service |
| `orchestrator` | System orchestration logic that combines multiple sources |
| `agent` | An autonomous software agent acting with delegated authority |
| `human` | A person; `producer_id` MUST be pseudonymous |

Extension values of the form `x-<vendor>-<name>` are also allowed (CPL section 3.9).

---

## Operations

| Operation | Description |
|-----------|-------------|
| `generate` | New content generation from a model |
| `summarize` | Condensing existing content |
| `translate` | Language or format translation |
| `plan` | Task decomposition and planning |
| `route` | Directing to appropriate handler |
| `compose` | Combining multiple sources into unified output |
| `retrieve` | Fetching from memory or storage |
| `edit` | Modifying existing content |
| `review` | Evaluating content or a decision for quality or correctness |
| `verify` | Checking that content or a claim is correct or authentic |
| `build` | Producing an artifact or build output |
| `publish` | Releasing or distributing an artifact |
| `decide` | Making or recording a decision |

---

## Reference Types

| Type | Description |
|------|-------------|
| `cpl_record` | Another CPL record (forms DAG linkage) |
| `user_input` | Original user request or prompt |
| `memory` | Memory item from a memory system |
| `document` | External document or file |
| `tool_result` | Output from tool execution |
| `artifact` | A file or build output |
| `attestation` | A third-party statement about an input, for example an in-toto/SLSA attestation or a C2PA manifest |

---

## Execution Environments

| Environment | Description |
|-------------|-------------|
| `local` | Entirely on local infrastructure |
| `remote` | Entirely on external/cloud infrastructure |
| `hybrid` | Mixed local and remote processing |

---

## Model Parameters

**Parameters Object** - Optional explicit model configuration captured for audit transparency. Common fields include temperature, top_p, top_k, max_tokens, seed, and stop_sequences.

**Common Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `temperature` | number | Randomness control (0.0 = deterministic, 2.0 = very random) |
| `top_p` | number | Nucleus sampling threshold (0.0-1.0) |
| `top_k` | integer | Top-k token selection limit |
| `max_tokens` | integer | Maximum output tokens |
| `seed` | integer | Random seed for reproducibility attempts |
| `stop_sequences` | array | Strings that terminate generation |

**Provider-Specific Parameters** - The `provider_specific` field within parameters contains settings unique to a particular provider (e.g., OpenAI's `frequency_penalty`, Anthropic's `metadata`, Ollama's `num_ctx`).

**Parameters Hash** - SHA-256 of the canonical serialization of the parameters object. Supports audit evidence (e.g., "Was temperature=0 used as required?") without exposing all parameter values. Note: LLM outputs are non-deterministic; same parameters will not produce same output.

**System Prompt Hash** - SHA-256 of the system prompt, enabling audit verification without exposing prompt content. Allows proving the same system prompt was used across deployments.

**Input Hash** - SHA-256 of the user input/prompt, enabling correlation and audit verification without exposing actual content.

**Empty Value Hash** - When a hash field has no value (e.g., no system prompt was used), use the SHA-256 of an empty string:
```
sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```
This indicates "no value provided" in a standardized way.

---

## Integrity Concepts

**Content Hash** - SHA-256 hash of the output content, enabling verification that content has not been modified since the CPL record was created.

**Record Hash** - The SHA-256 of the canonical serialization of a record without `integrity.signature` (PEL section 3.4). A child binds each parent through a cpl_record input reference whose `hash` is the parent's `record_hash`; v0.2 has no separate parent-hash list.

**Provenance Signature** - Ed25519 signature attesting to the claims in a CPL record, carried in `integrity.signature` with `algorithm` (`ed25519`), `key_id`, `signer_id`, `signed_at` and `value`, plus an optional `timestamp_token` (PEL section 4). Ed25519 is the only signature algorithm in v0.2; the registry of PEL section 6 reserves identifiers for later algorithms.

**Canonical Serialization** - The RFC 8785 JCS serialization of a CPL record (PEL section 2), the input of every hash and signature.

**DAG (Directed Acyclic Graph)** - The structure formed by CPL records through their `cpl_record` input references. Each record can have multiple parents, and records cannot reference themselves or create cycles.

---

## Trust Model

**Pinned-Key Trust** - The v0.2 trust model (decision D4): a verifier trusts exactly the Ed25519 public keys listed in its own key file. There is no certificate hierarchy and no central authority. Normative: `docs/specs/PEL.md` section 5.

**Key File** - The verifier's trust store: a JSON array of entries with `key_id`, `algorithm`, `public_key` and the optional `signer_id`, `not_before` and `not_after` (PEL section 5.1). Keys carried inside a record or a bundle never confer trust.

**Key ID** - `ed25519:` followed by the unpadded base64url SHA-256 of the 32-byte public key (PEL section 4.2). A signature names its key by `key_id`.

**Signer ID Pin** - An optional `signer_id` on a key-file entry: the key may then sign only as that `signer_id`.

**Key Validity** - The optional `not_before` and `not_after` bounds of a key-file entry, checked against the signature's `signed_at`. Revoking a key means removing its entry from the key file.

**Signer Attestation** - What a signature represents: "I, [signer], observed and recorded these claims." The signer attests to their observations, not to the trustworthiness of underlying providers. The signer (`signer_id`) and the producer (`producer_id`) may differ.

**Trusted Timestamp** - An optional RFC 3161 time-stamp token in `integrity.signature.timestamp_token` (PEL section 7). `signed_at` alone is the signer's claim, not a trusted time.

**Certificate Chains (roadmap)** - Certificate-based trust (issuing authorities and chains from a signing key to a trust anchor) is not part of v0.2; it is a v0.3 roadmap item described in the trust model document.

---

## Privacy Principles

CPL **excludes** by default:
- Original prompts (may contain sensitive data)
- Chain-of-thought reasoning
- Internal deliberation
- User PII

**Privacy-Preserving Audit** - CPL supports audit evidence without content exposure:

| Hash Field | Contains | Enables |
|------------|----------|---------|
| `parameters_hash` | SHA-256 of parameters | Verify claimed configuration |
| `system_prompt_hash` | SHA-256 of system prompt | Verify system instructions |
| `input_hash` | SHA-256 of user prompt | Correlate requests |
| `content_hash` | SHA-256 of output | Verify content integrity |

Organizations can retain the original data separately with appropriate access controls, using hashes for correlation and verification.

---

## Related Documents

- [CPL Specification](./specs/CPL.md) - What a record says: the record model, chaining, bundles, validation and privacy
- [PEL Specification](./specs/PEL.md) - How a record is made exact and tamper-evident: canonicalization, hashing, signing, registries, verification
- [Record JSON Schema](../schemas/cpl-record.schema.json) - The v0.2 record model as a JSON Schema
- [Architecture Overview](./architecture/OVERVIEW.md) - Design goals and integration patterns
- [Trust Model](./architecture/TRUST_MODEL.md) - Pinned-key trust and verification


**Platform service producer** - Use `tool` for intake, retrieval, or export.
Use `orchestrator` for the service coordinating a workflow. Choose the
operation for the action each producer recorded.
