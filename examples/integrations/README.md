# Integration examples

How much code does it take to add CPL provenance to an existing model or tool call?
These examples answer that for the most common cases (card HCPL-05-7, evidence for
claim K7 in [docs/CLAIMS.md](../../docs/CLAIMS.md)).

Each case exists in Python (`.py`) and in JavaScript for Node.js 18+ (`.mjs`,
card HCPL-05-7b), which uses only the `hornet-cpl` package and the global `fetch`.

Each example:

- uses only the Python standard library (`urllib`), or the global `fetch` in Node.js 18+,
  plus the HORNET CPL SDK. The SDK gets no new dependency; signing needs the SDK's
  `sign` extra (`cryptography`) in Python and the `node:crypto` module in Node.js, as always
- emits a signed CPL v0.2 record for the call with a throwaway key made at run time
- hashes the prompts (or the tool arguments) and never stores them
- verifies its own record against the content, and checks that no prompt text is in it
- runs offline with `--dry-run`, which uses a canned response

| File | What it wraps | Lines of integration code |
|---|---|---|
| `openai_compatible.py` | A chat-completions call to any OpenAI-compatible endpoint: OpenAI, vLLM, Ollama, llama.cpp server. The count includes the HTTP call. | 43 |
| `anthropic_messages.py` | An Anthropic Messages API call over raw HTTP (`x-api-key`, `anthropic-version`). | 27 |
| `tool_call.py` | Any Python function called as a tool, through a decorator. The demo chains the tool record to the model step that requested the call. | 21 |
| `openai_compatible.mjs` | The same chat-completions call from Node.js over the global `fetch`. The count includes the HTTP call. | 45 |
| `anthropic_messages.mjs` | The same Messages API call from Node.js. | 26 |
| `tool_call.mjs` | Any JavaScript function called as a tool, through a wrapper. The demo chains the tool record to the model step. | 18 |

The lines counted are the code between the `# --- integration begin ---` /
`# --- integration end ---` markers of each Python file and the
`// --- integration begin ---` / `// --- integration end ---` markers of each
JavaScript file, formatted with black and prettier at line length 100
respectively, without blank lines, comments or docstrings. `count_lines.py`
produces the numbers, and a test checks that this table matches it:

```
python examples/integrations/count_lines.py
```

## Running

Offline:

```
python examples/integrations/openai_compatible.py --dry-run
python examples/integrations/anthropic_messages.py --dry-run
python examples/integrations/tool_call.py --dry-run
```

The `.mjs` files import the installed `hornet-cpl` package, else this
repository's build (`cd src/typescript && npm ci && npm run build` first), and
run offline with the same `--dry-run` flag:

```
node examples/integrations/openai_compatible.mjs --dry-run
node examples/integrations/anthropic_messages.mjs --dry-run
node examples/integrations/tool_call.mjs --dry-run
```

Against real endpoints (the same environment variables for both languages):

```
# OpenAI-compatible (here a local Ollama); OPENAI_API_KEY only if the endpoint needs one
export OPENAI_BASE_URL=http://localhost:11434/v1
export OPENAI_MODEL=qwen3:8b
python examples/integrations/openai_compatible.py
python examples/integrations/tool_call.py          # needs a model that supports tools

# Anthropic
export ANTHROPIC_API_KEY=...
python examples/integrations/anthropic_messages.py  # ANTHROPIC_MODEL defaults to claude-sonnet-5
```

The record names the model that actually answered, from the response's `model` field,
which can differ from the requested alias.

## What goes into the record

| Record member | OpenAI-compatible | Anthropic | Tool |
|---|---|---|---|
| `origin.producer_type` | `local_llm` for a localhost endpoint, else `external_llm` | `external_llm` | `tool` |
| `origin.producer_id` | the model the server reports | `anthropic/<model>` | `tool/<function name>` |
| `transformation.operation` | `generate` | `generate` | `retrieve` (configurable) |
| `transformation.parameters` | `temperature`, `top_p`, `max_tokens`, `seed` as sent | `max_tokens` | none |
| `transformation.system_prompt_hash` | hash of the system messages | hash of `system` | none |
| `transformation.input_hash` | hash of the other messages | hash of `messages` | hash of the arguments |
| `context.provider_refs` | the response `id` | the response `id` | none |
| `input_refs` | parent records, if given | parent records, if given | the requesting model step |

The prompt hashes are unsalted SHA-256, so a short or predictable prompt can be guessed
by trying candidates (see the non-claims in [docs/CLAIMS.md](../../docs/CLAIMS.md)).
`CPLEmitter.emit` takes `prompt_hash_key` and `hash_key_id` for keyed hashing (PEL 3.6).

## Capturing model and tool evidence

Run the [offline model-turn example](../model-turn/README.md) to see a
timeout, streamed retry, tool request, tool result, and follow-up turn
recorded separately.

Use one model receipt per provider request or tool-use round. Record the
provider request ID as a correlation reference and use keyed prompt hashes
where prompts are sensitive or guessable. Choose an exact byte capture
boundary before deployment. For a streaming response, retain the bytes as
captured at that boundary, or define and retain a versioned serialization of
the ordered stream events. A receipt over reconstructed text describes that
reconstruction. Link separately captured tool inputs and results to the
round that caused or consumed them.

Persist the exact content bytes, an immutable place to retrieve them, or the
complete unsigned record once the parents' record hashes are available.
The emitter hashes the content bytes and the parent link requires the
parent record hash. Retry using the same record ID, captured content and
timestamps, and signing key. A product can keep this state in its outbox.

## Case lifecycle and scoped export

Run `python examples/integrations/case_lifecycle.py --out ./case-proof` with
the Python signing extra installed. The example creates a synthetic case,
records an analyst disposition and a replacement disposition, closes the
case, and signs the exact exported JSON. It creates a fresh demonstration
key and writes only its public half. Each record contains the same signed
case and tenant scope.

- Use `tool / retrieve` to record receipt of input or a read-only tool result,
  `tool / compose` to record a report export, and `orchestrator` for workflow
  coordination. A case state change can use a registered lifecycle operation
  with `x-hcpl-transition` and an application-defined subject type.
- Use `supersedes` when a newer disposition or transition becomes current.
  Keep the prior receipt in the ancestry. A re-triage receipt can also link
  to the new evidence it consumed. A distinct correction relation needs a
  use case that differs from making the newer result current.
- Bind the exact bytes that the integration captured. If only a vendor
  partition and offset survives, put that locator in signed metadata or
  bind the bytes of a descriptor that carries it. Scope the evidence claim
  to the locator or descriptor. Use a separate input reference for a retained
  redacted event. The raw event and its redacted projection have different
  bytes. Reserve `x-hcpl-unresolved-record` for a CPL record whose record hash
  is unavailable.
- For a three-value decision such as close, escalate, or defer, canonicalize a
  private container with the chosen value and a freshly generated secret
  salt of at least 32 random bytes. Hash the container as the content. Keep
  the exact container bytes and salt behind the evidence store's access
  controls, and leave the salt out of exported receipts. A private reviewer
  can verify the commitment with the retained container. A public reviewer
  verifies the separately authorized export.
- Verify the exact export with pinned keys, then compare the expected
  terminal record and require the expected case and tenant on every signed
  record. Obtain those expectations from an authenticated case context or
  an independently trusted export manifest. A verified intermediate
  bundle represents its own terminal and may be valid in its own right.
  Application policy decides which export the reviewer expects.

Record formats are versioned by `cpl_version`. Let a verifier select an
implemented format explicitly and preserve the original bytes for receipts
signed under that version. Any future promotion of lifecycle extensions
needs conformance tests for existing v0.2 extension records and for unknown
versions. An adapter should pin the SDK and its conformance fixtures
separately from its runtime dependencies.

## Receipt drain ordering

Persist the event and an outbox row together. Capture the record ID, event
timestamp, exact content bytes or immutable content reference, and policy
inputs at that boundary. Pick and persist the signer key version and claimed
signing timestamp when the first signing attempt begins. For a new receipt,
build the unsigned record with verified parent records, and use
`requireStoredParents` from `hornet-cpl/core` before sending it for signing.
An absent parent leaves the child pending. Use a bounded retry schedule and
enter a visible error state when a required parent does not arrive. A
mismatched parent hash is an integrity failure.

After validating the returned signature, persist the receipt using
`putIfAbsentOrIdentical` inside the repository transaction or serialized
write boundary. It compares canonical signed bytes, including the signature,
and refuses a different record under an existing ID. The parent check
assumes the store contains verified records. A repeat after successful
persistence reuses the existing signed bytes. The examples use synchronous
storage. For an async store, enforce these same conditions in the database
transaction or compare-and-swap rather than placing a remote signing call
inside a database transaction.

## Signed export inventory

From the repository root with the Python SDK and signing extra installed:

```sh
python examples/integrations/export_inventory.py /tmp/hornet-inventory
cd /tmp/hornet-inventory
hornet-cpl verify-chain --verify-export-inventory --json --keys keys.json \
  --artifact case.json --bundle complete.provenance.json
hornet-cpl verify-chain --verify-export-inventory --json --keys keys.json \
  --artifact case.json --bundle missing.provenance.json
```

Both bundles have valid signatures and bind the same artifact. The second
bundle omits one record named in its signed inventory and fails with
`inventory_mismatch`. The inventory expresses what the exporter declared
for the case revision. Compare it with the expected event inventory held
independently by the producer or reviewing system.
