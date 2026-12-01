# OpenTelemetry GenAI spans to CPL records

`otel_to_cpl.py` converts an exported OpenTelemetry GenAI trace (OTLP/JSON)
into signed, chained CPL v0.2 records: one record per GenAI span, so adopters
who already trace model and tool calls with the OpenTelemetry GenAI semantic
conventions get provenance from the trace instead of adding live emission.

The attribute names follow the OpenTelemetry Semantic Conventions
[v1.41.0](https://github.com/open-telemetry/semantic-conventions/blob/v1.41.0/docs/gen-ai/gen-ai-spans.md)
(status: Development), the last core release carrying the GenAI conventions;
they now live in
[open-telemetry/semantic-conventions-genai](https://github.com/open-telemetry/semantic-conventions-genai),
where the attributes used here keep the same names (checked September 2026).
The deprecated `gen_ai.system` attribute is used as the provider fallback when
`gen_ai.provider.name` is absent.

## Running

From the repository root (no dependencies beyond the SDK and its `sign` extra
for the throwaway key):

```
python examples/otel/otel_to_cpl.py
python examples/otel/otel_to_cpl.py examples/otel/trace.json --out <dir>
```

It prints one line per emitted record (span id, name, record id, producer
type, operation, input count), then `records: 5 from 6 spans`, then per top-level
GenAI span the chain verification and the tamper check, and finally the number
of content attribute values found in the records (0 expected). With `--out`
it writes `keys.json` (the throwaway public key) and one `bundle-<span id>.json`
per top-level GenAI span; without it nothing is written. The exit code is 0
only when every chain verifies, every tampered copy fails with
`record_hash_mismatch` and no content attribute value leaked into the records.

By default the converter uses a random throwaway key and the current time as
the conversion time. For a deterministic run (tests only) pass `--seed <64 hex
digits>` to fix the Ed25519 seed and `--now <timestamp>` (a CPL 3.1 timestamp
such as `2026-09-23T10:00:00.000Z`) to fix the conversion time: `--now` is
`recorded_at` on every record and the `signed_at` of every signature, and with
the same seed and time both converters print the same lines and write
byte-identical, canonical (RFC 8785) bundle files.

## Mapping

| `gen_ai.operation.name` | origin.producer_type | transformation.operation | Notes |
|---|---|---|---|
| `chat` | `external_llm` or `local_llm` | `generate` | local when `server.address` is loopback or absent |
| `text_completion` | `external_llm` or `local_llm` | `generate` | local when `server.address` is loopback or absent |
| `generate_content` | `external_llm` or `local_llm` | `generate` | local when `server.address` is loopback or absent |
| `execute_tool` | `tool` | `retrieve` | arguments are the input, result the content |
| `invoke_agent` | `agent` | `compose` | version from `gen_ai.agent.version` |
| `invoke_workflow` | `orchestrator` | `compose` | name from `gen_ai.workflow.name` |
| anything else | no record | — | unmapped spans are skipped; their descendants attach to the nearest recorded ancestor |

Unmapped spans get no record; when a mapped span's direct parent is unmapped,
the walk up the span tree stops at the nearest ancestor that was mapped (a
parent id missing from the file ends the walk at a chain root).

| CPL field | Source |
|---|---|
| `origin.producer_type` | `gen_ai.operation.name` (table above) plus `server.address` loopback check |
| `origin.producer_id` | `gen_ai.provider.name` (or `gen_ai.system`, or `unknown`) with `gen_ai.request.model` for llm; `gen_ai.tool.name` for tool; `gen_ai.agent.name`/`gen_ai.agent.id` for agent; `gen_ai.workflow.name` for orchestrator |
| `origin.producer_version` | `gen_ai.response.model` for llm; `gen_ai.agent.version` for agent; `unknown` otherwise |
| `origin.execution_environment` | `remote` when `server.address` is set and not loopback, else `local` |
| `timestamp_utc` | the span's `endTimeUnixNano`, truncated to milliseconds |
| `transformation.parameters` | `gen_ai.request.{temperature,top_p,top_k,max_tokens,seed,stop_sequences}` |
| `transformation.system_prompt_hash` | hash of `gen_ai.system_instructions` |
| `transformation.input_hash` | hash of `gen_ai.input.messages` (for tool spans, `gen_ai.tool.call.arguments`) |
| `integrity.content_hash` | hash of `gen_ai.output.messages` (for tool spans, `gen_ai.tool.call.result`) |
| `context.models_used` | `gen_ai.response.model`, falling back to `gen_ai.request.model` |
| `context.provider_refs` | `gen_ai.provider.name` and `gen_ai.response.id` |
| `context.tools_invoked` | `gen_ai.tool.name` |
| `record_id` | `cpl:` and a version-4 UUID form of the SHA-256 of `<key id> <trace id> <span id>` (fixed per key, trace and span) |
| `input_refs` | the records of the span's recorded children (start order) |
| `extensions.x-hcpl-retroactive` | `source` = `otel:<file name>`, `recorded_at` = conversion time |
| `extensions.x-otel-span` | `traceId`, `spanId`, `parentSpanId`, `name`, and the `SPAN_ATTRIBUTES` of the span |

## Privacy

Content attributes are opt-in in OpenTelemetry and are flagged as such; the
converter treats every value in `CONTENT_ATTRIBUTES` (`gen_ai.input.messages`,
`gen_ai.output.messages`, `gen_ai.system_instructions`,
`gen_ai.tool.definitions`, `gen_ai.tool.call.arguments`,
`gen_ai.tool.call.result`, `gen_ai.retrieval.query.text`,
`gen_ai.retrieval.documents`, `gen_ai.prompt`, `gen_ai.completion`) as
personal data: it is hashed and never copied into a record or a bundle. The
`x-otel-span` extension copies only the allowlisted `SPAN_ATTRIBUTES`
(metadata such as model ids, token counts and the span tree), and the run
checks that no content attribute value appears in the records, raw or
JSON-escaped.

Because the prompt hashes here are unkeyed SHA-256, hashes of short or
guessable text are personal data (CPL 8.1.2): in production, emit the records
with `prompt_hash_key` and `hash_key_id` (keyed hashing, CPL 3.4) instead.
When a span carries no captured content (the default OTel configuration), the
record still works: it covers metadata only and carries the hash of the empty
content.

## What the records mean

Every record is marked `x-hcpl-retroactive`: it was created from the trace
after the fact, so `timestamp_utc` is the span's end time and
`recorded_at` the conversion time. They are signed by the converter, not by
the original producers, and verifiers must report them distinctly: a valid
chain lists them in `retroactive_records`. Retroactive records from an
exported trace are weaker than live emission, see the
[integration examples](../integrations/README.md) for records signed at the
call site.

A trace records which span started which, not data flow: the chain mirrors the
span tree of the mapped GenAI spans (a record lists the records of the spans
it started as its inputs), one chain per top-level GenAI span. Non-GenAI
spans (for example `dispatch_tools`) are not part of the provenance; they
only affect where a record attaches.

## Node.js

`otel_to_cpl.mjs` is the same converter for Node.js 18+ (card HCPL-05-7d): a
faithful port of `otel_to_cpl.py` with the same mapping, privacy rules, link
direction and output. It needs only `hornet-cpl` (`npm install hornet-cpl`),
or this repository's build.

```
node examples/otel/otel_to_cpl.mjs [trace] [--out <dir>]
```

The same trace, `--seed` and `--now` produce the same lines and byte-identical
files on both sides, and each side's bundles verify with the other side's
CLI:

```
python examples/otel/otel_to_cpl.py trace.json --out py --seed <seed> --now <now>
node examples/otel/otel_to_cpl.mjs trace.json --out js --seed <seed> --now <now>
cmp py/bundle-a1b2c3d4e5f60001.json js/bundle-a1b2c3d4e5f60001.json
hornet-cpl verify-chain --bundle js/bundle-a1b2c3d4e5f60001.json --keys js/keys.json
```
