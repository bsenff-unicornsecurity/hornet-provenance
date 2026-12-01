# Multi-agent demo

A five-step pipeline in which every step emits a signed CPL v0.2 record:

| # | Step | Producer | Inputs bound by hash | Signed by |
|---|---|---|---|---|
| 1 | retrieve | `tool` keyword retriever | the user question, the retrieved documents | `demo-pipeline` |
| 2 | generate | `local_llm` (or `external_llm`) | record 1, the user question | `demo-pipeline` |
| 3 | summarize | `local_llm` | record 2 | `demo-pipeline` |
| 4 | review | `agent` reviewer | records 2 and 3 | `demo-pipeline` |
| 5 | approve (`decide`) | `human` approver | records 3 and 4 | `demo-approver` |

The approved summary is the published artifact, and record 5's `content_hash` binds it.
System prompts and model inputs are recorded only as `system_prompt_hash` and
`input_hash`.

The run then:

1. collects the bundle for the artifact (`hornet_cpl.chain.collect`, CPL 5.3)
2. verifies it with `verify_bundle` against the key file and the artifact bytes (CPL 5.4)
3. verifies every record on its own with the CLI:
   `hornet-cpl verify RECORD --keys keys.json --content CONTENT --require-signature`,
   run as `python -m hornet_cpl.cli` from this repository's SDK
4. checks that no prompt text appears anywhere in the bundle

## Run

```
python demos/multi-agent/pipeline.py              # writes demos/multi-agent/out/
python demos/multi-agent/pipeline.py --out /tmp/x --interactive   # approve by hand
```

Model calls are stubbed by default: a deterministic function stands in for the model, so
the demo runs offline. To use a real model, point it at any OpenAI-compatible endpoint:

```
export HCPL_DEMO_LLM_BASE_URL=http://localhost:11434/v1   # e.g. Ollama
export HCPL_DEMO_LLM_MODEL=qwen3:8b
export HCPL_DEMO_LLM_API_KEY=...                          # only if the endpoint needs one
python demos/multi-agent/pipeline.py
```

`--stub` ignores those variables. Nothing here requires an endpoint.

## Output

`out/` holds `bundle.json`, `keys.json` (the two public keys, each pinned to its
`signer_id`), `approved-summary.txt` (the artifact), `records/` (each record as JCS) and
`contents/` (each step's output, for `hornet-cpl verify --content`). The two signing keys
are generated for the run and are never written to disk.

The bundle is verified here with the Python SDK. The [offline-verify demo](../offline-verify/)
verifies the same files with the Python, TypeScript and Rust CLIs while networking is
blocked.
