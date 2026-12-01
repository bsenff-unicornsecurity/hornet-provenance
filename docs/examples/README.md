# Examples

Working examples of the HORNET CPL Framework (v0.2), each in Python
(`python/`) and TypeScript (`typescript/`), with byte-identical output
(`expected/`). Every value is printed in canonical (JCS) form, so both
languages print the same lines for the same example.

| Example | What it shows |
| --- | --- |
| [`simple_generation`](python/simple_generation.py) · [ts](typescript/simple_generation.ts) | The minimal loop: emit one signed local LLM generation record and validate it against the key file. |
| [`multi_model_chain`](python/multi_model_chain.py) · [ts](typescript/multi_model_chain.ts) | A three-producer chain (local draft → external summarizer → orchestrator compose), collected into a bundle and verified against the artifact bytes. |
| [`tool_augmented`](python/tool_augmented.py) · [ts](typescript/tool_augmented.ts) | A tool-produced retrieval result (marked `x-hcpl-retroactive`) feeding an answer record; records are stored to files, re-read, and the bundle verified. |
| [`validation`](python/validation.py) · [ts](typescript/validation.ts) | What validation rejects: content mismatch, post-signature edits, missing signature, unknown key, unreadable key file, unknown member, artifact mismatch, dropped ancestor, reordered records, unsupported bundle version. |

## Signing key

The examples use a **demo-only** Ed25519 key derived deterministically
from the fixed label `hornet-cpl example signer` (the seed is the
SHA-256 of the label, base64url-encoded). That is what makes the output
reproducible — do not use it for anything real. Real deployments create
keys with `hornet-cpl keygen` and keep the private seed out of the
repository; see the [Quickstart](../../README.md#quickstart-5-minutes-no-services)
in the root README for the CLI flow.

## Running

From the repository root:

```bash
python docs/examples/run_examples.py
```

The runner executes every Python example with the running interpreter,
compiles the TypeScript examples with the SDK's `tsc` (the SDK must be
built: `npm --prefix src/typescript ci && npm --prefix src/typescript
run build`), runs them with `node`, and byte-compares every output with
`expected/<name>.txt`. It prints `ok   <language>/<name>` per run and
exits non-zero on any mismatch.

Useful flags:

```bash
python docs/examples/run_examples.py --python-only   # skip the TypeScript runs
python docs/examples/run_examples.py --update        # regenerate expected/ from the Python output
```

CI runs the same checks on every push: the `demos` job in
[.github/workflows/ci.yml](../../.github/workflows/ci.yml) runs
`python docs/examples/run_examples.py` after building the TypeScript
SDK, so cross-language parity is enforced there.
