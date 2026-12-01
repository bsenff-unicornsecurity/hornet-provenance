# Verify an AI workflow end to end

Follow a logo and repository bootstrap from an operator brief to the exact
[logo PNG](../../media-kit/logo.png). The demo runs offline using canned
answers for one local Ollama turn and one commercial OpenAI turn. The render
tool returns the checked-in logo bytes. A PNG tool reads the real file header
and hashes the file. A repository tool returns a simulated result for a private
repo with a blank README and media-kit folder. The prompts and tool requests in
this example were written for the simulation.

| Step | What you can verify |
| --- | --- |
| Local model plans the bootstrap | Operator brief, system and input prompts, parameters, and text answer |
| Commercial model writes the image prompt | Link to the local answer, system and input prompts, parameters, synthetic provider request ID, and exact image prompt |
| Image tool returns the logo | Canonical JSON request with the prompt and output format, signed receipt, and exact PNG bytes |
| PNG tool inspects the logo | Inspection request, source image receipt, and JSON result with dimensions, byte length, and digest |
| Repository tool returns its result | Requested name, privacy setting, files and logo digest, linked plan and inspection, and simulated result |
| Export binds the result | Exact PNG, declared signed receipt inventory, and a digest of the complete observations file |

[Observations](bootstrap-demo/observations.json) carry the exact fixture text and
tool JSON, plus the mapping to each signed receipt. The [bundle](bootstrap-demo/logo.png.provenance.json)
carries signatures, record and content hashes, prompt and parameter hashes,
and parents. The [example key file](bootstrap-demo/example-keys.json) contains
the public half of a one-time observer key. An independent reviewer should
obtain and pin the expected keys before accepting the results.

## Verify offline

From the repository root:

```sh
python -m pip install "./src/python[sign]"
demo=examples/code-journey
python "$demo/bootstrap.py" verify --keys "$demo/bootstrap-demo/example-keys.json"
hornet-cpl verify-chain --verify-export-inventory --json \
  --bundle "$demo/bootstrap-demo/logo.png.provenance.json" \
  --keys "$demo/bootstrap-demo/example-keys.json" --artifact media-kit/logo.png
```

The first command that verifies evidence checks six signatures, the declared
receipt inventory, the exact PNG bytes, four prompts, five step outputs, and
five external inputs, including the byte-exact observations file. The SDK CLI
independently checks the same chain, signed inventory, and PNG. Use the
example's additional checks to verify the shared prompt and tool bytes.

PEL applies canonical JSON to signed records and parameters. For media it
hashes raw bytes. A re-encoded PNG can look identical and still have a different
digest. Try both of these changes on temporary copies:

```sh
scratch=$(mktemp -d)
cp media-kit/logo.png "$scratch/logo.png"
printf '\n' >> "$scratch/logo.png"
python "$demo/bootstrap.py" verify --keys "$demo/bootstrap-demo/example-keys.json" \
  --artifact "$scratch/logo.png"  # exits 1 with artifact_mismatch

cp -R "$demo/bootstrap-demo" "$scratch/edited"
printf ' ' >> "$scratch/edited/observations.json"
python "$demo/bootstrap.py" verify --run "$scratch/edited" \
  --keys "$demo/bootstrap-demo/example-keys.json"  # exits 1 on the signed observations digest
```

## Run the recorder yourself

```sh
scratch=$(mktemp -d)
python "$demo/bootstrap.py" record --out "$scratch/run"
python "$demo/bootstrap.py" verify --run "$scratch/run" --keys "$scratch/run/example-keys.json"
```

Each run generates a fresh key, receipt IDs, and timestamps. For a real
integration, capture the system prompt, rendered request, and response at
the model adapter. Record tool arguments at dispatch and exact result bytes
at return. Keep the observing signer separate from those producers. Use a
trusted signer and decide what bytes to disclose before exporting a bundle.
The receipt authenticates the observer's claim about the recorded bytes.
Provider execution and repository creation in this example are simulated.

## Ask your own agent to review it

> Work offline in this checkout. Read examples/code-journey/README.md and run
> the offline verifier on the checked-in logo and sample bundle. Identify the two
> model roles. For the image tool, identify the exact request and the image bytes
> its output binds. Check each prompt, tool input, and output with the example
> verifier. Modify copies of the PNG and observations separately and report the
> failures. Explain which facts you verified independently, which claims come
> from the observer, and which steps are simulated. Leave the checkout untouched.

## One observed AI-assisted verification run

This example records a real run during preparation of the HORNET Provenance 1.0 source. The case itself is synthetic. The test confirms that all three SDKs reject an otherwise valid chain whose ancestor belongs to a different tenant under the requested signed-scope policy.

## Exact disclosure

- [journey.json](journey.json) is the exact signed artifact. It contains the new repository's source revision, the paths and SHA-256 digests of the two test files, the command, observed UTC start and finish times, exit status, synthetic-input label, the automation label, and one result line.
- [journey.json.provenance.json](journey.json.provenance.json) contains three linked tool receipts. It lists generic producer and signer labels, random receipt IDs, receipt and signature timestamps, SHA-256 digests and parent links, Ed25519 signatures, and the key ID. The source selection carries `x-hcpl-retroactive` with its recording time and a generic source description. The test receipt records the observed run. The terminal receipt binds the exact artifact bytes.
- [review-keys.json](review-keys.json) carries the public half of a one-time demonstration key. Pin it from a copy you trust before verifying.
- [verification.json](verification.json) records the three verifier outcomes for the original, a byte edit, and an empty trust file.

The disclosed automation label is `AI-assisted execution`. This example makes no model-identity or authorship claim. Its files contain no prompts, transcripts, provider request IDs, raw logs, operational case data, or production keys. The timestamps are recorder claims. The receipts establish integrity under the pinned example key. The test result is a reported observation that readers can independently reproduce.

## Verify offline

From the repository root, install `"./src/python[sign]"` using pip. From this directory:

```sh
hornet-cpl verify-chain --bundle journey.json.provenance.json \
  --keys review-keys.json --artifact journey.json --json
```

The expected result has `valid: true`, `artifact_checked: true`, and one retroactive record. An edited artifact fails with `artifact_mismatch`. An empty trust file fails with `unknown_key`. Preserve the original file bytes when testing.

The original test can be rerun from a checkout with Python, TypeScript, and Rust installed and built, as described in the repository's interoperability test instructions:

```sh
python tests/interop/run_scope_interop.py
```
