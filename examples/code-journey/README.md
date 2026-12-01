# One AI-assisted verification run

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
