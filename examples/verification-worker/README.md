# Cloudflare Worker verifier

This example provides a browser-readable starting page and a versioned JSON API for automated verification. The Worker receives an exact artifact and a CPL bundle in one request. It uses the same TypeScript verifier as the SDK.

## Evaluate locally

From the repository root, run `npm ci --prefix src/typescript`, `npm run build --prefix src/typescript`, and `(cd src/typescript && npm pack)`. Install the resulting tarball in the example directory with `npm install --ignore-scripts --no-save --package-lock=false /path/to/hornet-cpl-1.0.0.tgz`. When the SDK is published, a standalone release ZIP can use `npm install` in this directory. Use Node 22 and Wrangler 4.169.0 for this recipe.

From the example directory, run:

```sh
npx wrangler@4.169.0 dev --local
```

Open `http://localhost:8787/` to run either synthetic example in a browser. The accepted case reports `valid: true`. The mixed-tenant case reports `valid: false` and `chain.valid: true`, with a scope error at the ancestor receipt.

## Recipe for agents and CI

Use [OpenAPI](openapi.json) to discover inputs and responses. To evaluate the examples with exact bytes:

```sh
base=http://localhost:8787
curl -fsS "$base/v1/openapi.json"
curl -fsS "$base/v1/samples/accepted" > request.json
curl -fsS -H 'Content-Type: application/json' --data-binary @request.json "$base/v1/verify" |
  jq -e '.valid and .chain.artifact_checked and .profile == "demo"'

curl -fsS "$base/v1/demo/mixed" |
  jq -e '(.valid == false) and .chain.valid and (.scope_policy.errorCode == "extension_mismatch")'
```

For your own public inputs, serialize the bundle file as the JSON string `bundle_json` and use unpadded base64url of the unchanged artifact file as `artifact_b64url`. Set `profile` explicitly. Use the combined verdict, coverage fields, and scope policy result in your decision. HTTP 200 means the verification completed. Validate `valid` before accepting an artifact.

## Trust and deployment

The built-in `demo` profile uses a synthetic fixture's public key and a fixed tenant policy. For real publisher checks, replace [publisher-policy.json](publisher-policy.json) with an object containing `keys` in PEL key-file format and, when needed, a scope object with `extension`, `field`, `expectedValue`, and optional `signerId`. The enabled profile serves its PEL keys at `/provenance/keys.json`. Pin those keys or the digest of a versioned release key file through an independent trust channel. A request can select a profile. Its bundle key hints and extra request fields confer no trust.

The Worker reads at most 384 KiB from the request body, accepts artifacts up to 64 KiB, and permits at most 32 receipts per chain. It performs no remote fetches and writes no submission data to storage. The example disables invocation logs and traces, and sends no-store responses. Use the offline CLI for confidential evidence. The report confirms integrity and policy under the selected keys. It leaves factual correctness and external-input provenance to the relying party.

The checked-in configuration disables public development and preview URLs. For a public rollout, review the publisher policy and route, configure edge rate limiting, test the acceptance and rejection paths on the deployed URL, and confirm the launch telemetry settings before enabling public access. Run `npx wrangler@4.169.0 deploy --dry-run` locally to check packaging.
