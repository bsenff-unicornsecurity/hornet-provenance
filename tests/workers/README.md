# Workers runtime conformance

This suite runs the TypeScript SDK inside local Cloudflare Workers
(`workerd`) with compatibility date `2026-11-01` and `nodejs_compat`.
It pins the same Miniflare and workerd versions used by Wrangler 4.169.0.
Run it on Node.js 22.12 or newer from the repository root.

```sh
npm ci --prefix tests/workers
npm test --prefix tests/workers
```

The runner checks the manifest hashes, sends every v0.2 vector through the
Worker, and compares the results with the committed expectations. It also
generates a non-extractable Ed25519 key inside the Worker, signs two
linked records with Web Crypto, and verifies both the resulting bundle
and rejection of a modified artifact.

The suite runs locally without Cloudflare credentials or service bindings.
It tests the TypeScript core entry point under the specified flags and checks
that the Worker bundle imports neither filesystem nor path modules.
Cloud deployments and production storage adapters require separate checks.

[Miniflare documentation](https://developers.cloudflare.com/workers/testing/miniflare/)
