# hornet-cpl (TypeScript SDK)

> Coordinate Provenance Layer: model-agnostic, verifiable output attribution for AI systems.

`hornet-cpl` emits and verifies **CPL records**: small, immutable provenance records
that say where a piece of AI-generated content came from, which models and tools
contributed, and how it was transformed. They do this without storing prompts,
chain-of-thought or PII. Records are hashed with SHA-256 over a canonical encoding
and can be signed with Ed25519.

This package is the TypeScript implementation. A Python SDK with the same record
format is published as [`hornet-cpl` on PyPI](https://pypi.org/project/hornet-cpl/).

## Install

```bash
npm install hornet-cpl
```

Requires Node.js 18 or later. The package has no runtime dependencies. It ships
CommonJS with TypeScript declarations and can be loaded with `require` or with
`import` from an ES module.

## Workers and the core entry point

Import `hornet-cpl/core` for Cloudflare Workers with Node.js compatibility.
It exposes the emitter, record encoding, signing, trust and chain APIs without
loading the CLI, filesystem record store, or private-key-file loader. It uses
Node-compatible crypto and Buffer. The default `hornet-cpl` entry point
continues to provide the Node filesystem helpers and CLI exports.

## Quick start

```typescript
import { CPLEmitter } from 'hornet-cpl';

const emitter = new CPLEmitter();
const content = 'The capital of France is Paris.';

const record = emitter.emit({
  producerType: 'local_llm',
  producerId: 'ollama:qwen3:30b',
  operation: 'generate',
  content,
  parameters: { temperature: 0.7 },
});

record.verifyIntegrity(content); // true
console.log(JSON.stringify(record.toDict(), null, 2));
```

### Signing and verification

```typescript
import { generateKeypair, keyIdFor, loadKeyFile, signRecord, verifySignature } from 'hornet-cpl';

const { privateKey, publicKey } = generateKeypair();
const signed = signRecord(record.toDict(), privateKey, 'example-signer');

const trust = loadKeyFile(
  JSON.stringify([{ key_id: keyIdFor(publicKey), algorithm: 'ed25519', public_key: publicKey }]),
);
verifySignature(signed, trust).valid; // true
```

### External signing and deterministic retries

The TypeScript SDK supports a two-step signing flow for Web Crypto, a KMS, or a
remote signer. Emit with no `signer` to obtain an unsigned record. Set all four
signature metadata fields before computing the signing input. The signing
service validates the request and authorizes the caller before signing those
exact bytes with pure Ed25519. It returns the raw
64-byte signature. Keep the expected public key in your own trust configuration.

```typescript
import { b64urlEncode, keyIdFor, loadKeyFile, signingInput, validateRecord } from 'hornet-cpl';

// unsigned is the emitted CPLRecord. pinnedPublicKey is the trusted
// base64url-encoded Ed25519 public key, and remoteSign returns a Uint8Array.
const metadata = {
  algorithm: 'ed25519',
  key_id: keyIdFor(pinnedPublicKey),
  signer_id: 'receipt-service',
  signed_at: capturedSigningTime,
};

const bytes = signingInput(unsigned.withSignature(metadata).toDict());
const value = b64urlEncode(await remoteSign(bytes));
const signed = unsigned.withSignature({ ...metadata, value });
const trust = loadKeyFile(
  JSON.stringify([
    {
      key_id: metadata.key_id,
      algorithm: metadata.algorithm,
      public_key: pinnedPublicKey,
      signer_id: metadata.signer_id,
    },
  ]),
);
const result = validateRecord(signed.toDict(), trust, { requireSignature: true });
if (!result.valid) {
  throw new Error(`External signature rejected: ${result.errorCode}`);
}
// Persist signed only after the validation above succeeds.
```

`withSignature` attaches a copy of
the supplied block. The `validateRecord` step checks its shape, the record
hash, the trusted key and signer, and the signature. Keep the signing service
authorized for the requesting application and tenant.

For retries, mint `recordId` once and persist it with `timestampUtc`, the
chosen signing time, key identity, and the exact captured record inputs.
With the built-in synchronous `Signer`, pass the saved time as
`emit({ ...options, signer, signedAt })`. For external signing, reuse the same
`signed_at` in the metadata. A retry with the same record inputs, metadata,
and Ed25519 key reproduces the same signed bytes. Prefer retrying persistence
with the original signed bytes when they already exist.

Cloudflare Workers using `hornet-cpl/core` need Node.js compatibility for
`Buffer` and `node:crypto`. Set `compatibility_flags = ["nodejs_compat"]`
and a compatibility date of 2024-09-23 or later.

### Signing service request contract

The reference transport uses a version 1 JSON envelope with exactly two fields. The transport service enforces the version and its envelope shape before decoding. The SDK helper accepts decoded signing bytes. Set
`version` to `1` and put the unpadded base64url PEL signing input in
`signing_input`. Use a transport body limit and authenticate the service
caller before parsing. Reject an unsupported envelope version. The transport
and client authentication are the application's responsibility.

On the service, decode the input and call `prepareSigningRequest` from
`hornet-cpl/core` with the public key and signer ID from the service's own
configuration. It checks the strict record model, canonical bytes, signing
identity, and recomputed record and parameter hashes. Use its returned record
ID, origin, operation, extensions, input references, and claimed signing time to apply
application authorization. Check the signed tenant or case against the context
of the authenticated caller. Permit signing only after authorization succeeds.
Use `bytesToSign()` to retrieve a copy of the exact checked bytes. Pass the
active key versions from service configuration and select the private key by
the returned `keyId`. Bound the caller's `signed_at` using a service-controlled
`now` and a nonnegative `maxSkew`, both in milliseconds. Retry a completed
request by returning its persisted signed bytes, without requesting a new
signature for the old timestamp.

Publish and configure public keys by key version. Pin the selected key in the
outbox at the first signing attempt. Reuse already persisted signed bytes on
retry. A replacement key can sign the same record hash, and the new signature
attests to the new signer and time. Retain the original signed record as
historical evidence where policy permits.

## Documentation

- Record format: [CPL specification](https://github.com/bsenff-unicornsecurity/hornet-provenance/blob/main/docs/specs/CPL.md)
- Hashing and signing: [PEL specification](https://github.com/bsenff-unicornsecurity/hornet-provenance/blob/main/docs/specs/PEL.md)
- Project overview: [repository README](https://github.com/bsenff-unicornsecurity/hornet-provenance#readme)

## License

Apache-2.0. See [LICENSE](./LICENSE).

### SDK stability in 1.0

The documented `hornet-cpl` and `hornet-cpl/core` entry points follow semantic
versioning for supported APIs. Import from those entry points to inherit that
contract. Implementation files and deep import paths are internal. The 1.x
verifiers retain support for existing CPL wire 0.2 bundles and the frozen
signed conformance fixtures. If another wire version is added, dispatch
verification by each document's declared version and reject unsupported versions.
