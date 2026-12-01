/* Generate new synthetic evidence with the historical SDK. Never overwrite frozen fixtures. */
import { createHash, webcrypto } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";

const [historicalIndex, destination] = process.argv.slice(2);
if (!historicalIndex || !destination) {
  throw new Error(
    "Usage: node generate.mjs HISTORICAL_DIST_INDEX_JS NEW_DIRECTORY",
  );
}
const require = createRequire(import.meta.url);
const sdk = require(resolve(historicalIndex));
const sourceCommit = "a8d045db00520c2a82f89cb50b5a00a77e72b91c";
if (sdk.CPL_VERSION !== "0.2" || sdk.buildInfo().sdk_version !== "0.2.0") {
  throw new Error("Expected the historical SDK version and wire format 0.2");
}
const timestamp = "2026-12-01T15:00:00.000Z";
const signerId = "example-receipt-service";
const digest = (bytes) =>
  "sha256:" + createHash("sha256").update(bytes).digest("hex");

function signatureMetadata(publicKey) {
  return {
    algorithm: "ed25519",
    key_id: sdk.keyIdFor(publicKey),
    signer_id: signerId,
    signed_at: timestamp,
  };
}

function localSigner() {
  const { privateKey, publicKey } = sdk.generateKeypair();
  const signer = new sdk.Signer(privateKey, signerId);
  return {
    publicKey,
    emit: (emitter, options) =>
      emitter.emit({
        ...options,
        signer: {
          signatureFor: (record) => signer.signatureFor(record, timestamp),
        },
      }),
  };
}

async function externalSigner() {
  const keys = await webcrypto.subtle.generateKey("Ed25519", false, [
    "sign",
    "verify",
  ]);
  if (keys.privateKey.extractable)
    throw new Error("Expected a non-extractable private key");
  const publicKey = sdk.b64urlEncode(
    new Uint8Array(await webcrypto.subtle.exportKey("raw", keys.publicKey)),
  );
  const metadata = signatureMetadata(publicKey);
  return {
    publicKey,
    emit: async (emitter, options) => {
      const record = emitter.emit(options);
      const input = sdk.signingInput(record.withSignature(metadata).toDict());
      const signature = await webcrypto.subtle.sign(
        "Ed25519",
        keys.privateKey,
        input,
      );
      return record.withSignature({
        ...metadata,
        value: sdk.b64urlEncode(new Uint8Array(signature)),
      });
    },
  };
}

async function writeFixture(id, signing, signer, firstId) {
  const emitter = new sdk.CPLEmitter();
  const parent = await signer.emit(emitter, {
    producerType: "tool",
    producerId: "example-intake",
    operation: "retrieve",
    content: '{"kind":"synthetic"}',
    recordId: firstId,
    timestampUtc: timestamp,
  });
  const artifact = sdk.pel.canonicalize({
    case_id: "example-case",
    disposition: "close",
  });
  const terminalId = firstId.slice(0, -1) + "2";
  const terminal = await signer.emit(emitter, {
    producerType: "tool",
    producerId: "example-export",
    operation: "compose",
    content: artifact,
    recordId: terminalId,
    timestampUtc: timestamp,
    parentRecords: [parent],
    extensions: {
      "x-example-case": { tenant: "example-tenant" },
      "x-hcpl-relations": sdk.extensions.relations({
        [firstId]: "derived_from",
      }),
    },
  });
  const store = new sdk.MemoryRecordStore();
  store.put(parent);
  store.put(terminal);
  const bundle = sdk.pel.canonicalize(
    sdk.collect(terminal, store, "artifact.json"),
  );
  const metadata = signatureMetadata(signer.publicKey);
  const publicKeys = sdk.pel.canonicalize([
    {
      algorithm: metadata.algorithm,
      key_id: metadata.key_id,
      public_key: signer.publicKey,
      signer_id: metadata.signer_id,
    },
  ]);
  const report = sdk.verifyBundle(bundle, publicKeys, { artifact }).toDict();
  if (
    !report.valid ||
    !report.artifact_checked ||
    !report.records.every((record) => record.signed)
  ) {
    throw new Error("Historical SDK rejected its own signed fixture");
  }

  const dir = join(destination, id);
  mkdirSync(dir);
  const files = {
    "artifact.json": artifact,
    "bundle.json": bundle,
    "public-keys.json": publicKeys,
    "report.json": sdk.pel.canonicalize(report),
  };
  for (const [name, bytes] of Object.entries(files))
    writeFileSync(join(dir, name), bytes);
  return {
    id,
    signing,
    terminal_record_id: terminalId,
    record_count: 2,
    files: Object.fromEntries(
      Object.entries(files).map(([name, bytes]) => [name, digest(bytes)]),
    ),
  };
}

mkdirSync(destination);
const fixtures = [
  await writeFixture(
    "sdk-signed",
    "sdk-signer",
    localSigner(),
    "cpl:950e8400-e29b-41d4-a716-446655440001",
  ),
  await writeFixture(
    "external-ed25519",
    "webcrypto-non-extractable-ed25519",
    await externalSigner(),
    "cpl:950e8400-e29b-41d4-a716-446655440011",
  ),
];
writeFileSync(
  join(destination, "MANIFEST.json"),
  JSON.stringify(
    { source_commit: sourceCommit, cpl_version: "0.2", fixtures },
    null,
    2,
  ) + "\n",
);
