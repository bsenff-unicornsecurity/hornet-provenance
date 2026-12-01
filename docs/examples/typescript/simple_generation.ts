/**
 * Example 1: one signed local LLM generation.
 *
 * This is the minimal loop of the HORNET CPL Framework: emit a provenance
 * record for a local LLM generation, sign it with an Ed25519 key, and
 * validate the signed record against the example key file.
 *
 * The signing key is derived deterministically from a fixed label so the
 * output is reproducible; real deployments create keys with `hornet-cpl
 * keygen` and never ship a private seed. The prompt texts are hashed, so
 * they never appear in the record or in this example's output.
 *
 * Every value is printed in canonical (JCS) form, which is why the Python
 * and TypeScript editions of this example print byte-identical lines.
 *
 * Run the compiled output (see docs/examples/run_examples.py):
 *
 *     node simple_generation.js
 */

import { createHash } from 'node:crypto';

import { CPLEmitter, Signer, b64urlEncode, pel, validateRecordBytes } from 'hornet-cpl';

// Example-only signing key, derived deterministically from a fixed label.
const SEED_LABEL = 'hornet-cpl example signer';
const SIGNER_ID = 'example-signer';
const TIMESTAMP_UTC = '2026-09-01T10:00:00.000Z';
const SIGNED_AT = '2026-09-01T10:00:01.000Z';

const SYSTEM_PROMPT = 'You are a helpful assistant.';
const INPUT_PROMPT = 'Say hello.';
const OUTPUT = 'Hello! I can help you with that.';

/** The unpadded base64url Ed25519 seed for the example label. */
function seed(): string {
  return b64urlEncode(createHash('sha256').update(SEED_LABEL).digest());
}

/** A deterministic v4-UUID record id in the cpl: form. */
function recordId(name: string): string {
  const digest = createHash('sha256')
    .update('hornet-cpl example:' + name)
    .digest();
  const bytes = new Uint8Array(digest.subarray(0, 16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Buffer.from(bytes).toString('hex');
  return `cpl:${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(
    16,
    20,
  )}-${hex.slice(20, 32)}`;
}

/** The canonical (JCS) text of the value. */
function jcs(value: unknown): string {
  return pel.canonicalize(value).toString('utf8');
}

function main(): void {
  const signer = new Signer(seed(), SIGNER_ID);
  const keyFileValue = [
    {
      key_id: signer.keyId,
      algorithm: 'ed25519',
      public_key: signer.publicKeyB64url,
      signer_id: signer.signerId,
    },
  ];
  const keyFile = jcs(keyFileValue);

  const emitter = new CPLEmitter();
  const record = emitter.emit({
    producerType: 'local_llm',
    producerId: 'ollama:qwen3:30b',
    producerVersion: '0.3.0',
    operation: 'generate',
    content: OUTPUT,
    parameters: { temperature: 0.7, max_tokens: 100 },
    systemPrompt: SYSTEM_PROMPT,
    inputPrompt: INPUT_PROMPT,
    description: 'A one-line greeting',
    recordId: recordId('simple-generation'),
    timestampUtc: TIMESTAMP_UTC,
  });
  const signed = record.withSignature(signer.signatureFor(record.toDict(), SIGNED_AT));

  const data = pel.canonicalize(signed.toDict());
  const report = validateRecordBytes(data, pel.canonicalize(keyFileValue), {
    content: Buffer.from(OUTPUT, 'utf8'),
    requireSignature: true,
  });

  console.log(`key_file: ${keyFile}`);
  console.log(`record: ${jcs(signed.toDict())}`);
  console.log(`coordinate: ${jcs(signed.getCoordinate())}`);
  console.log(`report: ${jcs(report.toDict())}`);
}

main();
