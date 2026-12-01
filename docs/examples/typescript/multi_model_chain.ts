/**
 * Example 2: a multi-model chain with a collected bundle.
 *
 * Three producers work on one question: a local LLM drafts an answer, an
 * external LLM summarizes the draft, and an orchestrator composes the
 * final answer from both. Every record is signed, and the bundle of the
 * terminal record is collected with `collect` and verified with
 * `verifyBundle` (including the artifact bytes).
 *
 * The signing key is derived deterministically from a fixed label so the
 * output is reproducible; real deployments create keys with `hornet-cpl
 * keygen` and never ship a private seed.
 *
 * Every value is printed in canonical (JCS) form, which is why the Python
 * and TypeScript editions of this example print byte-identical lines.
 *
 * Run the compiled output (see docs/examples/run_examples.py):
 *
 *     node multi_model_chain.js
 */

import { createHash } from 'node:crypto';

import {
  CPLEmitter,
  MemoryRecordStore,
  Signer,
  b64urlEncode,
  collect,
  pel,
  verifyBundle,
} from 'hornet-cpl';

// Example-only signing key, derived deterministically from a fixed label.
const SEED_LABEL = 'hornet-cpl example signer';
const SIGNER_ID = 'example-signer';

const DRAFT = 'Draft: the quick brown fox jumps over the lazy dog. More to come.';
const SUMMARY = 'The draft describes a quick brown fox jumping over a lazy dog.';
const FINAL = 'Final: the quick brown fox jumps over the lazy dog.';
const ARTIFACT_NAME = 'answer.txt';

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

  const draftUnsigned = emitter.emit({
    producerType: 'local_llm',
    producerId: 'ollama:qwen3:30b',
    producerVersion: '0.3.0',
    operation: 'generate',
    content: DRAFT,
    parameters: { temperature: 0.7, max_tokens: 200 },
    systemPrompt: 'You are a helpful assistant.',
    inputPrompt: 'Tell me about a quick brown fox.',
    description: 'Draft the answer',
    recordId: recordId('draft'),
    timestampUtc: '2026-09-01T10:00:00.000Z',
  });
  const draft = draftUnsigned.withSignature(
    signer.signatureFor(draftUnsigned.toDict(), '2026-09-01T10:00:01.000Z'),
  );

  const summaryUnsigned = emitter.emit({
    producerType: 'external_llm',
    producerId: 'openai:gpt-4o',
    producerVersion: '2024-11-20',
    executionEnvironment: 'remote',
    operation: 'summarize',
    content: SUMMARY,
    modelsUsed: ['gpt-4o'],
    description: 'Summarize the draft',
    parentRecords: [draft],
    recordId: recordId('summary'),
    timestampUtc: '2026-09-01T10:00:05.000Z',
  });
  const summary = summaryUnsigned.withSignature(
    signer.signatureFor(summaryUnsigned.toDict(), '2026-09-01T10:00:06.000Z'),
  );

  const finalUnsigned = emitter.emit({
    producerType: 'orchestrator',
    producerId: 'hornet-orchestrator',
    producerVersion: '1.0.0',
    operation: 'compose',
    content: FINAL,
    description: 'Compose the final answer',
    parentRecords: [draft, summary],
    recordId: recordId('final'),
    timestampUtc: '2026-09-01T10:00:10.000Z',
  });
  const final = finalUnsigned.withSignature(
    signer.signatureFor(finalUnsigned.toDict(), '2026-09-01T10:00:11.000Z'),
  );

  const store = new MemoryRecordStore([draft, summary, final]);
  const bundle = collect(final, store, ARTIFACT_NAME);
  const report = verifyBundle(pel.canonicalize(bundle), pel.canonicalize(keyFileValue), {
    artifact: Buffer.from(FINAL, 'utf8'),
  });

  console.log(`key_file: ${keyFile}`);
  console.log(`bundle: ${jcs(bundle)}`);
  const order = (bundle.records as Array<{ record_id: string }>).map((record) => record.record_id);
  console.log(`order: ${jcs(order)}`);
  console.log(`valid: ${jcs(report.valid)}`);
  console.log(`artifact_checked: ${jcs(report.artifactChecked)}`);
  console.log(`report: ${jcs(report.toDict())}`);
}

main();
