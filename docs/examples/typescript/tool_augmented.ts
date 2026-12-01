/**
 * Example 3: a tool-augmented answer with a retroactive record.
 *
 * A search tool retrieves a page and a local LLM answers the question from
 * the retrieval result. The tool record is *retroactive*: it documents an
 * event that happened before its record was created, which it states in
 * the registered `x-hcpl-retroactive` extension.
 *
 * Both records are stored in a temporary directory through
 * `DirectoryRecordStore` (one file per record). The bundle of the answer
 * record is written to `answer.provenance.json`, read back, and verified
 * with the artifact bytes.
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
 *     node tool_augmented.js
 */

import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  CPLEmitter,
  DirectoryRecordStore,
  InputRef,
  Signer,
  b64urlEncode,
  collect,
  pel,
  verifyBundle,
} from 'hornet-cpl';

// Example-only signing key, derived deterministically from a fixed label.
const SEED_LABEL = 'hornet-cpl example signer';
const SIGNER_ID = 'example-signer';

const QUERY = 'What does the quick brown fox do?';
const RETRIEVED = 'In the classic pangram, the quick brown fox jumps over the lazy dog.';
const ANSWER = 'The quick brown fox jumps over the lazy dog.';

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

  const toolUnsigned = emitter.emit({
    producerType: 'tool',
    producerId: 'search:wiki',
    producerVersion: '1.0.0',
    operation: 'retrieve',
    content: RETRIEVED,
    inputRefs: [InputRef.forContent('user_input', 'request:42', QUERY)],
    extensions: {
      'x-hcpl-retroactive': {
        source: 'wiki:the-quick-brown-fox',
        recorded_at: '2026-09-01T09:59:00.000Z',
      },
    },
    description: 'Retrieve the page',
    recordId: recordId('tool'),
    timestampUtc: '2026-09-01T10:00:00.000Z',
  });
  const tool = toolUnsigned.withSignature(
    signer.signatureFor(toolUnsigned.toDict(), '2026-09-01T10:00:01.000Z'),
  );

  const answerUnsigned = emitter.emit({
    producerType: 'local_llm',
    producerId: 'ollama:qwen3:30b',
    producerVersion: '0.3.0',
    operation: 'generate',
    content: ANSWER,
    parameters: { temperature: 0.7, max_tokens: 100 },
    inputPrompt: QUERY,
    toolsInvoked: ['search:wiki'],
    description: 'Answer from the retrieval result',
    parentRecords: [tool],
    recordId: recordId('answer'),
    timestampUtc: '2026-09-01T10:00:05.000Z',
  });
  const answer = answerUnsigned.withSignature(
    signer.signatureFor(answerUnsigned.toDict(), '2026-09-01T10:00:06.000Z'),
  );

  const tempDir = mkdtempSync(join(tmpdir(), 'hornet-cpl-example-'));
  try {
    const recordsDir = join(tempDir, 'records');
    const store = new DirectoryRecordStore(recordsDir);
    store.put(tool);
    store.put(answer);
    const stored = readdirSync(recordsDir).sort();

    const bundle = collect(answer, store, 'answer.txt');
    const bundlePath = join(tempDir, 'answer.provenance.json');
    writeFileSync(bundlePath, Buffer.concat([pel.canonicalize(bundle), Buffer.from('\n')]));
    const fileBytes = readFileSync(bundlePath);
    let bundleText = fileBytes.toString('utf8');
    if (bundleText.endsWith('\n')) {
      bundleText = bundleText.slice(0, -1);
    }

    const report = verifyBundle(fileBytes, pel.canonicalize(keyFileValue), {
      artifact: Buffer.from(ANSWER, 'utf8'),
    });

    console.log(`key_file: ${keyFile}`);
    console.log(`stored: ${jcs(stored)}`);
    console.log(`bundle: ${bundleText}`);
    console.log(`valid: ${jcs(report.valid)}`);
    console.log(`retroactive_records: ${jcs(report.retroactiveRecords)}`);
    console.log(`report: ${jcs(report.toDict())}`);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

main();
