/**
 * Example 4: what validation catches.
 *
 * A tool retrieves a page and a local LLM summarizes it; the summary record
 * is signed. This example then feeds the verifier a series of corrupted
 * inputs — the wrong artifact bytes, an edited operation, a removed
 * signature, a key file that does not trust the signer, an unreadable key
 * file, an unknown member, and corrupted bundles — and prints, for each,
 * the code and path of the first failure.
 *
 * Every check prints `<name>: valid` when it passes and
 * `<name>: <error_code> <JCS error_path>` when it fails (`null` when the
 * failure has no path), so the Python and TypeScript editions of this
 * example print byte-identical lines.
 *
 * The signing key is derived deterministically from a fixed label so the
 * output is reproducible; real deployments create keys with `hornet-cpl
 * keygen` and never ship a private seed.
 *
 * Run the compiled output (see docs/examples/run_examples.py):
 *
 *     node validation.js
 */

import { createHash } from 'node:crypto';

import {
  CPLEmitter,
  MemoryRecordStore,
  Signer,
  b64urlEncode,
  collect,
  pel,
  validateRecordBytes,
  verifyBundle,
} from 'hornet-cpl';

// Example-only signing key, derived deterministically from a fixed label.
const SEED_LABEL = 'hornet-cpl example signer';
const SIGNER_ID = 'example-signer';

const SOURCE = 'The quick brown fox jumps over the lazy dog.';
const SUMMARY = 'A one-line summary.';
const DIFFERENT = 'A different summary.';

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

/** A deep copy of a JSON-compatible value (the record dicts are JSON). */
function deepCopy<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

/** Print the outcome of validating the record document `data`. */
function checkRecord(name: string, data: Uint8Array, content: Buffer, keyFile: Uint8Array): void {
  const report = validateRecordBytes(data, keyFile, {
    content,
    requireSignature: true,
  });
  if (report.valid) {
    console.log(`${name}: valid`);
  } else {
    console.log(`${name}: ${report.errorCode} ${jcs(report.errorPath)}`);
  }
}

/** Print the outcome of verifying the bundle `data` with `artifact`. */
function checkBundle(name: string, data: Uint8Array, artifact: Buffer, keyFile: Uint8Array): void {
  const report = verifyBundle(data, keyFile, { artifact });
  if (report.valid) {
    console.log(`${name}: valid`);
  } else {
    console.log(`${name}: ${report.errorCode} ${jcs(report.errorPath)}`);
  }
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
  const keyFile = pel.canonicalize(keyFileValue);

  const emitter = new CPLEmitter();
  const sourceUnsigned = emitter.emit({
    producerType: 'tool',
    producerId: 'search:wiki',
    producerVersion: '1.0.0',
    operation: 'retrieve',
    content: SOURCE,
    description: 'Retrieve the page',
    recordId: recordId('source'),
    timestampUtc: '2026-09-01T10:00:00.000Z',
  });
  const source = sourceUnsigned.withSignature(
    signer.signatureFor(sourceUnsigned.toDict(), '2026-09-01T10:00:01.000Z'),
  );

  const summaryUnsigned = emitter.emit({
    producerType: 'local_llm',
    producerId: 'ollama:qwen3:30b',
    producerVersion: '0.3.0',
    operation: 'summarize',
    content: SUMMARY,
    description: 'Summarize the page',
    parentRecords: [source],
    recordId: recordId('summary'),
    timestampUtc: '2026-09-01T10:00:05.000Z',
  });
  const summary = summaryUnsigned.withSignature(
    signer.signatureFor(summaryUnsigned.toDict(), '2026-09-01T10:00:06.000Z'),
  );

  const record = summary.toDict();
  const data = pel.canonicalize(record);
  const summaryBytes = Buffer.from(SUMMARY, 'utf8');
  const differentBytes = Buffer.from(DIFFERENT, 'utf8');

  // Record-level checks.
  checkRecord('record as signed', data, summaryBytes, keyFile);
  checkRecord('other output bytes', data, differentBytes, keyFile);

  const edited = deepCopy(record);
  (edited.transformation as Record<string, unknown>).operation = 'generate';
  checkRecord('operation edited after signing', pel.canonicalize(edited), summaryBytes, keyFile);

  const unsigned = deepCopy(record);
  delete (unsigned.integrity as Record<string, unknown>).signature;
  checkRecord('signature removed', pel.canonicalize(unsigned), summaryBytes, keyFile);

  checkRecord('key not in the key file', data, summaryBytes, pel.canonicalize([]));
  checkRecord('key file unreadable', data, summaryBytes, Buffer.from('{', 'utf8'));

  const withMember = deepCopy(record);
  withMember.notes = 'an unknown member';
  checkRecord('unknown member', pel.canonicalize(withMember), summaryBytes, keyFile);

  // Bundle-level checks.
  const store = new MemoryRecordStore([source, summary]);
  const bundle = collect(summary, store, 'answer.txt');
  const bundleData = pel.canonicalize(bundle);
  checkBundle('bundle as collected', bundleData, summaryBytes, keyFile);
  checkBundle('bundle, other artifact bytes', bundleData, differentBytes, keyFile);

  const dropped = deepCopy(bundle);
  (dropped.records as unknown[]).splice(0, 1);
  checkBundle('bundle, parent dropped', pel.canonicalize(dropped), summaryBytes, keyFile);

  const reordered = deepCopy(bundle);
  reordered.records = [...(reordered.records as unknown[])].reverse();
  checkBundle('bundle, records reordered', pel.canonicalize(reordered), summaryBytes, keyFile);

  const oldVersion = deepCopy(bundle);
  oldVersion.bundle_version = '0.1';
  checkBundle('bundle, old bundle_version', pel.canonicalize(oldVersion), summaryBytes, keyFile);
}

main();
