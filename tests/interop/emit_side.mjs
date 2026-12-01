// The TypeScript side of the cross-language emit parity runner
// (run_emit_interop.py).
//
// Reads {"cases": [<emit spec>, ...]} on stdin and writes
// {"results": [<result>, ...]} on stdout, one result per case:
//   {"ok": <base64 of the JCS bytes of the emitted record>}
//   {"error": "CPLRecordError", "code": ..., "path": ...}
//   {"error": "type_error"} / {"error": "value_error"} / {"error": "other", "detail": ...}
// An emit spec holds the snake_case emit keywords of the Python emitter;
// `content_b64` and `prompt_hash_key_b64` carry bytes, `signer` is
// {"seed", "signer_id", "signed_at"}. It uses the built TypeScript SDK
// (src/typescript/dist, or the directory named by HCPL_TS_DIST).

import { createRequire } from 'node:module';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = process.env.HCPL_TS_DIST
  ? path.resolve(process.env.HCPL_TS_DIST)
  : path.resolve(here, '..', '..', 'src', 'typescript', 'dist');
const require = createRequire(import.meta.url);
const sdk = require(path.join(dist, 'index.js'));
const { CPLEmitter, CPLRecordError, Signer, pel } = sdk;

const CAMEL = {
  producer_type: 'producerType',
  producer_id: 'producerId',
  operation: 'operation',
  producer_version: 'producerVersion',
  execution_environment: 'executionEnvironment',
  parameters: 'parameters',
  description: 'description',
  input_refs: 'inputRefs',
  models_used: 'modelsUsed',
  tools_invoked: 'toolsInvoked',
  memory_sources: 'memorySources',
  datasets: 'datasets',
  planning_docs: 'planningDocs',
  system_prompt: 'systemPrompt',
  input_prompt: 'inputPrompt',
  hash_key_id: 'hashKeyId',
  provider_refs: 'providerRefs',
  extensions: 'extensions',
  record_id: 'recordId',
  timestamp_utc: 'timestampUtc',
};

function emitOne(spec) {
  const options = {};
  for (const [key, value] of Object.entries(spec)) {
    if (key === 'content') {
      options.content = value;
    } else if (key === 'content_b64') {
      options.content = new Uint8Array(Buffer.from(value, 'base64'));
    } else if (key === 'prompt_hash_key_b64') {
      options.promptHashKey = new Uint8Array(Buffer.from(value, 'base64'));
    } else if (key === 'signer') {
      const signer = new Signer(value.seed, value.signer_id);
      options.signer = { signatureFor: (record) => signer.signatureFor(record, value.signed_at) };
    } else if (key in CAMEL) {
      options[CAMEL[key]] = value;
    } else {
      throw new Error(`unknown emit spec key ${key}`);
    }
  }
  try {
    const record = new CPLEmitter('local').emit(options);
    return { ok: Buffer.from(pel.canonicalize(record.toDict())).toString('base64') };
  } catch (err) {
    if (err instanceof CPLRecordError) {
      return { error: 'CPLRecordError', code: err.code, path: err.path };
    }
    if (err instanceof TypeError) {
      return { error: 'type_error' };
    }
    if (err instanceof RangeError) {
      return { error: 'value_error' };
    }
    return { error: 'other', detail: String(err) };
  }
}

const chunks = [];
for await (const chunk of process.stdin) {
  chunks.push(chunk);
}
const request = JSON.parse(Buffer.concat(chunks).toString('utf8'));
process.stdout.write(JSON.stringify({ results: request.cases.map(emitOne) }));
