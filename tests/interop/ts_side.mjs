// The TypeScript side of the cross-language interop runner (run_interop.py).
//
// Reads one JSON request on stdin and writes one JSON response on stdout.
// It uses the built TypeScript SDK (src/typescript/dist, or the directory
// named by HCPL_TS_DIST) through its public API only.
//
// Requests:
//   {"op": "build", "inputs": <the DAG inputs>, "keys": <key file text>}
//     -> {"bundle_b64": <base64 of the JCS bundle bytes>}
//   {"op": "verify", "keys": <key file text>,
//    "cases": [{"bundle_b64": ..., "artifact_b64": <base64 or null>}, ...]}
//     -> {"reports": [<JCS text of each CPL 4.6 report>, ...]}
//   {"op": "info"} -> the SDK's buildInfo() (docs/FORMATS.md, "Build information")

import { createRequire } from 'node:module';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = process.env.HCPL_TS_DIST
  ? path.resolve(process.env.HCPL_TS_DIST)
  : path.resolve(here, '..', '..', 'src', 'typescript', 'dist');
const require = createRequire(import.meta.url);
const sdk = require(path.join(dist, 'index.js'));
const { CPLEmitter, MemoryRecordStore, Signer, collect, verifyBundle, pel } = sdk;

function fromB64(text) {
  return new Uint8Array(Buffer.from(text, 'base64'));
}

function toB64(bytes) {
  return Buffer.from(bytes).toString('base64');
}

// Build the DAG described by `inputs` exactly as run_interop.py's Python
// builder does, sign every record, and collect the bundle for the terminal
// record.
function build(inputs, keysText) {
  const signers = new Map();
  for (const spec of inputs.signers) {
    signers.set(spec.name, new Signer(spec.seed, spec.signer_id));
  }
  const emitter = new CPLEmitter('local');
  const built = new Map();
  for (const spec of inputs.records) {
    const unsigned = emitter.emit({
      producerType: spec.producer_type,
      producerId: spec.producer_id,
      producerVersion: spec.producer_version,
      executionEnvironment: spec.execution_environment,
      operation: spec.operation,
      content: spec.content,
      parameters: spec.parameters,
      description: spec.description,
      parentRecords: spec.parents.map((name) => built.get(name)),
      inputRefs: spec.external_inputs.map((ref) => ({
        ref_type: ref.ref_type,
        ref_id: ref.ref_id,
        hash: pel.contentHash(ref.content),
      })),
      modelsUsed: spec.models_used,
      toolsInvoked: spec.tools_invoked,
      extensions: spec.extensions,
      recordId: spec.record_id,
      timestampUtc: spec.timestamp_utc,
    });
    const signer = signers.get(spec.signer);
    const signed = unsigned.withSignature(signer.signatureFor(unsigned.toDict(), spec.signed_at));
    built.set(spec.name, signed);
  }
  const terminal = built.get(inputs.terminal);
  const store = new MemoryRecordStore([...built.values()]);
  const bundle = collect(terminal, store, inputs.subject_name, JSON.parse(keysText));
  return { bundle_b64: toB64(pel.canonicalize(bundle)) };
}

function verify(keysText, cases) {
  const trust = new Uint8Array(Buffer.from(keysText, 'utf8'));
  const reports = cases.map((item) => {
    const artifact = item.artifact_b64 === null ? null : fromB64(item.artifact_b64);
    const report = verifyBundle(fromB64(item.bundle_b64), trust, { artifact });
    return pel.canonicalize(report.toDict()).toString('utf8');
  });
  return { reports };
}

const chunks = [];
for await (const chunk of process.stdin) {
  chunks.push(chunk);
}
const request = JSON.parse(Buffer.concat(chunks).toString('utf8'));
let response;
if (request.op === 'build') {
  response = build(request.inputs, request.keys);
} else if (request.op === 'verify') {
  response = verify(request.keys, request.cases);
} else if (request.op === 'info') {
  response = sdk.buildInfo();
} else {
  throw new Error(`unknown op: ${request.op}`);
}
process.stdout.write(JSON.stringify(response));
