#!/usr/bin/env node
//
// Provenance from an exported OpenTelemetry GenAI trace.
//
// Node.js port of otel_to_cpl.py (card HCPL-05-7d): it converts an OTLP/JSON
// trace export of a run already instrumented with the OpenTelemetry GenAI
// semantic conventions into signed, chained CPL v0.2 records, one record per
// GenAI span, a record taking the records of the spans it started as its
// inputs, so the top-level GenAI span is the terminal record of the chain.
//
// Privacy: content attributes (messages, prompts, tool arguments and
// results) are hashed, never copied into the records or the bundles; the
// x-otel-span extension copies only the allowlisted SPAN_ATTRIBUTES.
//
// Retroactive: the records are created after the fact from the trace, so
// every one carries x-hcpl-retroactive with the source file and the
// creation time; its timestamp_utc is the span's end time.
//
// Tests only: --seed fixes the Ed25519 seed (64 lowercase hex digits) and
// --now fixes the conversion time (a CPL 3.1 timestamp such as
// 2026-09-23T10:00:00.000Z). With the same --seed/--now the run is
// deterministic and byte-identical to otel_to_cpl.py: the same lines and
// byte-identical keys.json and bundle files.
//
// Run from the repository root:
//
//     node examples/otel/otel_to_cpl.mjs
//     node examples/otel/otel_to_cpl.mjs examples/otel/trace.json --out /tmp/otel-out
//
// Exit code 0 only when every chain verifies, every tampered copy fails and
// no content attribute value is present in the records.

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

// The installed package (`npm install hornet-cpl`), else this repository's build.
const sdk = await (async () => {
  try {
    return await import('hornet-cpl');
  } catch {
    return await import(new URL('../../src/typescript/dist/index.js', import.meta.url));
  }
})();
const {
  CPLEmitter,
  MemoryRecordStore,
  Signer,
  b64urlEncode,
  collect,
  generateKeypair,
  pel,
  verifyBundle,
} = sdk;

const HERE = path.dirname(fileURLToPath(import.meta.url));

// gen_ai.operation.name -> [record kind, transformation.operation].
const MAPPING = {
  chat: ['llm', 'generate'],
  text_completion: ['llm', 'generate'],
  generate_content: ['llm', 'generate'],
  execute_tool: ['tool', 'retrieve'],
  invoke_agent: ['agent', 'compose'],
  invoke_workflow: ['orchestrator', 'compose'],
};

// Attributes whose values are content: hashed by the emitter, never copied
// into a record.
const CONTENT_ATTRIBUTES = new Set([
  'gen_ai.input.messages',
  'gen_ai.output.messages',
  'gen_ai.system_instructions',
  'gen_ai.tool.definitions',
  'gen_ai.tool.call.arguments',
  'gen_ai.tool.call.result',
  'gen_ai.retrieval.query.text',
  'gen_ai.retrieval.documents',
  'gen_ai.prompt',
  'gen_ai.completion',
]);

// The only span attributes copied into the x-otel-span extension.
const SPAN_ATTRIBUTES = [
  'gen_ai.operation.name',
  'gen_ai.provider.name',
  'gen_ai.system',
  'gen_ai.request.model',
  'gen_ai.response.model',
  'gen_ai.response.id',
  'gen_ai.response.finish_reasons',
  'gen_ai.usage.input_tokens',
  'gen_ai.usage.output_tokens',
  'gen_ai.agent.name',
  'gen_ai.agent.id',
  'gen_ai.tool.name',
  'gen_ai.tool.type',
  'gen_ai.tool.call.id',
  'server.address',
];

// gen_ai.request.<x> attribute -> transformation.parameters member.
const PARAMETERS = {
  'gen_ai.request.temperature': 'temperature',
  'gen_ai.request.top_p': 'top_p',
  'gen_ai.request.top_k': 'top_k',
  'gen_ai.request.max_tokens': 'max_tokens',
  'gen_ai.request.seed': 'seed',
  'gen_ai.request.stop_sequences': 'stop_sequences',
};

const LOOPBACK = new Set(['localhost', '127.0.0.1', '::1']);

// A CPL 3.1 timestamp (millisecond precision, UTC).
const TIMESTAMP_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;

const has = (object, key) => Object.prototype.hasOwnProperty.call(object, key);

/** Decode an OTLP AnyValue to a JSON value (mirrors attribute_value). */
function attributeValue(value) {
  if (value === null || typeof value !== 'object') {
    return null;
  }
  if (has(value, 'stringValue')) return value.stringValue;
  if (has(value, 'boolValue')) return value.boolValue;
  if (has(value, 'intValue')) return Number(value.intValue);
  if (has(value, 'doubleValue')) return value.doubleValue;
  if (has(value, 'arrayValue')) {
    return (value.arrayValue.values ?? []).map(attributeValue);
  }
  if (has(value, 'kvlistValue')) {
    const out = {};
    for (const entry of value.kvlistValue.values ?? []) {
      out[entry.key] = attributeValue(entry.value);
    }
    return out;
  }
  if (has(value, 'bytesValue')) return value.bytesValue;
  return null;
}

/**
 * Load all spans of an OTLP/JSON trace, sorted by (start time, span id).
 * An empty or absent parentSpanId means the span has no parent. The
 * nanosecond times are BigInts: they exceed Number precision.
 */
function loadSpans(file) {
  const document = JSON.parse(fs.readFileSync(file, 'utf8'));
  const raw = [];
  for (const resource of document.resourceSpans ?? []) {
    for (const scope of resource.scopeSpans ?? []) {
      raw.push(...(scope.spans ?? []));
    }
  }
  const spans = raw.map((span) => ({
    traceId: String(span.traceId ?? ''),
    spanId: String(span.spanId ?? ''),
    parentSpanId: span.parentSpanId || null,
    name: String(span.name ?? ''),
    startNs: BigInt(span.startTimeUnixNano ?? '0'),
    endNs: BigInt(span.endTimeUnixNano ?? '0'),
    attributes: Object.fromEntries(
      (span.attributes ?? []).map((attribute) => [attribute.key, attributeValue(attribute.value)]),
    ),
  }));
  spans.sort((a, b) => {
    if (a.startNs < b.startNs) return -1;
    if (a.startNs > b.startNs) return 1;
    return a.spanId < b.spanId ? -1 : a.spanId > b.spanId ? 1 : 0;
  });
  return spans;
}

/** Render nanoseconds since the epoch as a CPL 3.1 timestamp (ms precision). */
function toTimestamp(unixNano) {
  return new Date(Number(unixNano / 1000000n)).toISOString();
}

/** Return the value of `key` as text, canonicalizing non-string values. */
function contentText(span, key) {
  if (!has(span.attributes, key)) {
    return null;
  }
  const value = span.attributes[key];
  if (typeof value === 'string') {
    return value;
  }
  return pel.canonicalize(value).toString('utf8');
}

/** The span id of the nearest recorded ancestor, or null. */
function recordedParent(span, byId, mapped) {
  let parent = span.parentSpanId;
  while (parent !== null) {
    if (mapped.has(parent)) {
      return parent;
    }
    const ancestor = byId.get(parent);
    if (ancestor === undefined) {
      return null;
    }
    parent = ancestor.parentSpanId;
  }
  return null;
}

/**
 * The deterministic record id of `span`: a v4-UUID-shaped cpl: id, the SHA-256
 * of `<key id> <trace id> <span id>` (version and variant nibbles set).
 */
function recordIdFor(keyId, span) {
  const digest = pel.contentHash(`${keyId} ${span.traceId} ${span.spanId}`).slice(7);
  const variant = '89ab'[parseInt(digest[16], 16) % 4];
  return `cpl:${digest.slice(0, 8)}-${digest.slice(8, 12)}-4${digest.slice(
    13,
    16,
  )}-${variant}${digest.slice(17, 20)}-${digest.slice(20, 32)}`;
}

/**
 * Convert the mapped spans to CPL records (a Map spanId -> record, in emit
 * order). `now` fixes the conversion time (tests only); a record is signed
 * at it and carries a fixed record id derived from the key, trace and span id.
 */
function convert(spans, signer, source, now = null) {
  const byId = new Map(spans.map((span) => [span.spanId, span]));
  const mapped = new Set(
    spans
      .filter((span) => has(MAPPING, String(span.attributes['gen_ai.operation.name'] ?? '')))
      .map((span) => span.spanId),
  );
  const roots = spans
    .filter((span) => mapped.has(span.spanId) && recordedParent(span, byId, mapped) === null)
    .map((span) => span.spanId);
  const children = new Map();
  for (const span of spans) {
    if (!mapped.has(span.spanId)) {
      continue;
    }
    const parent = recordedParent(span, byId, mapped);
    if (parent !== null) {
      if (!children.has(parent)) {
        children.set(parent, []);
      }
      children.get(parent).push(span.spanId);
    }
  }
  for (const list of children.values()) {
    list.sort((a, b) => (byId.get(a).startNs < byId.get(b).startNs ? -1 : 1));
  }

  const emitter = new CPLEmitter();
  const recordedAt = now ?? new Date().toISOString();
  const conversionSigner = {
    signatureFor: (record) => signer.signatureFor(record, recordedAt),
  };
  const records = new Map();

  function emit(span) {
    const attributes = span.attributes;
    const [kind, operation] = MAPPING[String(attributes['gen_ai.operation.name'])];
    const remote =
      typeof attributes['server.address'] === 'string' &&
      !LOOPBACK.has(attributes['server.address']);
    let provider = attributes['gen_ai.provider.name'] || attributes['gen_ai.system'] || 'unknown';
    if (typeof provider !== 'string' || provider === '') {
      provider = 'unknown';
    }
    let model = attributes['gen_ai.response.model'] || attributes['gen_ai.request.model'];
    if (typeof model !== 'string' || model === '') {
      model = null;
    }
    let systemPrompt = contentText(span, 'gen_ai.system_instructions');
    let inputPrompt = contentText(span, 'gen_ai.input.messages');
    let content = contentText(span, 'gen_ai.output.messages');

    let parameters = null;
    for (const [attribute, member] of Object.entries(PARAMETERS)) {
      if (has(attributes, attribute)) {
        parameters = parameters ?? {};
        parameters[member] = attributes[attribute];
      }
    }

    let producerType;
    let producerId;
    let producerVersion;
    let modelsUsed = null;
    let providerRefs = null;
    let toolsInvoked = null;
    if (kind === 'llm') {
      producerType = remote ? 'external_llm' : 'local_llm';
      producerId = `${provider}/${attributes['gen_ai.request.model'] || model || 'unknown'}`;
      producerVersion = String(model || 'unknown');
      modelsUsed = model !== null ? [String(model)] : null;
      const responseId = attributes['gen_ai.response.id'];
      if (typeof responseId === 'string' && responseId !== '') {
        providerRefs = [{ provider, request_id: responseId }];
      }
    } else if (kind === 'tool') {
      producerType = 'tool';
      const toolName = attributes['gen_ai.tool.name'];
      producerId = `tool/${typeof toolName === 'string' && toolName !== '' ? toolName : 'unknown'}`;
      producerVersion = 'unknown';
      inputPrompt = contentText(span, 'gen_ai.tool.call.arguments');
      content = contentText(span, 'gen_ai.tool.call.result');
      toolsInvoked = typeof toolName === 'string' && toolName !== '' ? [String(toolName)] : null;
    } else if (kind === 'agent') {
      producerType = 'agent';
      const agentName = attributes['gen_ai.agent.name'] || attributes['gen_ai.agent.id'];
      producerId = `agent/${
        typeof agentName === 'string' && agentName !== '' ? agentName : 'unknown'
      }`;
      producerVersion = String(attributes['gen_ai.agent.version'] || 'unknown');
      modelsUsed = model !== null ? [String(model)] : null;
    } else {
      producerType = 'orchestrator';
      const workflowName = attributes['gen_ai.workflow.name'];
      producerId = `workflow/${
        typeof workflowName === 'string' && workflowName !== '' ? workflowName : 'unknown'
      }`;
      producerVersion = 'unknown';
    }

    const extensions = {
      'x-hcpl-retroactive': { source, recorded_at: recordedAt },
      'x-otel-span': {
        trace_id: span.traceId,
        span_id: span.spanId,
        parent_span_id: span.parentSpanId,
        name: span.name,
        attributes: Object.fromEntries(
          SPAN_ATTRIBUTES.filter((key) => has(attributes, key)).map((key) => [
            key,
            attributes[key],
          ]),
        ),
      },
    };
    // The record takes the records of the spans it started (already emitted,
    // in start order) as its inputs.
    const childRecords = (children.get(span.spanId) ?? []).map((childId) => records.get(childId));
    const record = emitter.emit({
      producerType,
      producerId,
      producerVersion,
      operation,
      content: content ?? '',
      executionEnvironment: remote ? 'remote' : 'local',
      timestampUtc: toTimestamp(span.endNs),
      parentRecords: childRecords.length > 0 ? childRecords : null,
      systemPrompt,
      inputPrompt,
      parameters,
      modelsUsed,
      providerRefs,
      toolsInvoked,
      extensions,
      recordId: recordIdFor(signer.keyId, span),
      signer: conversionSigner,
    });
    records.set(span.spanId, record);
    return record;
  }

  function walk(span) {
    for (const childId of children.get(span.spanId) ?? []) {
      walk(byId.get(childId));
    }
    emit(span);
  }

  for (const rootId of roots) {
    walk(byId.get(rootId));
  }
  return records;
}

/** The span ids whose record is no record's input, in Map order. */
function chainRoots(records) {
  const referenced = new Set();
  for (const record of records.values()) {
    const dict = record.toDict();
    for (const ref of dict.input_refs ?? []) {
      if (ref.ref_type === 'cpl_record') {
        referenced.add(ref.ref_id);
      }
    }
  }
  const out = [];
  for (const [spanId, record] of records) {
    if (!referenced.has(record.toDict().record_id)) {
      out.push(spanId);
    }
  }
  return out;
}

/** The key file bytes (PEL 5.1) for `signer`. */
function keyFile(signer) {
  return pel.canonicalize([
    {
      key_id: signer.keyId,
      algorithm: 'ed25519',
      public_key: signer.publicKeyB64url,
      signer_id: signer.signerId,
    },
  ]);
}

/** `"<span id> <key>"` for each content value found in `text`, raw or escaped. */
function leakedValues(spans, text) {
  const found = [];
  for (const span of spans) {
    for (const key of Object.keys(span.attributes).sort()) {
      if (!CONTENT_ATTRIBUTES.has(key)) {
        continue;
      }
      const value = span.attributes[key];
      if (typeof value !== 'string') {
        continue;
      }
      if (text.includes(value) || text.includes(JSON.stringify(value).slice(1, -1))) {
        found.push(`${span.spanId} ${key}`);
      }
    }
  }
  return found;
}

const pyBool = (value) => (value ? 'True' : 'False');

async function main(argv = process.argv.slice(2)) {
  let trace = path.join(HERE, 'trace.json');
  let out = null;
  let seed = null;
  let now = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--out') {
      if (i + 1 >= argv.length) {
        console.error('--out needs a directory');
        return 2;
      }
      out = argv[i + 1];
      i += 1;
    } else if (arg === '--seed') {
      if (i + 1 >= argv.length) {
        console.error('--seed needs a value');
        return 2;
      }
      seed = argv[i + 1];
      i += 1;
    } else if (arg === '--now') {
      if (i + 1 >= argv.length) {
        console.error('--now needs a value');
        return 2;
      }
      now = argv[i + 1];
      i += 1;
    } else if (arg.startsWith('-')) {
      console.error(`unknown option: ${arg}`);
      return 2;
    } else {
      trace = arg;
    }
  }
  if (seed !== null && !/^[0-9a-f]{64}$/.test(seed)) {
    console.error('--seed must be 64 lowercase hex digits');
    return 2;
  }
  if (now !== null && !TIMESTAMP_RE.test(now)) {
    console.error('--now must be a CPL 3.1 timestamp such as 2026-09-23T10:00:00.000Z');
    return 2;
  }

  const spans = loadSpans(trace);
  const privateKey =
    seed !== null ? b64urlEncode(Buffer.from(seed, 'hex')) : generateKeypair().privateKey;
  const signer = new Signer(privateKey, 'otel-converter');
  const records = convert(spans, signer, `otel:${path.basename(trace)}`, now);
  for (const [spanId, record] of records) {
    const span = spans.find((candidate) => candidate.spanId === spanId);
    const dict = record.toDict();
    console.log(
      `span ${spanId} '${span.name}' -> ${dict.record_id} ${dict.origin.producer_type} ` +
        `${dict.transformation.operation} inputs=${dict.input_refs.length}`,
    );
  }
  console.log(`records: ${records.size} from ${spans.length} spans`);

  if (records.size === 0) {
    console.log('no mapped GenAI spans found; nothing to convert');
    return 1;
  }

  const keys = keyFile(signer);
  if (out !== null) {
    fs.mkdirSync(out, { recursive: true });
    fs.writeFileSync(path.join(out, 'keys.json'), keys);
  }

  let ok = true;
  const leaked = [];
  for (const rootId of chainRoots(records)) {
    const span = spans.find((candidate) => candidate.spanId === rootId);
    const store = new MemoryRecordStore([...records.values()]);
    const bundle = collect(records.get(rootId), store, `otel-span-${rootId}`);
    const outputMessages = span.attributes['gen_ai.output.messages'];
    const artifact =
      typeof outputMessages === 'string' ? Buffer.from(outputMessages, 'utf8') : null;
    const report = verifyBundle(bundle, keys, { artifact });
    console.log(
      `chain ${rootId}: ${bundle.records.length} records, verified: ` +
        `${pyBool(report.valid)} ${report.errorCode ?? ''}(retroactive: ${report.retroactiveRecords.length})`,
    );
    const tampered = JSON.parse(JSON.stringify(bundle));
    tampered.records[0].origin.producer_id += '-tampered';
    const bad = verifyBundle(tampered, keys);
    console.log(
      `chain ${rootId} with one record tampered, verified: ` +
        `${pyBool(bad.valid)} (${bad.errorCode ?? 'None'})`,
    );
    ok = ok && report.valid && !bad.valid;
    if (!bad.valid && bad.errorCode !== 'record_hash_mismatch') {
      ok = false;
    }
    const bundleBytes = pel.canonicalize(bundle);
    leaked.push(...leakedValues(spans, bundleBytes.toString('utf8')));
    if (out !== null) {
      fs.writeFileSync(path.join(out, `bundle-${rootId}.json`), bundleBytes);
    }
  }

  console.log(`content attribute values in the records: ${leaked.length}`);
  return ok && leaked.length === 0 ? 0 : 1;
}

process.exitCode = await main();
