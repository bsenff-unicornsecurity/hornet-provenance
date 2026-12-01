#!/usr/bin/env node
//
// Provenance for tool calls: a wrapper that emits a signed CPL record per call.
//
// The code between the `integration` markers is everything an application
// adds to make every call of a tool (a function called by a model, an agent
// or an MCP server) emit a CPL record. The tool's arguments are hashed, never
// stored (they can carry personal data); the result is hashed as the content.
// When the call was requested by a model step, that step's record is passed as
// the parent, so the tool record chains to it.
//
// The demo asks a model which tool to call, runs the tool, and emits two
// chained records (the model's tool request, then the tool call).
//
// Run offline with a canned model response:
//
//     node examples/integrations/tool_call.mjs --dry-run
//
// Run against an OpenAI-compatible endpoint that supports tool calling:
//
//     export OPENAI_BASE_URL=http://localhost:11434/v1
//     export OPENAI_MODEL=qwen3:8b
//     node examples/integrations/tool_call.mjs

// The installed package (`npm install hornet-cpl`), else this repository's build.
const sdk = await import('hornet-cpl').catch(
  () => import(new URL('../../src/typescript/dist/index.js', import.meta.url)),
);
const { CPLEmitter, MemoryRecordStore, Signer, collect, generateKeypair, pel, verifyBundle } = sdk;

// --- integration begin ---
function provenanceTool(emitter, signer, operation = 'retrieve', version = '1.0.0') {
  /** Wrap a tool so each call returns `{ result, record }`; pass `{ parent }` to chain. */
  return (tool) =>
    async function call(args, { parent = null } = {}) {
      const result = await tool(args);
      const record = emitter.emit({
        producerType: 'tool',
        producerId: `tool/${tool.name}`,
        producerVersion: version,
        operation,
        content: pel.canonicalize(result),
        inputPrompt: pel.canonicalize(args).toString('utf8'), // hashed, never stored
        parentRecords: parent ? [parent] : null,
        toolsInvoked: [tool.name],
        signer,
      });
      return { result, record };
    };
}
// --- integration end ---

const TOOLS = [
  {
    type: 'function',
    function: {
      name: 'lookup_order_status',
      description: 'Look up the shipping status of an order by its id.',
      parameters: {
        type: 'object',
        properties: { order_id: { type: 'string' } },
        required: ['order_id'],
      },
    },
  },
];

const CANNED_TOOL_REQUEST = {
  id: 'chatcmpl-dryrun-tool-0001',
  model: 'qwen3:8b',
  choices: [
    {
      message: {
        role: 'assistant',
        content: null,
        tool_calls: [
          {
            id: 'call_0001',
            type: 'function',
            function: {
              name: 'lookup_order_status',
              arguments: '{"order_id": "A-1001"}',
            },
          },
        ],
      },
      finish_reason: 'tool_calls',
    },
  ],
};

const ORDERS = { 'A-1001': { status: 'shipped', carrier: 'DHL', eta: '2026-09-25' } };

/** Ask the model which tool to call (canned in --dry-run). */
async function askModel(question, dryRun) {
  if (dryRun) {
    return CANNED_TOOL_REQUEST;
  }
  const baseUrl = (process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1').replace(/\/+$/, '');
  const body = {
    model: process.env.OPENAI_MODEL,
    messages: [{ role: 'user', content: question }],
    tools: TOOLS,
  };
  const headers = { 'Content-Type': 'application/json' };
  if (process.env.OPENAI_API_KEY) {
    headers.Authorization = `Bearer ${process.env.OPENAI_API_KEY}`;
  }
  const response = await fetch(`${baseUrl}/chat/completions`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(120_000),
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} from ${baseUrl}`);
  }
  return response.json();
}

async function main(argv = process.argv.slice(2)) {
  const dryRun = argv.includes('--dry-run');
  if (!dryRun && !process.env.OPENAI_MODEL) {
    console.error('set OPENAI_MODEL (and OPENAI_BASE_URL / OPENAI_API_KEY), or use --dry-run');
    return 2;
  }
  const signer = new Signer(generateKeypair().privateKey, 'example-agent'); // throwaway key
  const emitter = new CPLEmitter();

  // Snake case on purpose: the producer id is tool/lookup_order_status, as in Python.
  function lookup_order_status({ order_id }) {
    return ORDERS[order_id] ?? { status: 'unknown' };
  }
  const lookupOrderStatus = provenanceTool(emitter, signer)(lookup_order_status);

  // 1. The model step that requested the tool (its output is the tool call).
  const question = 'Where is my order A-1001?';
  const response = await askModel(question, dryRun);
  const toolCalls = response.choices[0].message.tool_calls;
  const modelRecord = emitter.emit({
    producerType: dryRun ? 'local_llm' : 'external_llm',
    producerId: response.model || 'unknown',
    operation: 'plan',
    content: pel.canonicalize(toolCalls),
    inputPrompt: question,
    modelsUsed: [response.model || 'unknown'],
    signer,
  });

  // 2. The tool call itself, chained to the model step.
  const call = toolCalls[0].function;
  const { result, record: toolRecord } = await lookupOrderStatus(JSON.parse(call.arguments), {
    parent: modelRecord,
  });

  const store = new MemoryRecordStore([modelRecord, toolRecord]);
  const bundle = collect(toolRecord, store, 'tool-result.json');
  const keyFile = pel.canonicalize([
    {
      key_id: signer.keyId,
      algorithm: 'ed25519',
      public_key: signer.publicKeyB64url,
      signer_id: signer.signerId,
    },
  ]);
  const artifact = pel.canonicalize(result);
  const report = verifyBundle(bundle, keyFile, { artifact });
  const dumped = JSON.stringify(bundle);
  const leaked = [question, call.arguments, 'A-1001'].filter((item) => dumped.includes(item));
  console.log('tool result:', artifact.toString('utf8'));
  console.log('tool record:', JSON.stringify(toolRecord.toDict(), null, 2));
  console.log('bundle (model step + tool call) verified:', report.valid, report.errorCode ?? '');
  console.log('arguments or question stored in the records:', leaked.length);
  return report.valid && leaked.length === 0 ? 0 : 1;
}

process.exitCode = await main();
