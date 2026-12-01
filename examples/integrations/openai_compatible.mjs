#!/usr/bin/env node
//
// Provenance for an OpenAI-compatible chat call (OpenAI, vLLM, Ollama, llama.cpp, ...).
//
// Zero dependencies beyond the HORNET CPL SDK: the HTTP call uses the global
// `fetch` (Node 18+). The code between the `integration` markers is everything
// an application adds to an existing chat-completions call to emit a signed
// CPL record; the rest is the call itself and the demo harness.
//
// Run offline with a canned response:
//
//     node examples/integrations/openai_compatible.mjs --dry-run
//
// Run against a real endpoint:
//
//     export OPENAI_BASE_URL=http://localhost:11434/v1   # default https://api.openai.com/v1
//     export OPENAI_MODEL=qwen3:8b
//     export OPENAI_API_KEY=...                          # if the endpoint needs one
//     node examples/integrations/openai_compatible.mjs

// The installed package (`npm install hornet-cpl`), else this repository's build.
const sdk = await import('hornet-cpl').catch(
  () => import(new URL('../../src/typescript/dist/index.js', import.meta.url)),
);
const { CPLEmitter, Signer, generateKeypair, pel, validateRecord } = sdk;

const CANNED_RESPONSE = {
  id: 'chatcmpl-dryrun-0001',
  object: 'chat.completion',
  model: 'qwen3:8b',
  choices: [
    {
      index: 0,
      message: { role: 'assistant', content: 'Paris is the capital of France.' },
      finish_reason: 'stop',
    },
  ],
  usage: { prompt_tokens: 24, completion_tokens: 8, total_tokens: 32 },
};

/** POST `body` as JSON and return the decoded JSON response (global fetch, Node 18+). */
async function postJson(url, body, headers) {
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(120_000),
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} from ${url}`);
  }
  return response.json();
}

// --- integration begin ---
async function chatWithProvenance(options) {
  /** Call /chat/completions and emit a signed CPL record for the answer. */
  const {
    baseUrl,
    model,
    messages,
    emitter,
    signer,
    apiKey = null,
    parents = [],
    params = {},
    send = postJson,
  } = options;
  const headers = apiKey ? { Authorization: `Bearer ${apiKey}` } : {};
  const url = `${baseUrl.replace(/\/+$/, '')}/chat/completions`;
  const response = await send(url, { model, messages, ...params }, headers);
  const text = response.choices[0].message.content ?? '';
  const host = new URL(baseUrl).hostname;
  const local = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(host);
  const servedBy = response.model || model;
  const system = messages
    .filter((m) => m.role === 'system')
    .map((m) => m.content)
    .join('\n');
  const record = emitter.emit({
    producerType: local ? 'local_llm' : 'external_llm',
    producerId: servedBy,
    operation: 'generate',
    content: text,
    executionEnvironment: local ? 'local' : 'remote',
    parameters: Object.fromEntries(
      Object.entries(params).filter(([key]) =>
        ['temperature', 'top_p', 'max_tokens', 'seed'].includes(key),
      ),
    ),
    systemPrompt: system || null, // hashed, never stored
    inputPrompt: JSON.stringify(messages.filter((m) => m.role !== 'system')), // hashed
    parentRecords: parents,
    modelsUsed: [servedBy],
    providerRefs: response.id
      ? [{ provider: `openai-compatible:${host}`, request_id: response.id }]
      : null,
    signer,
  });
  return { text, record };
}
// --- integration end ---

/** Print the answer and the record, and verify the record against its content. */
function report(text, record, signer, prompts) {
  const keyFile = pel.canonicalize([
    {
      key_id: signer.keyId,
      algorithm: 'ed25519',
      public_key: signer.publicKeyB64url,
      signer_id: signer.signerId,
    },
  ]);
  const data = record.toDict();
  const result = validateRecord(data, keyFile, { content: text, requireSignature: true });
  const dumped = JSON.stringify(data);
  const leaked = prompts.filter((prompt) => prompt !== null && dumped.includes(prompt));
  console.log('answer:', text);
  console.log('record:', JSON.stringify(data, null, 2));
  console.log('verified:', result.valid, result.errorCode ?? '');
  console.log('prompts stored in the record:', leaked.length);
  return result.valid && leaked.length === 0 ? 0 : 1;
}

async function main(argv = process.argv.slice(2)) {
  const dryRun = argv.includes('--dry-run');
  const baseUrl = dryRun
    ? 'http://localhost:11434/v1'
    : process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1';
  const model = dryRun ? 'qwen3:8b' : process.env.OPENAI_MODEL || '';
  if (!dryRun && !model) {
    console.error('set OPENAI_MODEL (and OPENAI_BASE_URL / OPENAI_API_KEY), or use --dry-run');
    return 2;
  }
  const send = dryRun ? async () => CANNED_RESPONSE : postJson;
  const signer = new Signer(generateKeypair().privateKey, 'example-app'); // throwaway key
  const messages = [
    { role: 'system', content: 'Answer in one sentence.' },
    { role: 'user', content: 'What is the capital of France?' },
  ];
  const { text, record } = await chatWithProvenance({
    baseUrl,
    model,
    messages,
    emitter: new CPLEmitter(),
    signer,
    apiKey: process.env.OPENAI_API_KEY || null,
    send,
    params: { temperature: 0.2, max_tokens: 100 },
  });
  return report(
    text,
    record,
    signer,
    messages.map((m) => m.content),
  );
}

process.exitCode = await main();
