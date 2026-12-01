#!/usr/bin/env node
//
// Provenance for an Anthropic Messages API call (raw HTTP, zero dependencies).
//
// The HTTP call uses the global `fetch` (Node 18+). The code between the
// `integration` markers is everything an application adds to an existing
// Messages API call to emit a signed CPL record; the rest is the call itself
// and the demo harness.
//
// The record names the model that actually answered (the response's
// `model`), which can differ from the requested alias.
//
// Run offline with a canned response:
//
//     node examples/integrations/anthropic_messages.mjs --dry-run
//
// Run against the API:
//
//     export ANTHROPIC_API_KEY=...
//     export ANTHROPIC_MODEL=claude-sonnet-5    # the default
//     node examples/integrations/anthropic_messages.mjs

// The installed package (`npm install hornet-cpl`), else this repository's build.
const sdk = await import('hornet-cpl').catch(
  () => import(new URL('../../src/typescript/dist/index.js', import.meta.url)),
);
const { CPLEmitter, Signer, generateKeypair, pel, validateRecord } = sdk;

const API_URL = 'https://api.anthropic.com/v1/messages';
const DEFAULT_MODEL = 'claude-sonnet-5';

const CANNED_RESPONSE = {
  id: 'msg_dryrun_0001',
  type: 'message',
  role: 'assistant',
  model: DEFAULT_MODEL,
  content: [{ type: 'text', text: 'Paris is the capital of France.' }],
  stop_reason: 'end_turn',
  usage: { input_tokens: 21, output_tokens: 9 },
};

/** POST to the Messages API and return the decoded JSON response (global fetch, Node 18+). */
async function postMessages(body, apiKey) {
  const response = await fetch(API_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': apiKey,
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(600_000),
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} from ${API_URL}`);
  }
  return response.json();
}

// --- integration begin ---
async function messageWithProvenance(body, emitter, signer, send, parents = []) {
  /** Send a Messages API request and emit a signed CPL record for the answer. */
  const response = await send(body);
  if (response.stop_reason === 'refusal') {
    throw new Error('the request was refused; nothing to attribute');
  }
  const text = response.content
    .filter((block) => block.type === 'text')
    .map((block) => block.text)
    .join('');
  const servedBy = response.model;
  const record = emitter.emit({
    producerType: 'external_llm',
    producerId: `anthropic/${servedBy}`,
    operation: 'generate',
    content: text,
    executionEnvironment: 'remote',
    parameters: { max_tokens: body.max_tokens },
    systemPrompt: body.system ?? null, // hashed, never stored
    inputPrompt: JSON.stringify(body.messages), // hashed, never stored
    parentRecords: parents,
    modelsUsed: [servedBy],
    providerRefs: [{ provider: 'anthropic', request_id: response.id }],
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
  const apiKey = process.env.ANTHROPIC_API_KEY || '';
  if (!dryRun && !apiKey) {
    console.error('set ANTHROPIC_API_KEY, or use --dry-run');
    return 2;
  }
  const body = {
    model: process.env.ANTHROPIC_MODEL || DEFAULT_MODEL,
    max_tokens: 16000,
    system: 'Answer in one sentence.',
    messages: [{ role: 'user', content: 'What is the capital of France?' }],
  };
  const send = dryRun
    ? async () => CANNED_RESPONSE
    : (requestBody) => postMessages(requestBody, apiKey);
  const signer = new Signer(generateKeypair().privateKey, 'example-app'); // throwaway key
  const { text, record } = await messageWithProvenance(body, new CPLEmitter(), signer, send);
  return report(text, record, signer, [body.system, ...body.messages.map((m) => m.content)]);
}

process.exitCode = await main();
