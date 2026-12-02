import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { Miniflare } from 'miniflare';

const example = new URL('../../examples/verification-worker/', import.meta.url);
const config = JSON.parse(await readFile(new URL('wrangler.jsonc', example), 'utf8'));
const result = await build({
  entryPoints: [fileURLToPath(new URL('worker.mjs', example))],
  alias: { 'hornet-cpl/core': fileURLToPath(new URL('../../src/typescript/src/core.ts', import.meta.url)) },
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'es2022',
  write: false,
});
const runtime = new Miniflare({
  workers: [{
    config: {
      name: config.name,
      compatibilityDate: process.env.HORNET_TEST_COMPATIBILITY_DATE ?? config.compatibility_date,
      compatibilityFlags: config.compatibility_flags,
      manifest: {
        mainModule: 'worker.mjs',
        modules: { 'worker.mjs': { type: 'esm', contents: result.outputFiles[0].text } },
      },
    },
  }],
  cf: false,
  enableDevRegistry: false,
  telemetry: { enabled: false },
});

const request = (path, options) => runtime.dispatchFetch('https://local.test' + path, options);
async function json(path, options, status = 200) {
  const reply = await request(path, options);
  assert.equal(reply.status, status);
  assert.equal(reply.headers.get('cache-control'), 'no-store');
  return reply.json();
}
function post(body) {
  return {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  };
}

try {
  const home = await request('/');
  assert.equal(home.status, 200);
  assert.match(await home.text(), /HORNET Provenance verifier/);
  assert.equal((await json('/healthz')).publisher_enabled, false);
  assert.equal((await json('/v1/openapi.json')).paths['/v1/verify'].post.operationId, 'verify');
  assert.deepEqual(await json('/provenance/keys.json', {}, 503), { error: 'publisher_profile_unavailable' });
  const sample = await json('/v1/samples/accepted');
  const accepted = await json('/v1/verify', post(sample));
  assert.equal(accepted.valid, true);
  assert.equal(accepted.chain.artifact_checked, true);
  assert.equal(accepted.scope_policy.valid, true);
  assert.deepEqual(accepted.unchecked_inputs, []);
  assert.deepEqual(await json('/v1/demo/accepted'), accepted);
  const mixed = await json('/v1/demo/mixed');
  assert.equal(mixed.valid, false);
  assert.equal(mixed.chain.valid, true);
  assert.equal(mixed.chain.artifact_checked, true);
  assert.equal(mixed.scope_policy.errorCode, 'extension_mismatch');

  const changed = await json('/v1/verify', post({ ...sample, artifact_b64url: 'eA' }));
  assert.equal(changed.valid, false);
  assert.equal(changed.chain.error_code, 'artifact_mismatch');
  const other = JSON.parse(await readFile(new URL('../interop/scope_mixed.json', import.meta.url), 'utf8'));
  const untrusted = await json('/v1/verify', post({
    profile: 'demo', bundle_json: JSON.stringify({ ...other.bundle, keys: other.keys }),
    artifact_b64url: Buffer.from(other.artifact).toString('base64url'),
  }));
  assert.equal(untrusted.chain.error_code, 'unknown_key');
  assert.deepEqual(await json('/v1/verify', post({ ...sample, keys: [] }), 400), { error: 'invalid_envelope' });
  assert.deepEqual(await json('/v1/verify', post({ ...sample, profile: 'publisher' }), 503), { error: 'publisher_profile_unavailable' });
  assert.deepEqual(await json('/v1/verify', post({ profile: 'demo', bundle_json: sample.bundle_json }), 400), { error: 'invalid_envelope' });
  assert.deepEqual(await json('/v1/verify', post({ ...sample, artifact_b64url: 'Zh' }), 400), { error: 'invalid_artifact_encoding' });
  assert.deepEqual(await json('/v1/verify', post('{"profile":"demo","profile":"publisher"}'), 400), { error: 'invalid_json' });
  assert.deepEqual(await json('/v1/verify', post({ ...sample, artifact_b64url: 'A'.repeat(90_000) }), 413), { error: 'artifact_too_large' });
  const largeBundle = await json('/v1/verify', post({ ...sample, bundle_json: ' '.repeat(128 * 1024 + 1) }));
  assert.equal(largeBundle.chain.error_code, 'limit_exceeded');
  const stream = new ReadableStream({ start(controller) {
    controller.enqueue(new Uint8Array(200 * 1024));
    controller.enqueue(new Uint8Array(200 * 1024));
    controller.close();
  } });
  assert.deepEqual(await json('/v1/verify', { ...post(''), body: stream, duplex: 'half' }, 413), { error: 'request_too_large' });
  assert.deepEqual(await json('/v1/verify', { method: 'POST' }, 415), { error: 'json_required' });
  assert.deepEqual(await json('/v1/verify', {}, 405), { error: 'method_not_allowed' });
  assert.deepEqual(await json('/not-found', {}, 404), { error: 'not_found' });

  console.log('workerd verifier: samples, policy, exact bytes, pinned trust, input limits, and HTTP contract passed');
} finally {
  await runtime.dispose();
}
