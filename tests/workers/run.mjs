import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { Miniflare } from 'miniflare';

const corpus = new URL('../../test-vectors/v0.2/', import.meta.url);
const manifest = JSON.parse(await readFile(new URL('MANIFEST.json', corpus), 'utf8'));
assert.equal(manifest.cpl_version, '0.2');
assert.ok(manifest.vectors.length > 0, 'The conformance corpus is empty');

const bundle = await build({
  entryPoints: [fileURLToPath(new URL('worker.mjs', import.meta.url))],
  bundle: true,
  write: false,
  metafile: true,
  format: 'esm',
  platform: 'node',
  target: 'es2022',
});
for (const output of Object.values(bundle.metafile.outputs)) {
  for (const dependency of output.imports) {
    assert.ok(!/^(?:node:)?(?:fs|path)(?:\/|$)/.test(dependency.path), dependency.path);
  }
}
const runtime = new Miniflare({
  workers: [
    {
      config: {
        name: 'hornet-conformance',
        compatibilityDate: '2026-11-01',
        compatibilityFlags: ['nodejs_compat'],
        manifest: {
          mainModule: 'worker.mjs',
          modules: {
            'worker.mjs': { type: 'esm', contents: bundle.outputFiles[0].text },
          },
        },
      },
    },
  ],
  cf: false,
  enableDevRegistry: false,
  telemetry: { enabled: false },
});

async function dispatch(path, body) {
  // This URL is delivered in-process to the local runtime.
  const response = await runtime.dispatchFetch('https://local.test' + path, {
    method: body ? 'POST' : 'GET',
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await response.text();
  assert.ok(response.ok, 'workerd returned ' + response.status + ': ' + text);
  return JSON.parse(text);
}

try {
  const batchSize = 32;
  const vectors = manifest.vectors;
  for (let start = 0; start < vectors.length; start += batchSize) {
    const batch = await Promise.all(
      vectors.slice(start, start + batchSize).map(async ({ id, kind, path, sha256 }) => {
        const raw = await readFile(new URL(path, corpus));
        assert.equal('sha256:' + createHash('sha256').update(raw).digest('hex'), sha256, id);
        const { expected, ...vector } = JSON.parse(raw.toString('utf8'));
        assert.equal(vector.id, id);
        return { kind, vector, expected };
      }),
    );
    const results = await dispatch(
      '/vectors',
      batch.map(({ kind, vector }) => ({ kind, vector })),
    );
    assert.equal(results.length, batch.length);
    batch.forEach(({ vector, expected }, index) => {
      assert.deepEqual(results[index], expected, vector.id);
    });
  }
  console.log('workerd conformance: ' + vectors.length + ' vectors passed');
  assert.deepEqual(await dispatch('/external-signing'), {
    valid: true,
    rejectedOtherTenant: true,
    uncheckedInputs: [['document', 'redacted-alert']],
    artifactChecked: true,
    signed: [true, true],
    changedArtifactError: 'artifact_mismatch',
  });
  console.log('workerd external signing: signed chain, external-input coverage, scope, and changed-artifact rejection passed');
} finally {
  await runtime.dispose();
}
