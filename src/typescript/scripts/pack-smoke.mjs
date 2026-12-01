// Packaging smoke test: pack the package, install the tarball into a fresh
// temporary project and load it the way a consumer would (require, ESM
// import, the package.json subpath and the `hornet-cpl` bin).
//
// Run after `npm run build`:  npm run test:pack

import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const pkgDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const work = mkdtempSync(join(tmpdir(), 'hornet-cpl-pack-'));

function run(cmd, args, cwd) {
  return execFileSync(cmd, args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });
}

const CJS_CHECK = `
const cpl = require('hornet-cpl');
const core = require('hornet-cpl/core');
if (core.CPLEmitter !== cpl.CPLEmitter || core.verifyBundle !== cpl.verifyBundle) {
  throw new Error('core and default entry points must share their implementations');
}
if (core.DirectoryRecordStore || core.loadPrivateKey || core.cli || core.buildInfo) {
  throw new Error('Node helpers leaked into the core entry point');
}
if (!cpl.DirectoryRecordStore || !cpl.loadPrivateKey || !cpl.cli || !cpl.buildInfo) {
  throw new Error('Node helpers missing from the default entry point');
}
const content = 'The capital of France is Paris.';
const record = new cpl.CPLEmitter().emit({
  producerType: 'local_llm',
  producerId: 'ollama:qwen3:30b',
  operation: 'generate',
  content,
  parameters: { temperature: 0.7 },
});
if (!record.verifyIntegrity(content)) throw new Error('integrity check failed');
const { privateKey, publicKey } = cpl.generateKeypair();
const signed = cpl.signRecord(record.toDict(), privateKey, 'example-signer');
const trust = cpl.loadKeyFile(
  JSON.stringify([{ key_id: cpl.keyIdFor(publicKey), algorithm: 'ed25519', public_key: publicKey }]),
);
if (!cpl.verifySignature(signed, trust).valid) throw new Error('signature check failed');
const version = require('hornet-cpl/package.json').version;
let deep = 'blocked';
try {
  require('hornet-cpl/dist/pel.js');
  deep = 'allowed';
} catch (err) {
  if (err.code !== 'ERR_PACKAGE_PATH_NOT_EXPORTED') throw err;
}
if (deep !== 'blocked') throw new Error('deep import should be blocked by exports');
console.log('require: ok (' + Object.keys(cpl).length + ' exports, version ' + version + ')');
`;

const ESM_CHECK = `
import cpl, { CPLEmitter, pel, verifySignature } from 'hornet-cpl';
import { CPLEmitter as CoreEmitter, verifyBundle as coreVerifyBundle } from 'hornet-cpl/core';
if (CoreEmitter !== CPLEmitter || typeof coreVerifyBundle !== 'function') {
  throw new Error('ESM core exports missing');
}
const record = new CPLEmitter().emit({
  producerType: 'tool',
  producerId: 'smoke',
  operation: 'generate',
  content: 'x',
});
if (!record.verifyIntegrity('x')) throw new Error('integrity check failed');
if (typeof pel.contentHash !== 'function' || typeof verifySignature !== 'function') {
  throw new Error('named exports missing');
}
if (cpl.CPLEmitter !== CPLEmitter) throw new Error('default export mismatch');
console.log('import: ok');
`;

try {
  const packed = JSON.parse(run(npm, ['pack', '--json', '--pack-destination', work], pkgDir));
  const tarball = join(work, packed[0].filename);
  console.log('packed: ' + packed[0].filename + ' (' + packed[0].files.length + ' files)');
  for (const file of packed[0].files) console.log('  ' + file.path);

  const app = join(work, 'app');
  mkdirSync(app);
  writeFileSync(join(app, 'package.json'), '{"name":"smoke-app","private":true}\n');
  run(npm, ['install', '--no-audit', '--no-fund', '--ignore-scripts', tarball], app);

  writeFileSync(join(app, 'check.cjs'), CJS_CHECK);
  writeFileSync(join(app, 'check.mjs'), ESM_CHECK);
  process.stdout.write(run(process.execPath, ['check.cjs'], app));
  process.stdout.write(run(process.execPath, ['check.mjs'], app));

  const bin = join(app, 'node_modules', '.bin', 'hornet-cpl');
  const help = run(process.execPath, [bin, '--help'], app);
  if (!/^usage: hornet-cpl/i.test(help)) throw new Error('bin --help output unexpected');
  console.log('bin: ok');
  console.log('pack smoke test passed');
} finally {
  rmSync(work, { recursive: true, force: true });
}
