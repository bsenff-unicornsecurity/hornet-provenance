/**
 * The Node.js integration examples (examples/integrations/*.mjs, card
 * HCPL-05-7b). Each example is run in a temporary project that resolves
 * `hornet-cpl` to this package's build, with the global `fetch` preloaded to
 * throw, so the `--dry-run` mode is proven to run without any network.
 */

import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const PKG_DIR = path.join(__dirname, '..');
const EXAMPLES_DIR = path.join(PKG_DIR, '..', '..', 'examples', 'integrations');
const EXAMPLES = ['openai_compatible.mjs', 'anthropic_messages.mjs', 'tool_call.mjs'];

beforeAll(() => {
  if (!fs.existsSync(path.join(PKG_DIR, 'dist', 'index.js'))) {
    throw new Error('dist/index.js is missing: run `npm run build` before `npm test`');
  }
});

/**
 * Create a temporary project with a copy of `example`, a
 * `node_modules/hornet-cpl` link to this package's root (the directory
 * holding `package.json`), and a `no-fetch.cjs` preload that throws when the
 * global `fetch` is used.
 */
function project(example: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hcpl-integration-'));
  fs.copyFileSync(path.join(EXAMPLES_DIR, example), path.join(dir, example));
  fs.mkdirSync(path.join(dir, 'node_modules'));
  fs.symlinkSync(
    PKG_DIR,
    path.join(dir, 'node_modules', 'hornet-cpl'),
    process.platform === 'win32' ? 'junction' : 'dir',
  );
  fs.writeFileSync(
    path.join(dir, 'no-fetch.cjs'),
    "globalThis.fetch = () => { throw new Error('network used in a dry run'); };\n",
  );
  return dir;
}

/** Run `node --require ./no-fetch.cjs <example> [...args]` in a fresh project. */
function run(example: string, args: string[]): { status: number; stdout: string; stderr: string } {
  const dir = project(example);
  try {
    const env: NodeJS.ProcessEnv = {};
    for (const [key, value] of Object.entries(process.env)) {
      if (!key.startsWith('OPENAI_') && !key.startsWith('ANTHROPIC_')) {
        env[key] = value;
      }
    }
    const result = spawnSync(process.execPath, ['--require', './no-fetch.cjs', example, ...args], {
      cwd: dir,
      env,
      encoding: 'utf8',
      timeout: 60_000,
    });
    return {
      status: result.status ?? -1,
      stdout: result.stdout ?? '',
      stderr: result.stderr ?? '',
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe.each(EXAMPLES)('the %s example', (example) => {
  test('--dry-run runs offline, verifies its record and leaks no prompt', () => {
    const { status, stdout, stderr } = run(example, ['--dry-run']);
    expect(stderr).toBe('');
    expect(status).toBe(0);
    expect(stdout).toMatch(/verified: true/);
    expect(stdout).toMatch(/stored in the records?: 0\n/);
    expect(stdout).toMatch(/"signature": \{/);
    expect(stdout).toMatch(/"content_hash": "sha256:[0-9a-f]{64}"/);
  });

  test('without --dry-run and without the env vars it exits 2 with the hint', () => {
    const { status, stderr } = run(example, []);
    expect(status).toBe(2);
    expect(stderr).toMatch(/or use --dry-run/);
  });
});

test('the three examples are formatted with the package prettier settings', () => {
  const result = spawnSync(
    process.execPath,
    [
      path.join(PKG_DIR, 'node_modules', 'prettier', 'bin', 'prettier.cjs'),
      '--check',
      '--config',
      path.join(PKG_DIR, '.prettierrc'),
      ...EXAMPLES.map((example) => path.join(EXAMPLES_DIR, example)),
    ],
    { encoding: 'utf8', timeout: 60_000 },
  );
  expect(result.status).toBe(0);
});
