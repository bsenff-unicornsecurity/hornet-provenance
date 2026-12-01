/**
 * The Node.js port of the OpenTelemetry GenAI to CPL example
 * (examples/otel/otel_to_cpl.mjs, card HCPL-05-7d). The example is run in a
 * temporary project that resolves `hornet-cpl` to this package's build, with
 * the global `fetch` preloaded to throw, so the run is proven to be offline.
 * With a fixed seed and conversion time the run is deterministic, so the
 * bundle and keys bytes are compared run to run.
 */

import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { verifyBundle } from '../src/chain';

const PKG_DIR = path.join(__dirname, '..');
const OTEL_DIR = path.join(PKG_DIR, '..', '..', 'examples', 'otel');
const MJS = 'otel_to_cpl.mjs';
const TRACE = 'trace.json';
const SEED = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const NOW = '2026-09-23T12:00:00.000Z';
const ROOT_ID = 'a1b2c3d4e5f60001';
const CONTENT_KEYS = [
  'gen_ai.input.messages',
  'gen_ai.output.messages',
  'gen_ai.system_instructions',
  'gen_ai.tool.call.arguments',
  'gen_ai.tool.call.result',
];
const NOLEAK = ['A-1001', 'DHL', 'support agent', 'order_id'];

beforeAll(() => {
  if (!fs.existsSync(path.join(PKG_DIR, 'dist', 'index.js'))) {
    throw new Error('dist/index.js is missing: run `npm run build` before `npm test`');
  }
});

/**
 * Create a temporary project with a copy of the .mjs and `trace.json`, a
 * `node_modules/hornet-cpl` link to this package's root, and a `no-fetch.cjs`
 * preload that throws when the global `fetch` is used.
 */
function project(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hcpl-otel-'));
  fs.copyFileSync(path.join(OTEL_DIR, MJS), path.join(dir, MJS));
  fs.copyFileSync(path.join(OTEL_DIR, TRACE), path.join(dir, TRACE));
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

/**
 * Run `node --require ./no-fetch.cjs otel_to_cpl.mjs [...args]` in a fresh
 * project; read every file of `<dir>/out` into a Buffer map before removing
 * the dir.
 */
function run(args: string[]): {
  status: number;
  stdout: string;
  stderr: string;
  files: Map<string, Buffer>;
} {
  const dir = project();
  const outDir = path.join(dir, 'out');
  try {
    const env: NodeJS.ProcessEnv = {};
    for (const [key, value] of Object.entries(process.env)) {
      if (!key.startsWith('OPENAI_') && !key.startsWith('ANTHROPIC_')) {
        env[key] = value;
      }
    }
    const result = spawnSync(process.execPath, ['--require', './no-fetch.cjs', MJS, ...args], {
      cwd: dir,
      env,
      encoding: 'utf8',
      timeout: 120_000,
    });
    const files = new Map<string, Buffer>();
    if (fs.existsSync(outDir)) {
      for (const name of fs.readdirSync(outDir).sort()) {
        files.set(name, fs.readFileSync(path.join(outDir, name)));
      }
    }
    return {
      status: result.status ?? -1,
      stdout: result.stdout ?? '',
      stderr: result.stderr ?? '',
      files,
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function seededArgs(): string[] {
  return [TRACE, '--out', 'out', '--seed', SEED, '--now', NOW];
}

function parseBundle(bytes: Buffer | undefined): any {
  if (bytes === undefined) {
    throw new Error('bundle file is missing');
  }
  return JSON.parse(bytes.toString('utf8')) as any;
}

describe('the otel_to_cpl.mjs example', () => {
  test('a seeded run converts the trace, verifies the chain and leaks nothing', () => {
    const { status, stdout, stderr, files } = run(seededArgs());
    expect(stderr).toBe('');
    expect(status).toBe(0);
    expect(stdout).toContain('records: 5 from 6 spans');
    expect(stdout).toContain(`chain ${ROOT_ID}: 5 records, verified: True (retroactive: 5)`);
    expect(stdout).toContain(
      `chain ${ROOT_ID} with one record tampered, verified: False (record_hash_mismatch)`,
    );
    expect(stdout).toContain('content attribute values in the records: 0');
    expect([...files.keys()].sort()).toEqual([`bundle-${ROOT_ID}.json`, 'keys.json']);
  });

  test('producer types, operations, inputs and the fixed record ids', () => {
    const { files } = run(seededArgs());
    const bundle: any = parseBundle(files.get(`bundle-${ROOT_ID}.json`));
    const bySpan = new Map<string, any>(
      (bundle.records as any[]).map((r: any) => [r.extensions['x-otel-span'].span_id, r]),
    );
    expect([...bySpan.keys()].sort()).toEqual([
      'a1b2c3d4e5f60001',
      'a1b2c3d4e5f60002',
      'a1b2c3d4e5f60004',
      'a1b2c3d4e5f60005',
      'a1b2c3d4e5f60006',
    ]);
    const expectOf: Record<string, [string, string, string, string]> = {
      a1b2c3d4e5f60001: ['agent', 'agent/order-assistant', 'compose', 'local'],
      a1b2c3d4e5f60002: ['external_llm', 'openai/gpt-4o', 'generate', 'remote'],
      a1b2c3d4e5f60004: ['tool', 'tool/lookup_order_status', 'retrieve', 'local'],
      a1b2c3d4e5f60005: ['external_llm', 'openai/gpt-4o', 'generate', 'remote'],
      a1b2c3d4e5f60006: ['local_llm', 'ollama/qwen3:8b', 'generate', 'local'],
    };
    for (const [spanId, [producerType, producerId, operation, env]] of Object.entries(expectOf)) {
      const r = bySpan.get(spanId);
      expect(r.origin.producer_type).toBe(producerType);
      expect(r.origin.producer_id).toBe(producerId);
      expect(r.transformation.operation).toBe(operation);
      expect(r.origin.execution_environment).toBe(env);
    }
    // The root takes the records of the spans it started as its inputs, in
    // start order; every other record has no inputs.
    const root: any = bySpan.get(ROOT_ID);
    const ids = ['a1b2c3d4e5f60002', 'a1b2c3d4e5f60004', 'a1b2c3d4e5f60005', 'a1b2c3d4e5f60006'];
    expect(root.input_refs).toEqual(
      ids.map((id) => {
        const child: any = bySpan.get(id);
        return {
          ref_type: 'cpl_record',
          ref_id: child.record_id,
          hash: child.integrity.record_hash,
        };
      }),
    );
    for (const spanId of ids) {
      expect((bySpan.get(spanId) as any).input_refs).toEqual([]);
    }
    // Every record carries the retroactive extension with the fixed time and
    // is signed at it.
    for (const r of bundle.records as any[]) {
      expect(r.extensions['x-hcpl-retroactive']).toEqual({
        source: 'otel:trace.json',
        recorded_at: NOW,
      });
      expect(r.integrity.signature.signed_at).toBe(NOW);
      expect(r.integrity.signature.key_id).toBeDefined();
    }
  });

  test('no content attribute value (or a trace marker) leaks into the bundle or stdout', () => {
    const { stdout, files } = run(seededArgs());
    const text = [...files.values()].map((b) => b.toString('utf8')).join('\n') + '\n' + stdout;
    const doc: any = JSON.parse(fs.readFileSync(path.join(OTEL_DIR, TRACE), 'utf8'));
    const strings = new Set<string>();
    for (const scope of doc.resourceSpans[0].scopeSpans) {
      for (const span of scope.spans) {
        for (const attribute of span.attributes ?? []) {
          if (
            CONTENT_KEYS.includes(attribute.key) &&
            typeof attribute.value?.stringValue === 'string'
          ) {
            strings.add(attribute.value.stringValue);
          }
        }
      }
    }
    for (const value of [...strings, ...NOLEAK]) {
      expect(text.includes(value)).toBe(false);
      expect(text.includes(JSON.stringify(value).slice(1, -1))).toBe(false);
    }
  });

  test('the bundle verifies and a tampered record fails with record_hash_mismatch', () => {
    const { files } = run(seededArgs());
    const bundleText = parseBundle(files.get(`bundle-${ROOT_ID}.json`));
    const keys = files.get('keys.json');
    const report = verifyBundle(JSON.stringify(bundleText), keys);
    expect(report.valid).toBe(true);
    expect(report.retroactiveRecords.length).toBe(5);
    const bundle: any = JSON.parse(JSON.stringify(bundleText));
    for (let i = 0; i < bundle.records.length; i += 1) {
      // structuredClone inside Jest yields objects from another realm, which
      // the SDK rejects as invalid_json; JSON round-tripping keeps them plain.
      const tampered: any = JSON.parse(JSON.stringify(bundle));
      tampered.records[i].origin.producer_id += '-tampered';
      const bad = verifyBundle(JSON.stringify(tampered), keys);
      expect(bad.valid).toBe(false);
      expect(bad.errorCode).toBe('record_hash_mismatch');
    }
  });

  test('a second seeded run is byte-identical; an unseeded run differs', () => {
    const a = run(seededArgs());
    const b = run(seededArgs());
    expect(b.stdout).toBe(a.stdout);
    for (const name of a.files.keys()) {
      expect(b.files.get(name)).toEqual(a.files.get(name));
    }
    const unseeded = run([TRACE, '--out', 'out']);
    expect(unseeded.status).toBe(0);
    expect(unseeded.files.get('keys.json')).not.toEqual(a.files.get('keys.json'));
  });

  test('a non-hex --seed exits 2 with the hint on stderr', () => {
    const { status, stderr } = run([TRACE, '--seed', 'not-hex']);
    expect(status).toBe(2);
    expect(stderr).toContain('--seed');
  });

  test('the .mjs is formatted with the package prettier settings', () => {
    const result = spawnSync(
      process.execPath,
      [
        path.join(PKG_DIR, 'node_modules', 'prettier', 'bin', 'prettier.cjs'),
        '--check',
        '--config',
        path.join(PKG_DIR, '.prettierrc'),
        path.join(OTEL_DIR, MJS),
      ],
      { encoding: 'utf8', timeout: 60_000 },
    );
    expect(result.status).toBe(0);
  });
});
