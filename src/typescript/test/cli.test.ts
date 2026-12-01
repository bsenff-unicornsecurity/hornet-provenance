/**
 * Tests for the hornet-cpl CLI (src/cli.ts): main() with injected streams, in
 * a temporary directory holding the CPL.md 3.8 Examples A and B, the PEL.md
 * 5.1 key file and the RFC 8032 TEST 1 private key.
 */

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { HELP, main } from '../src/cli';
import * as pel from '../src/pel';
import { loadKeyFile } from '../src/trust';

const SPECS = path.join(__dirname, '..', '..', '..', 'docs', 'specs');
const FENCE = String.fromCharCode(96).repeat(3);

function jsonBlocks(file: string, from: string, to: string): string[] {
  const text = fs.readFileSync(path.join(SPECS, file), 'utf8');
  return text
    .split(from)[1]
    .split(to)[0]
    .split(FENCE + 'json\n')
    .slice(1)
    .map((part) => part.split(FENCE)[0]);
}

const [A_TEXT, B_TEXT] = jsonBlocks('CPL.md', '### 3.8', '### 3.9');
const A = JSON.parse(A_TEXT);
const B = JSON.parse(B_TEXT);
const KEY_FILE = jsonBlocks('PEL.md', '### 5.1', '### 5.2')[0];
const CONTENT_A = 'Release 0.2 binds every input by hash.';
const CONTENT_B = 'Release 0.2 binds every input by hash. No search results were found.';
const SEED = Buffer.from(
  '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
  'hex',
).toString('base64url');

let dir = '';
const at = (name: string): string => path.join(dir, name);
const line = (value: unknown): string => pel.canonicalize(value).toString('utf8') + '\n';

interface Result {
  out: string;
  err: string;
  code: number;
}

function run(argv: string[], stdin = ''): Result {
  let out = Buffer.alloc(0);
  let err = Buffer.alloc(0);
  const code = main(argv, {
    readStdin: () => Buffer.from(stdin, 'utf8'),
    stdout: (data) => {
      out = Buffer.concat([out, data]);
    },
    stderr: (data) => {
      err = Buffer.concat([err, data]);
    },
  });
  return { out: out.toString('utf8'), err: err.toString('utf8').split('\n')[0], code };
}

const fail = (message: string): Result => ({
  out: '',
  err: 'hornet-cpl: error: ' + message,
  code: 2,
});

function unsignedA(): any {
  const record = JSON.parse(A_TEXT);
  delete record.integrity.signature;
  return record;
}

function specA(): any {
  return {
    record_id: A.record_id,
    timestamp_utc: A.timestamp_utc,
    origin: A.origin,
    context: A.context,
    input_refs: [
      { ref_type: 'user_input', ref_id: 'request:abc123', content: 'Summarize the release notes.' },
    ],
    transformation: { operation: 'generate', parameters: { temperature: 0.7, max_tokens: 256 } },
    content_file: at('a.txt'),
  };
}

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hcpl-cli-'));
  fs.writeFileSync(at('A.json'), A_TEXT);
  fs.writeFileSync(at('B.json'), B_TEXT);
  fs.writeFileSync(at('keys.json'), KEY_FILE);
  fs.writeFileSync(at('a.txt'), CONTENT_A);
  fs.writeFileSync(at('b.txt'), CONTENT_B);
  fs.writeFileSync(at('test1.key'), SEED + '\n', { mode: 0o600 });
  fs.chmodSync(at('test1.key'), 0o600);
  fs.writeFileSync(at('specA.json'), JSON.stringify(specA()));
});

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('usage', () => {
  it('prints the help text', () => {
    expect(run(['--help'])).toEqual({ out: HELP, err: '', code: 0 });
    expect(run(['verify', at('A.json'), '-h'])).toEqual({ out: HELP, err: '', code: 0 });
  });

  it('prints the version', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8')) as {
      version: string;
    };
    const out = `hornet-cpl ${pkg.version} (cpl 0.2)\n`;
    expect(run(['--version'])).toEqual({ out, err: '', code: 0 });
    expect(run(['version'])).toEqual({ out, err: '', code: 0 });
    expect(run(['--version', 'x'])).toEqual(fail('unexpected argument x'));
    expect(run(['verify', at('A.json'), '--version'])).toEqual(fail('unknown option --version'));
  });

  it('reports usage errors with exit status 2', () => {
    expect(run([])).toEqual(fail('missing command'));
    expect(run(['sign'])).toEqual(fail('unknown command sign'));
    expect(run(['hash', 'foo'])).toEqual(fail('unknown hash kind foo'));
    expect(run(['verify', 'x', '--json', '--json'])).toEqual(fail('option --json given twice'));
    expect(run(['verify', 'x', '--keys'])).toEqual(fail('option --keys requires a value'));
    expect(run(['verify', '-', '--content', '-'])).toEqual(fail('stdin (-) used more than once'));
    expect(run(['emit', '--spec', 'x', '--sign-key', 'k'])).toEqual(
      fail('option --sign-key requires --signer-id'),
    );
    expect(run(['keygen', '--out-private', 'x'])).toEqual(fail('missing option --out-key-file'));
  });
});

describe('hash', () => {
  it('hashes files and stdin', () => {
    expect(run(['hash', 'content', at('a.txt')]).out).toBe(A.integrity.content_hash + '\n');
    expect(run(['hash', 'content'], CONTENT_A).out).toBe(A.integrity.content_hash + '\n');
    expect(run(['hash', 'record', at('B.json')]).out).toBe(B.integrity.record_hash + '\n');
    expect(run(['hash', 'parameters', '-'], '{"temperature":0.7,"max_tokens":256}').out).toBe(
      A.transformation.parameters_hash + '\n',
    );
    expect(run(['hash', 'prompt'], 'Summarize the release notes.').out).toBe(
      A.input_refs[0].hash + '\n',
    );
  });

  it('reports bad input', () => {
    expect(run(['hash', 'parameters'], '{"a":1,"a":2}')).toEqual(
      fail('invalid JSON: duplicate_key'),
    );
    expect(run(['hash', 'record'], '[]')).toEqual(fail('not a JSON object'));
    expect(run(['hash', 'record', 'missing.json'])).toEqual(fail('cannot read missing.json'));
  });
});

describe('verify', () => {
  it('verifies Examples A and B with the PEL key file', () => {
    for (const [name, record] of [
      ['A.json', A],
      ['B.json', B],
    ]) {
      const report = {
        valid: true,
        error_code: null,
        error_path: null,
        record_hash: record.integrity.record_hash,
        signed: true,
        key_id: record.integrity.signature.key_id,
        warnings: [],
      };
      const human = Object.entries(report)
        .map(([k, v]) => `${k}: ${pel.canonicalize(v).toString('utf8')}\n`)
        .join('');
      expect(run(['verify', at(name), '--keys', at('keys.json')])).toEqual({
        out: human,
        err: '',
        code: 0,
      });
      expect(run(['verify', at(name), '--keys', at('keys.json'), '--json']).out).toBe(line(report));
    }
  });

  it('exits 1 on failed verification and 2 on a bad key file', () => {
    const r = run(['verify', at('A.json'), '--json']);
    expect([JSON.parse(r.out).error_code, r.code]).toEqual(['unknown_key', 1]);
    const c = run(['verify', at('A.json'), '--keys', at('keys.json'), '--content', at('b.txt')]);
    expect(c.out).toContain('error_code: "content_hash_mismatch"');
    expect(c.code).toBe(1);
    const k = run(['verify', at('A.json'), '--keys', at('A.json'), '--json']);
    expect(JSON.parse(k.out).error_code).toBe('invalid_key_file');
    expect([k.err, k.code]).toEqual([`hornet-cpl: error: invalid key file ${at('A.json')}`, 2]);
    const u = run(['verify', '-', '--require-signature', '--json'], line(unsignedA()));
    expect([JSON.parse(u.out).error_code, u.code]).toEqual(['signature_missing', 1]);
  });
});

describe('emit', () => {
  it('reproduces Examples A and B', () => {
    const sign = ['--sign-key', at('test1.key'), '--signer-id', 'example-signer'];
    expect(
      run(['emit', '--spec', at('specA.json'), ...sign, '--signed-at', '2026-01-19T10:30:00.250Z']),
    ).toEqual({ out: line(A), err: '', code: 0 });
    const spec = {
      record_id: B.record_id,
      timestamp_utc: B.timestamp_utc,
      origin: B.origin,
      context: B.context,
      extensions: B.extensions,
      input_refs: [
        { record_file: at('A.json') },
        { ref_type: 'tool_result', ref_id: 'search:query123', content: '{"results":[]}' },
      ],
      transformation: { operation: 'compose', description: B.transformation.description },
      content: CONTENT_B,
    };
    fs.writeFileSync(at('specB.json'), JSON.stringify(spec));
    expect(
      run(['emit', '--spec', at('specB.json'), ...sign, '--signed-at', '2026-01-20T09:00:00.000Z']),
    ).toEqual({ out: line(B), err: '', code: 0 });
    expect(run(['emit', '--spec', '-'], JSON.stringify(specA()))).toEqual({
      out: line(unsignedA()),
      err: '',
      code: 0,
    });
  });

  it('rejects bad specs', () => {
    const cases: [unknown, string][] = [
      [[1], 'invalid spec: not an object'],
      [{ ...specA(), cpl_version: '0.2' }, 'invalid spec: unknown member'],
      [{ ...specA(), content: 'x' }, 'invalid spec: content'],
      [{ ...specA(), input_refs: {} }, 'invalid spec: input_refs'],
      [{ ...specA(), extensions: {} }, 'invalid record: invalid_field "/extensions"'],
      [{ ...specA(), origin: undefined }, 'invalid record: missing_field "/origin"'],
    ];
    for (const [spec, message] of cases) {
      expect(run(['emit', '--spec', '-'], JSON.stringify(spec))).toEqual(fail(message));
    }
  });

  it('hashes prompts and never prints them', () => {
    fs.writeFileSync(at('hk'), Buffer.alloc(32, 7));
    const spec = { ...specA(), system_prompt: 'secret system prompt' };
    spec.transformation = { ...spec.transformation, hash_key_id: 'k1' };
    const r = run(['emit', '--spec', '-', '--hmac-key-file', at('hk')], JSON.stringify(spec));
    expect(r.code).toBe(0);
    expect(r.out).not.toContain('secret');
    const record = JSON.parse(r.out);
    expect(record.transformation.hash_alg).toBe('hmac-sha256');
    expect(record.transformation.system_prompt_hash).toBe(
      pel.promptHash('secret system prompt', Buffer.alloc(32, 7)),
    );
    expect(run(['verify', '-'], r.out).code).toBe(0);
  });
});

describe('keygen', () => {
  it('writes a private key and a PEL 5.1 key file that round-trip', () => {
    const r = run(['keygen', '--out-private', at('k.key'), '--out-key-file', at('k.json')]);
    expect(r.code).toBe(0);
    if (process.platform !== 'win32') {
      expect(fs.statSync(at('k.key')).mode & 0o777).toBe(0o600);
    }
    const text = fs.readFileSync(at('k.json'), 'utf8');
    const entry = JSON.parse(text)[0];
    expect(text).toBe(line([entry]));
    expect(loadKeyFile(text).get(entry.key_id)).toBeTruthy();
    expect(r.out).toBe(
      `key_id: "${entry.key_id}"\nprivate_key_file: ${JSON.stringify(at('k.key'))}\n` +
        `key_file: ${JSON.stringify(at('k.json'))}\n`,
    );
    const signed = run([
      'emit',
      '--spec',
      at('specA.json'),
      '--sign-key',
      at('k.key'),
      '--signer-id',
      'me',
    ]);
    expect(signed.code).toBe(0);
    const v = run(['verify', '-', '--keys', at('k.json'), '--require-signature'], signed.out);
    expect([v.code, v.out.includes('signed: true')]).toEqual([0, true]);
    expect(run(['keygen', '--out-private', at('k.key'), '--out-key-file', at('k2.json')])).toEqual(
      fail(`${at('k.key')} already exists`),
    );
  });
});

describe('bundle and verify-chain', () => {
  const BUNDLE_TEXT = jsonBlocks('CPL.md', '### 5.1', '### 5.2')[0];
  const REPORT = JSON.parse(jsonBlocks('CPL.md', '### 4.6', '### 4.7')[0]);
  const summary = (r: any): string =>
    ['valid', 'error_code', 'error_path', 'records', 'retroactive_records', 'artifact_checked']
      .concat(['limits'])
      .map((m) => `${m}: ${line(m === 'records' ? r.records.length : r[m])}`)
      .join('');

  it('verifies the CPL 5.1 example bundle with the PEL key file and the artifact', () => {
    fs.writeFileSync(at('bu.json'), BUNDLE_TEXT);
    const base = ['verify-chain', '--bundle', at('bu.json'), '--keys', at('keys.json')];
    expect(run([...base, '--json'])).toEqual({ out: line(REPORT), err: '', code: 0 });
    const checked = { ...REPORT, artifact_checked: true };
    expect(run([...base, '--artifact', at('b.txt')])).toEqual({
      out: summary(checked),
      err: '',
      code: 0,
    });
    const bad = run([...base, '--artifact', at('a.txt'), '--json']);
    expect([JSON.parse(bad.out).error_code, bad.code]).toEqual(['artifact_mismatch', 1]);
    const key = run(['verify-chain', '--bundle', '-', '--keys', at('A.json')], BUNDLE_TEXT);
    expect([key.err, key.code]).toEqual([`hornet-cpl: error: invalid key file ${at('A.json')}`, 2]);
  });

  it('rejects bad limits and a nesting depth above 256', () => {
    fs.writeFileSync(at('bu.json'), BUNDLE_TEXT);
    const base = ['verify-chain', '--bundle', at('bu.json'), '--keys', at('keys.json')];
    for (const value of ['0', '01', '-1', '1e3', '1234567890123456']) {
      expect(run([...base, '--max-records', value])).toEqual(
        fail('invalid value for --max-records'),
      );
    }
    expect(run([...base, '--max-nesting-depth', '257'])).toEqual(
      fail('--max-nesting-depth must not exceed 256'),
    );
    const low = run([...base, '--max-nesting-depth', '4', '--json']);
    expect([JSON.parse(low.out).error_code, low.code]).toEqual(['limit_exceeded', 1]);
    expect(run(['verify-chain', '--bundle', '-', '--keys', '-'])).toEqual(
      fail('stdin (-) used more than once'),
    );
  });

  it('verify-chain --accept-profile', () => {
    const vector = JSON.parse(
      fs.readFileSync(
        path.join(
          __dirname,
          '..',
          '..',
          '..',
          'test-vectors/v0.2/chain/positive/chain-valid-profile-chained-only-accepted.json',
        ),
        'utf8',
      ),
    );
    fs.writeFileSync(at('pb.json'), vector.bundle.utf8);
    fs.writeFileSync(at('pk.json'), vector.keys.utf8);
    const base = ['verify-chain', '--bundle', at('pb.json'), '--keys', at('pk.json'), '--json'];
    const refused = run(base);
    expect([JSON.parse(refused.out).error_code, refused.err, refused.code]).toEqual([
      'profile_not_accepted',
      '',
      1,
    ]);
    const accepted = run([...base, '--accept-profile', 'chained-only']);
    expect([JSON.parse(accepted.out), accepted.err, accepted.code]).toEqual([
      vector.expected,
      '',
      0,
    ]);
    expect(run([...base, '--accept-profile', 'unsigned'])).toEqual(
      fail('invalid value for --accept-profile'),
    );
  });

  it('key-id and --legacy-compat', () => {
    const pk = '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo';
    expect(run(['key-id', '--public-key', pk])).toEqual({
      out: 'key_id: "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk"\n',
      err: '',
      code: 0,
    });
    const legacy = run(['key-id', '--public-key', pk, '--legacy-compat']);
    expect(legacy.out.split('\n')[1]).toBe('legacy_key_id: "ed25519:If4x36FUomFia_hU"');
    expect(run(['key-id', '--public-key', 'AAAA'])).toEqual(fail('invalid value for --public-key'));
    expect(run(['key-id'])).toEqual(fail('missing option --public-key'));
  });

  it('version --build and verify-chain --build-info', () => {
    const v = run(['version', '--build']);
    const lines = v.out.split('\n');
    expect([lines[0].startsWith('hornet-cpl '), v.err, v.code]).toEqual([true, '', 0]);
    expect(lines[1]).toMatch(/^build: typescript ([0-9a-f]{40}|unknown)$/);
    expect(run(['--version', '--build']).out).toBe(v.out);
    expect(run(['version', '--json'])).toEqual(fail('unexpected argument --json'));
    fs.writeFileSync(at('bu.json'), BUNDLE_TEXT);
    const chain = run([
      'verify-chain',
      '--bundle',
      at('bu.json'),
      '--keys',
      at('keys.json'),
      '--build-info',
    ]);
    expect([chain.code, chain.err]).toEqual([0, lines[1].replace('build:', 'hornet-cpl: build:')]);
  });

  it('bundles the CPL example from a store and refuses to overwrite', () => {
    fs.mkdirSync(at('store'));
    fs.writeFileSync(at('store/a.json'), A_TEXT);
    fs.writeFileSync(at('store/b.json'), B_TEXT);
    const args = ['bundle', '--subject', at('B.json'), '--store', at('store')];
    const r = run([...args, '--name', 'release-notes.txt', '-o', at('r.provenance.json')]);
    expect(r.code).toBe(0);
    expect(r.out.split('\n')[3]).toBe('records: 2');
    expect(fs.readFileSync(at('r.provenance.json'), 'utf8')).toBe(line(JSON.parse(BUNDLE_TEXT)));
    expect(run([...args, '--out', at('r.provenance.json')])).toEqual(
      fail(`${at('r.provenance.json')} already exists`),
    );
    expect(run([...args, '-o', at('x.provenance.json'), '--keys', at('keys.json')]).code).toBe(0);
    const bundle = JSON.parse(fs.readFileSync(at('x.provenance.json'), 'utf8'));
    expect([bundle.subject.name, bundle.keys]).toEqual(['x', JSON.parse(KEY_FILE)]);
    fs.unlinkSync(at('store/a.json'));
    expect(run([...args, '-o', at('m.json')])).toEqual(
      fail(`cannot collect: missing_ancestor "${A.record_id}"`),
    );
  });

  it('keygen, emit, bundle and verify-chain round trip', () => {
    expect(run(['keygen', '--out-private', at('k.key'), '--out-key-file', at('k.json')]).code).toBe(
      0,
    );
    fs.mkdirSync(at('store'));
    const base = { origin: A.origin, transformation: { operation: 'generate' } };
    const specs = [
      { ...base, content: 'one' },
      { ...base, input_refs: [{ record_file: at('store/r1.json') }], content: 'two' },
      { ...base, input_refs: [{ record_file: at('store/r2.json') }], content_file: at('b.txt') },
    ];
    specs.forEach((spec, index) => {
      fs.writeFileSync(at(`s${index}.json`), JSON.stringify(spec));
      const r = run([
        'emit',
        '--spec',
        at(`s${index}.json`),
        '--sign-key',
        at('k.key'),
        '--signer-id',
        'me',
      ]);
      expect(r.code).toBe(0);
      fs.writeFileSync(at(`store/r${index + 1}.json`), r.out);
    });
    const made = run([
      'bundle',
      '--subject',
      at('store/r3.json'),
      '--store',
      at('store'),
      '-o',
      at('b.txt.provenance.json'),
    ]);
    expect(made.code).toBe(0);
    const verify = [
      'verify-chain',
      '--bundle',
      at('b.txt.provenance.json'),
      '--artifact',
      at('b.txt'),
    ];
    const ok = run([...verify, '--keys', at('k.json'), '--json']);
    const report = JSON.parse(ok.out);
    expect([report.valid, report.records.length, report.artifact_checked, ok.code]).toEqual([
      true,
      3,
      true,
      0,
    ]);
    const other = run([...verify, '--keys', at('keys.json')]);
    expect([other.out.split('\n')[1], other.code]).toEqual(['error_code: "unknown_key"', 1]);
  });
});
