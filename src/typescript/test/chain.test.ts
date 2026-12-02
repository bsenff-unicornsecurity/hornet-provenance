/**
 * Tests for chains and bundles (src/typescript/src/chain.ts): collect (CPL
 * 5.3), verifyBundle (CPL 5.4 and 4.5) and the CPL 4.6 report. Spec values
 * are read from docs/specs at run time.
 */

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  ChainReport,
  CollectError,
  DEFAULT_LIMITS,
  DirectoryRecordStore,
  MemoryRecordStore,
  collect,
  verifyBundle,
  verifyScopedBundle,
} from '../src/chain-node';
import * as pel from '../src/pel';
import { b64urlEncode, signRecord } from '../src/signing';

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
const BUNDLE_TEXT = jsonBlocks('CPL.md', '### 5.1', '### 5.2')[0];
const REPORT = JSON.parse(jsonBlocks('CPL.md', '### 4.6', '### 4.7')[0]);
const KEY_FILE = jsonBlocks('PEL.md', '### 5.1', '### 5.2')[0];
const KEYS = JSON.parse(KEY_FILE);
const ARTIFACT = Buffer.from(
  'Release 0.2 binds every input by hash. No search results were found.',
);
const SEED = b64urlEncode(
  Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex'),
);

const id = (n: number): string =>
  'cpl:' + n.toString(16).padStart(8, '0') + '-0000-4000-8000-000000000000';
const link = (p: any, hash?: string) => ({
  ref_type: 'cpl_record',
  ref_id: typeof p === 'string' ? p : p.record_id,
  hash: hash ?? p.integrity.record_hash,
});

function rec(n: number, refs: any[] = [], retro = false, sign = true): any {
  const r: any = {
    cpl_version: '0.2',
    record_id: id(n),
    timestamp_utc: '2026-01-19T10:30:00.000Z',
    origin: {
      producer_type: 'agent',
      producer_id: 'a',
      producer_version: '1',
      execution_environment: 'local',
    },
    input_refs: refs.map((x) => ('ref_type' in x ? x : link(x))),
    transformation: { operation: 'compose', parameters_hash: pel.EMPTY_HASH },
    integrity: { content_hash: pel.contentHash('c' + n) },
  };
  if (retro) {
    r.extensions = {
      'x-hcpl-retroactive': { source: 'git+board', recorded_at: '2026-01-20T09:00:00.000Z' },
    };
  }
  r.integrity.record_hash = pel.recordHash(r);
  return sign ? signRecord(r, SEED, 'example-signer', '2026-01-19T10:30:00.250Z') : r;
}

const bundle = (records: any[], extra: Record<string, unknown> = {}): any => ({
  bundle_version: '0.2',
  subject: { name: 'z.txt', content_hash: records[records.length - 1].integrity.content_hash },
  records,
  ...extra,
});

const codePath = (b: unknown, trust: unknown = KEY_FILE, options = {}): [unknown, unknown] => {
  const d = verifyBundle(b, trust, options).toDict();
  return [d.error_code, d.error_path];
};

const R = rec(1);
const X = rec(3, [R], true);
const Y = rec(2, [R]);
const Z = rec(4, [X, Y]);

describe('scoped verification', () => {
  const policy = { extension: 'x-example-receipt', field: 'tenant', expectedValue: 'tenant-a' };

  function scopedRecord(
    n: number,
    fields: Record<string, unknown>,
    parents: Record<string, unknown>[] = [],
    signed = true,
  ) {
    const record = rec(n, parents, false, false);
    record.extensions = {
      'x-example-receipt': fields,
      ...(signed ? {} : { 'x-hcpl-profile': { signing: 'chained-only' } }),
    };
    record.integrity.record_hash = pel.recordHash(record);
    return signed ? signRecord(record, SEED, 'example-signer', '2026-01-19T10:30:00.250Z') : record;
  }

  it('requires a uniform signed scope and preserves the CPL report', () => {
    const root = scopedRecord(11, { tenant: 'tenant-a' });
    const tip = scopedRecord(12, { tenant: 'tenant-a' }, [root]);
    const value = bundle([root, tip]);
    const standard = verifyBundle(value, KEY_FILE);

    const accepted = verifyScopedBundle(value, KEY_FILE, {
      scopePolicy: { ...policy, signerId: 'example-signer' },
    });
    expect(accepted.valid).toBe(true);
    expect(accepted.scopePolicy).toEqual({ valid: true, errorCode: null, errorPath: null });
    expect(accepted.chain.toDict()).toStrictEqual(standard.toDict());
    expect(standard.scopePolicy).toBeNull();
    expect(Object.isFrozen(accepted.scopePolicy)).toBe(true);

    const mixed = bundle([root, scopedRecord(13, { tenant: 'tenant-b' }, [root])]);
    const direct = verifyBundle(mixed, KEY_FILE, { scopePolicy: policy });
    expect(direct.valid).toBe(false);
    expect(direct.toDict().error_code).toBe('extension_mismatch');
    const rejected = verifyScopedBundle(mixed, KEY_FILE, { scopePolicy: policy });
    expect(rejected.valid).toBe(false);
    expect(rejected.chain.valid).toBe(true);
    expect(rejected.scopePolicy).toEqual({
      valid: false,
      errorCode: 'extension_mismatch',
      errorPath: '/records/1/extensions/x-example-receipt/tenant',
    });
    expect(rejected.chain.toDict()).toStrictEqual(verifyBundle(mixed, KEY_FILE).toDict());
  });

  it('returns separate unsigned, signer, and normative failures', () => {
    const unsigned = scopedRecord(14, { tenant: 'tenant-a' }, [], false);
    const chained = verifyScopedBundle(bundle([unsigned]), null, {
      acceptProfiles: ['chained-only'],
      scopePolicy: policy,
    });
    expect(chained.valid).toBe(false);
    expect(chained.chain.valid).toBe(true);
    expect(chained.scopePolicy).toEqual({
      valid: false,
      errorCode: 'unsigned_record',
      errorPath: '/records/0/integrity/signature',
    });

    const value = bundle([scopedRecord(15, { tenant: 'tenant-a' })]);
    const wrongSigner = verifyScopedBundle(value, KEY_FILE, {
      scopePolicy: { ...policy, signerId: 'other-signer' },
    });
    expect(wrongSigner.valid).toBe(false);
    expect(wrongSigner.scopePolicy).toEqual({
      valid: false,
      errorCode: 'signer_mismatch',
      errorPath: '/records/0/integrity/signature/signer_id',
    });

    const untrusted = verifyScopedBundle(value, null, { scopePolicy: policy });
    expect(untrusted.valid).toBe(false);
    expect(untrusted.scopePolicy).toBeNull();
    expect(untrusted.chain.errorCode).toBe('unknown_key');
  });

  it('rejects malformed and absent configuration', () => {
    const value = bundle([scopedRecord(16, { tenant: 'tenant-a' })]);
    for (const scopePolicy of [
      null,
      [],
      { ...policy, signerId: '' },
      { ...policy, expectedValue: 42 },
      { ...policy, field: '' },
      { ...policy, extension: 'invalid' },
      { ...policy, unexpected: true },
      Object.create(policy),
    ]) {
      expect(() => verifyBundle(value, KEY_FILE, { scopePolicy: scopePolicy as never })).toThrow(
        TypeError,
      );
    }
    expect(verifyScopedBundle(value, KEY_FILE, {} as never).valid).toBe(false);
  });

  it('requires an own field and escapes its JSON Pointer', () => {
    const extensionField = 'inheritedScopeForTest/~';
    const value = bundle([scopedRecord(17, {})]);
    Object.defineProperty(Object.prototype, extensionField, {
      value: 'tenant-a',
      configurable: true,
    });
    try {
      const verdict = verifyScopedBundle(value, KEY_FILE, {
        scopePolicy: { ...policy, field: extensionField },
      });
      expect(verdict.valid).toBe(false);
      expect(verdict.chain.valid).toBe(true);
      expect(verdict.scopePolicy?.errorPath).toBe(
        '/records/0/extensions/x-example-receipt/inheritedScopeForTest~1~0',
      );
    } finally {
      Reflect.deleteProperty(Object.prototype, extensionField);
    }
  });

  it('checks the originally verified snapshot against the captured expectation', () => {
    const parsed = bundle([scopedRecord(18, { tenant: 'tenant-a' })]);
    const scopePolicy = { ...policy, expectedValue: 'tenant-b' };
    const result = verifyScopedBundle(
      parsed,
      {
        resolve: (keyId: string): string | undefined => {
          parsed.records[0].extensions['x-example-receipt'].tenant = 'tenant-b';
          scopePolicy.expectedValue = 'tenant-a';
          return KEYS.find((key: { key_id: string }) => key.key_id === keyId)?.public_key;
        },
      },
      { scopePolicy },
    );
    expect(result.valid).toBe(false);
    expect(result.chain.valid).toBe(true);
    expect(result.scopePolicy?.errorCode).toBe('extension_mismatch');
  });
});

describe('the CPL 5.1 example bundle', () => {
  it('verifies to the CPL 4.6 example report, from bytes and from a value', () => {
    expect(verifyBundle(Buffer.from(BUNDLE_TEXT), KEY_FILE).toDict()).toStrictEqual(REPORT);
    expect(verifyBundle(JSON.parse(BUNDLE_TEXT), KEY_FILE).toDict()).toStrictEqual(REPORT);
    expect(Object.keys(verifyBundle(BUNDLE_TEXT, KEY_FILE).toDict())).toEqual([
      'valid',
      'error_code',
      'error_path',
      'records',
      'retroactive_records',
      'artifact_checked',
      'limits',
    ]);
  });

  it('reports unchecked external inputs only when opted in and keeps the CPL report exact', () => {
    const standard = verifyBundle(BUNDLE_TEXT, KEY_FILE, { artifact: ARTIFACT });
    const report = verifyBundle(BUNDLE_TEXT, KEY_FILE, {
      artifact: ARTIFACT,
      includeUncheckedInputs: true,
    });
    expect(standard.uncheckedInputs).toBeNull();
    expect([report.valid, report.artifactChecked]).toEqual([true, true]);
    expect(report.uncheckedInputs).toEqual([
      {
        recordId: 'cpl:550e8400-e29b-41d4-a716-446655440000',
        inputIndex: 0,
        refType: 'user_input',
        refId: 'request:abc123',
      },
      {
        recordId: 'cpl:660e8400-e29b-41d4-a716-446655440001',
        inputIndex: 1,
        refType: 'tool_result',
        refId: 'search:query123',
      },
    ]);
    expect(report.toDict()).toStrictEqual(standard.toDict());

    const failure = verifyBundle(BUNDLE_TEXT, KEY_FILE, {
      artifact: Buffer.from('wrong bytes'),
      includeUncheckedInputs: true,
    });
    expect(failure.errorCode).toBe('artifact_mismatch');
    expect(failure.uncheckedInputs).toBeNull();
    expect(
      verifyBundle(bundle([R]), KEY_FILE, { includeUncheckedInputs: true }).uncheckedInputs,
    ).toEqual([]);
  });

  it('lists external inputs from the verified snapshot when a resolver mutates its input', () => {
    const document = {
      ref_type: 'document',
      ref_id: 'document:case',
      hash: pel.hashBytes(Buffer.from('case document')),
    };
    const parsed = bundle([rec(5, [document])]);
    const report = verifyBundle(
      parsed,
      {
        resolve: (keyId: string): string | undefined => {
          parsed.records[0].input_refs[0].ref_id = 'document:changed';
          return KEYS.find((key: { key_id: string }) => key.key_id === keyId)?.public_key;
        },
      },
      { includeUncheckedInputs: true },
    );
    expect(report.valid).toBe(true);
    expect(report.uncheckedInputs).toEqual([
      { recordId: id(5), inputIndex: 0, refType: 'document', refId: 'document:case' },
    ]);
  });

  it('binds the artifact', () => {
    const ok = verifyBundle(BUNDLE_TEXT, KEY_FILE, { artifact: ARTIFACT });
    expect([ok.valid, ok.artifactChecked]).toEqual([true, true]);
    const bad = verifyBundle(BUNDLE_TEXT, KEY_FILE, {
      artifact: Buffer.concat([ARTIFACT, Buffer.from('\n')]),
    });
    expect([bad.errorCode, bad.errorPath, bad.artifactChecked, bad.records.length]).toEqual([
      'artifact_mismatch',
      '/subject/content_hash',
      true,
      2,
    ]);
  });

  it('throws TypeError for a non-Uint8Array artifact', () => {
    // A string (or any non-bytes) artifact is a caller error, never treated
    // as absent: TypeError before any other step (even before the limits
    // and the key file are read), as Python's verify_bundle raises it.
    for (const artifact of [ARTIFACT.toString('utf8'), 5, [1, 2], { a: 1 }, false, 0]) {
      expect(() =>
        verifyBundle(BUNDLE_TEXT, KEY_FILE, { artifact: artifact as unknown as Uint8Array }),
      ).toThrow(TypeError);
      expect(() =>
        verifyBundle('not json', 42, {
          artifact: artifact as unknown as Uint8Array,
          limits: { nope: 1 } as never,
        }),
      ).toThrow(TypeError);
    }
    // A Buffer and a plain Uint8Array are bytes; null and undefined skip the step.
    for (const artifact of [ARTIFACT, new Uint8Array(ARTIFACT)]) {
      expect(verifyBundle(BUNDLE_TEXT, KEY_FILE, { artifact }).artifactChecked).toBe(true);
    }
    for (const artifact of [null, undefined]) {
      const report = verifyBundle(BUNDLE_TEXT, KEY_FILE, { artifact });
      expect([report.valid, report.artifactChecked]).toEqual([true, false]);
    }
  });

  it('is not affected by a resolver that mutates a parsed bundle', () => {
    // A parsed bundle is copied first: the report is computed from the
    // bundle as it was when verification started, and nothing carries over
    // to the next call.
    const keys = new Map<string, string>(
      KEYS.map((k: { key_id: string; public_key: string }) => [k.key_id, k.public_key]),
    );
    const plain = verifyBundle(JSON.parse(BUNDLE_TEXT), {
      resolve: (keyId: string) => keys.get(keyId),
    }).toDict();
    expect(plain.valid).toBe(true);
    const bundle = JSON.parse(BUNDLE_TEXT);
    let calls = 0;
    const resolver = {
      resolve: (keyId: string): string | undefined => {
        calls += 1;
        for (const r of bundle.records) {
          r.transformation.description = 'changed';
          r.integrity.signature.value = 'x';
        }
        bundle.records.reverse();
        bundle.subject.content_hash = 'sha256:' + '0'.repeat(64);
        return keys.get(keyId);
      },
    };
    expect(verifyBundle(bundle, resolver).toDict()).toEqual(plain);
    expect(calls).toBe(bundle.records.length);
    const after = verifyBundle(bundle, KEY_FILE).toDict();
    expect(after).toEqual(verifyBundle(JSON.stringify(bundle), KEY_FILE).toDict());
    expect(after.valid).toBe(false);
  });

  it('is produced by collect from both stores', () => {
    const a = JSON.parse(A_TEXT);
    const b = JSON.parse(B_TEXT);
    const expected = JSON.parse(BUNDLE_TEXT);
    const ms = new MemoryRecordStore([b, a]);
    expect(collect(b, ms, 'release-notes.txt')).toStrictEqual(expected);
    expect(collect(b.record_id, ms, 'release-notes.txt')).toStrictEqual(expected);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hcpl-chain-'));
    try {
      const ds = new DirectoryRecordStore(path.join(dir, 'records'));
      ds.put(a);
      ds.put(b);
      const file = path.join(dir, 'records', a.record_id.replace(/:/g, '_') + '.json');
      expect(fs.readFileSync(file)).toEqual(pel.canonicalize(a));
      expect(collect(b, ds, 'release-notes.txt')).toStrictEqual(expected);
      expect(ds.get('cpl:missing')).toBe(null);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('collect', () => {
  it('orders a diamond by Kahn with record_id ties', () => {
    const b = collect(Z, new MemoryRecordStore([Z, X, R, Y]), 'z.txt');
    expect(b).toStrictEqual(bundle([R, Y, X, Z]));
    const d = verifyBundle(b, KEY_FILE);
    expect([d.valid, d.retroactiveRecords]).toEqual([true, [X.record_id]]);
    expect(d.records.map((e) => e.retroactive)).toEqual([false, false, true, false]);
  });

  it('reports missing ancestors and cycles', () => {
    const err = (f: () => unknown): unknown => {
      try {
        f();
      } catch (e) {
        return e instanceof CollectError ? [e.code, e.recordId] : e;
      }
      return null;
    };
    expect(err(() => collect(Z, new MemoryRecordStore([Z, X, Y]), 'n'))).toEqual([
      'missing_ancestor',
      R.record_id,
    ]);
    const c1 = { record_id: 'cpl:b', input_refs: [link('cpl:a', pel.EMPTY_HASH)], integrity: {} };
    const c2 = { record_id: 'cpl:a', input_refs: [link('cpl:b', pel.EMPTY_HASH)], integrity: {} };
    expect(err(() => collect(c1, new MemoryRecordStore([c1, c2]), 'n'))).toEqual([
      'cycle_detected',
      'cpl:a',
    ]);
    expect(() => collect(Z, new MemoryRecordStore([]), '')).toThrow(RangeError);
  });
});

describe('verifyBundle negatives (CPL 5.4 then 4.5, first failure wins)', () => {
  const U = JSON.parse(JSON.stringify(Y));
  delete U.integrity.signature;
  const T2 = { ...X, timestamp_utc: '2026-01-19T10:30:00.001Z' };
  const C1 = rec(7, [link(id(8), 'sha256:' + '1'.repeat(64))]);
  const C2 = rec(8, [link(C1.record_id, 'sha256:' + '2'.repeat(64))]);
  const ZH = rec(4, [link(X, 'sha256:' + '0'.repeat(64)), Y]);
  const cases: [unknown, [unknown, unknown], unknown?][] = [
    [bundle([R, Y, X, Z]), [null, null]],
    [bundle([R, U, X, Z]), ['signature_missing', '/records/1/integrity/signature']],
    [bundle([R, Y, T2, Z]), ['record_hash_mismatch', '/records/2/integrity/record_hash']],
    [bundle([X, Y, Y, X, Z]), ['duplicate_record_id', '/records/2/record_id']],
    [bundle([R, X, Z]), ['missing_ancestor', '/records/2/input_refs/1/ref_id']],
    [bundle([C1, C2]), ['cycle_detected', '/records']],
    [bundle([R, Y, X, ZH]), ['input_hash_mismatch', '/records/3/input_refs/0/hash']],
    [bundle([R, Z, Y, X]), ['not_topological', '/records/1']],
    [bundle([rec(5), R, Y, X, Z]), ['orphan_record', '/records/0']],
    [
      bundle([R, Y, X, Z], { subject: { name: 'z', content_hash: pel.contentHash('c3') } }),
      ['subject_mismatch', '/subject/content_hash'],
    ],
    [
      bundle([R, Y, X, Z], { bundle_version: '0.1' }),
      ['unsupported_bundle_version', '/bundle_version'],
    ],
    [[], ['invalid_bundle', '']],
    [bundle([R], { zz: 1, subject: null }), ['invalid_bundle', '/subject']],
    [bundle([R], { keys: [KEYS[0], KEYS[0]] }), ['invalid_bundle', '/keys/1']],
    [bundle([R]), ['invalid_key_file', null], '{'],
    [bundle([R]), ['unknown_key', '/records/0/integrity/signature/key_id'], null],
  ];
  it.each(cases.map((c, i) => [i, c[0], c[1], c.length > 2 ? c[2] : KEY_FILE]))(
    'case %i',
    (_i, b, expected, trust) => {
      expect(codePath(b, trust)).toEqual(expected);
      expect(codePath(JSON.stringify(b), trust)).toEqual(expected);
    },
  );

  it('applies the CPL 4.4 limits', () => {
    const db = bundle([R, Y, X, Z]);
    expect(codePath(db, KEY_FILE, { limits: { max_records: 3 } })).toEqual([
      'limit_exceeded',
      '/records',
    ]);
    expect(codePath(db, KEY_FILE, { limits: { max_input_refs: 1 } })).toEqual([
      'limit_exceeded',
      '/records/3/input_refs',
    ]);
    const text = Buffer.from(JSON.stringify(db));
    expect(codePath(text, KEY_FILE, { limits: { max_bundle_bytes: text.length - 1 } })).toEqual([
      'limit_exceeded',
      '',
    ]);
    expect(codePath(BUNDLE_TEXT, KEY_FILE, { limits: { max_nesting_depth: 4 } })).toEqual([
      'limit_exceeded',
      '',
    ]);
    const r = verifyBundle(db, KEY_FILE, { limits: { max_records: 3 } });
    expect([r.records.length, r.limits.max_records, r.limits.max_input_refs]).toEqual([
      0,
      3,
      DEFAULT_LIMITS.max_input_refs,
    ]);
    expect(() => verifyBundle(db, KEY_FILE, { limits: { max_records: 0 } })).toThrow(RangeError);
    expect(() => verifyBundle(db, KEY_FILE, { limits: { nope: 1 } as any })).toThrow(RangeError);
  });

  it('never throws on data', () => {
    const hostile = new Proxy(
      {},
      {
        ownKeys() {
          throw new Error('boom');
        },
      },
    );
    for (const b of [hostile, undefined, 5n, Symbol('s'), '[', Buffer.from([0xff])]) {
      const r = verifyBundle(b, KEY_FILE);
      expect(r).toBeInstanceOf(ChainReport);
      expect(r.valid).toBe(false);
    }
  });

  it('verifies a chain of 3000 records iteratively', () => {
    const records: any[] = [];
    let prev: any = null;
    for (let i = 0; i < 3000; i++) {
      prev = rec(100000 + i, prev === null ? [] : [prev], false, false);
      records.push(prev);
    }
    const b = collect(prev, new MemoryRecordStore(records), 'long.txt');
    expect((b.records as any[]).length).toBe(3000);
    expect(codePath(b, KEY_FILE)).toEqual(['signature_missing', '/records/0/integrity/signature']);
  });
});
