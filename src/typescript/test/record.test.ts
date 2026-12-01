/**
 * Tests for the CPL v0.2 record model (src/typescript/src/record.ts).
 *
 * Reads the worked Examples A and B from docs/specs/CPL.md section 3.8 at
 * run time (like test/pel.test.ts) and checks byte-exact round-trips, deep
 * freezing and the exact integrity of the examples; then covers every
 * fromDict / fromJSON error code and path (CPL 6.3, PEL 2.5) and the
 * record accessors. Pure ASCII; non-ASCII test data is written with
 * \u escapes.
 */

import * as fs from 'fs';
import * as path from 'path';
import { contentHash, EMPTY_HASH, recordHash } from '../src/pel';
import { CPLRecordError, type Origin, type Transformation } from '../src/types';
import { CPLRecord } from '../src/record';
import { validateRecord } from '../src/validator';
import { createMinimalRecord, createSampleChain, createSampleRecord } from './fixtures';

/** The two spec examples of section 3.8, in order, as raw text. */
function specExamples(): string[] {
  const text = fs.readFileSync(
    path.join(__dirname, '..', '..', '..', 'docs', 'specs', 'CPL.md'),
    'utf8',
  );
  const section = text.split('### 3.8')[1].split('### 3.9')[0];
  const blocks: string[] = [];
  const re = /```json\n([\s\S]*?)```/g;
  for (const m of section.matchAll(re)) {
    blocks.push(m[1]);
  }
  return blocks;
}

/** A fresh minimal valid v0.2 record object (mutable, for mutation tests). */
function baseDict(): Record<string, unknown> {
  return {
    cpl_version: '0.2',
    record_id: 'cpl:550e8400-e29b-41d4-a716-446655440000',
    timestamp_utc: '2026-01-19T10:30:00.000Z',
    origin: {
      producer_type: 'local_llm',
      producer_id: 'ollama:qwen3:30b',
      producer_version: 'q4_k_m',
      execution_environment: 'local',
    },
    input_refs: [],
    transformation: {
      operation: 'generate',
      parameters_hash: EMPTY_HASH,
    },
    integrity: {
      content_hash: EMPTY_HASH,
      record_hash: EMPTY_HASH,
    },
  };
}

function expectError(fn: () => unknown, code: string, expectedPath: string): void {
  let caught: unknown;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(CPLRecordError);
  const err = caught as CPLRecordError;
  expect(err.code).toBe(code);
  expect(err.path).toBe(expectedPath);
}

describe('spec examples A and B (docs/specs/CPL.md 3.8, read at run time)', () => {
  const examples = specExamples();
  const a = CPLRecord.fromJSON(examples[0]);
  const b = CPLRecord.fromJSON(examples[1]);
  const aCanon = a.toCanonicalJson();
  const bCanon = b.toCanonicalJson();

  it('both examples parse and round-trip byte-exactly', () => {
    expect(CPLRecord.fromJSON(aCanon).toCanonicalJson()).toBe(aCanon);
    expect(CPLRecord.fromJSON(bCanon).toCanonicalJson()).toBe(bCanon);
    expect(aCanon).not.toContain('\n');
    expect(JSON.parse(aCanon)).toEqual(JSON.parse(examples[0]));
    expect(JSON.parse(bCanon)).toEqual(JSON.parse(examples[1]));
  });

  it('example A carries the spec fields', () => {
    expect(a.cpl_version).toBe('0.2');
    expect(a.record_id).toBe('cpl:550e8400-e29b-41d4-a716-446655440000');
    expect(a.timestamp_utc).toBe('2026-01-19T10:30:00.000Z');
    expect(a.origin.producer_type).toBe('local_llm');
    expect(a.origin.producer_id).toBe('ollama:qwen3:30b');
    expect(a.origin.producer_version).toBe('q4_k_m');
    expect(a.origin.execution_environment).toBe('local');
    expect(a.input_refs).toHaveLength(1);
    expect(a.input_refs[0].ref_type).toBe('user_input');
    expect(a.input_refs[0].ref_id).toBe('request:abc123');
    expect(a.transformation.operation).toBe('generate');
    expect(a.transformation.parameters).toEqual({ temperature: 0.7, max_tokens: 256 });
    expect(a.context?.models_used).toEqual(['qwen3:30b@q4_k_m']);
    expect(a.integrity.content_hash).toBe(
      'sha256:81257cfded38b375d5ed057ff0aacf47b2ff991751eae65b128d62cc6e381d55',
    );
    expect(a.integrity.record_hash).toBe(
      'sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b',
    );
    expect(a.integrity.signature?.signer_id).toBe('example-signer');
    expect(a.extensions).toBeUndefined();
  });

  it('example B chains to A and carries the retroactive extension', () => {
    expect(b.record_id).toBe('cpl:660e8400-e29b-41d4-a716-446655440001');
    expect(b.input_refs[0]).toEqual({
      ref_type: 'cpl_record',
      ref_id: a.record_id,
      hash: a.integrity.record_hash,
    });
    expect(b.input_refs[1].ref_type).toBe('tool_result');
    expect(b.transformation.operation).toBe('compose');
    expect(b.transformation.parameters_hash).toBe(EMPTY_HASH);
    expect(b.extensions).toEqual({
      'x-hcpl-retroactive': {
        source: 'git+board',
        recorded_at: '2026-01-20T09:00:00.000Z',
      },
    });
    expect(b.integrity.record_hash).toBe(
      'sha256:2cc6fcffb3e210324ecd972e31fa416c8c2ae8b98549cd43aaec2fcb83289832',
    );
  });

  it('the record hashes verify (PEL 3.4)', () => {
    expect(a.verifyRecordHash()).toBe(true);
    expect(b.verifyRecordHash()).toBe(true);
  });

  it('the content hashes verify against the spec contents (PEL 3.1)', () => {
    expect(a.verifyIntegrity('Release 0.2 binds every input by hash.')).toBe(true);
    expect(
      b.verifyIntegrity('Release 0.2 binds every input by hash. No search results were found.'),
    ).toBe(true);
    expect(a.verifyIntegrity('other content')).toBe(false);
  });

  it('the coordinates match the spec 3.7 example for A', () => {
    expect(a.getCoordinate()).toEqual([
      '0.2',
      'cpl:550e8400-e29b-41d4-a716-446655440000',
      'sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b',
    ]);
  });

  it('a tampered record fails verifyRecordHash', () => {
    const tampered = { ...a.toJSON(), record_id: 'cpl:660e8400-e29b-41d4-a716-446655440001' };
    expect(CPLRecord.fromDict(tampered).verifyRecordHash()).toBe(false);
  });
});

describe('deep freezing', () => {
  it('the instance and every nested object and array are frozen', () => {
    const record = createSampleRecord();
    expect(Object.isFrozen(record)).toBe(true);
    expect(Object.isFrozen(record.origin)).toBe(true);
    expect(Object.isFrozen(record.input_refs)).toBe(true);
    expect(Object.isFrozen(record.input_refs[0])).toBe(true);
    expect(Object.isFrozen(record.transformation)).toBe(true);
    expect(Object.isFrozen(record.transformation.parameters ?? {})).toBe(true);
    expect(Object.isFrozen(record.context?.provider_refs?.[0] ?? {})).toBe(true);
    expect(Object.isFrozen(record.integrity)).toBe(true);
    const signed = record.withSignature({
      algorithm: 'ed25519',
      key_id: 'k',
      signer_id: 's',
      signed_at: '2026-01-15T10:30:00.250Z',
      value: 'v',
    });
    expect(Object.isFrozen(signed.integrity.signature)).toBe(true);
  });

  it('mutations of the input data do not affect the record (deep copy)', () => {
    const data = baseDict();
    const origin = data.origin as Record<string, unknown>;
    const record = CPLRecord.fromDict(data);
    origin.producer_id = 'mutated';
    (data.input_refs as unknown[]).push({ ref_type: 'user_input', ref_id: 'x', hash: EMPTY_HASH });
    expect(record.origin.producer_id).toBe('ollama:qwen3:30b');
    expect(record.input_refs).toHaveLength(0);
  });

  it('mutations of the record throw in strict mode', () => {
    const record = createMinimalRecord();
    const change = (): void => {
      (record as { record_id: string }).record_id = 'cpl:00000000-0000-4000-8000-000000000000';
    };
    expect(change).toThrow(TypeError);
  });
});

describe('unknown members are kept (PEL 2.3)', () => {
  it('unknown members at every level survive the round-trip', () => {
    const data = baseDict();
    data.note = 'top-level unknown';
    (data.origin as Record<string, unknown>).custom = 1;
    (data.transformation as Record<string, unknown>).extra = [1, 'two'];
    (data.integrity as Record<string, unknown>).audited_by = 'qa';
    const record = CPLRecord.fromDict(data);
    expect(record.toCanonicalJson()).toBe(CPLRecord.fromDict(data).toCanonicalJson());
    const out = record.toDict();
    expect(out.note).toBe('top-level unknown');
    expect((out.origin as Record<string, unknown>).custom).toBe(1);
    expect((out.transformation as Record<string, unknown>).extra).toEqual([1, 'two']);
    expect((out.integrity as Record<string, unknown>).audited_by).toBe('qa');
  });

  it('the record hash covers unknown members', () => {
    const base = CPLRecord.fromJSON(specExamples()[0]);
    const data = base.toJSON();
    expect(recordHash(data)).toBe(base.integrity.record_hash);
    (data as Record<string, unknown>).note = 'x';
    expect(recordHash(data)).not.toBe(base.integrity.record_hash);
  });
});

describe('fromDict error codes and paths (CPL 6.3)', () => {
  it('invalid_field at "" when the top level is not an object', () => {
    expectError(() => CPLRecord.fromDict(null), 'invalid_field', '');
    expectError(() => CPLRecord.fromDict([1]), 'invalid_field', '');
    expectError(() => CPLRecord.fromDict('x'), 'invalid_field', '');
    expectError(() => CPLRecord.fromDict(42), 'invalid_field', '');
  });

  it('unsupported_version at /cpl_version', () => {
    const missing = baseDict();
    delete missing.cpl_version;
    expectError(() => CPLRecord.fromDict(missing), 'unsupported_version', '/cpl_version');
    expectError(
      () => CPLRecord.fromDict({ ...baseDict(), cpl_version: '0.1' }),
      'unsupported_version',
      '/cpl_version',
    );
    expectError(
      () => CPLRecord.fromDict({ ...baseDict(), cpl_version: 0.2 }),
      'unsupported_version',
      '/cpl_version',
    );
  });

  it('missing_field for every required member', () => {
    for (const key of [
      'record_id',
      'timestamp_utc',
      'origin',
      'input_refs',
      'transformation',
      'integrity',
    ]) {
      const data = baseDict();
      delete data[key];
      expectError(() => CPLRecord.fromDict(data), 'missing_field', `/${key}`);
    }
  });

  it('invalid_field at /record_id', () => {
    expectError(
      () => CPLRecord.fromDict({ ...baseDict(), record_id: 7 }),
      'invalid_field',
      '/record_id',
    );
    expectError(
      () => CPLRecord.fromDict({ ...baseDict(), record_id: '' }),
      'invalid_field',
      '/record_id',
    );
    expectError(
      () => CPLRecord.fromDict({ ...baseDict(), record_id: 'cpl:short' }),
      'invalid_field',
      '/record_id',
    );
    expectError(
      () =>
        CPLRecord.fromDict({ ...baseDict(), record_id: '550e8400-e29b-41d4-a716-446655440000' }),
      'invalid_field',
      '/record_id',
    );
  });

  it('invalid_timestamp at /timestamp_utc', () => {
    for (const ts of [
      'not-a-timestamp',
      '2026-01-19T10:30:00',
      '2026-13-01T10:30:00.000Z',
      '2026-01-19T25:30:00.000Z',
    ]) {
      expectError(
        () => CPLRecord.fromDict({ ...baseDict(), timestamp_utc: ts }),
        'invalid_timestamp',
        '/timestamp_utc',
      );
    }
    expectError(
      () => CPLRecord.fromDict({ ...baseDict(), timestamp_utc: 2026 }),
      'invalid_field',
      '/timestamp_utc',
    );
  });

  it('origin member errors', () => {
    for (const key of [
      'producer_type',
      'producer_id',
      'producer_version',
      'execution_environment',
    ]) {
      const data = baseDict();
      delete (data.origin as Record<string, unknown>)[key];
      expectError(() => CPLRecord.fromDict(data), 'missing_field', `/origin/${key}`);
    }
    expectError(
      () =>
        CPLRecord.fromDict({
          ...baseDict(),
          origin: {
            producer_type: 'gpt',
            producer_id: 'x',
            producer_version: '1',
            execution_environment: 'local',
          },
        }),
      'invalid_field',
      '/origin/producer_type',
    );
    expect(() =>
      CPLRecord.fromDict({
        ...baseDict(),
        origin: {
          producer_type: 'x-acme-bot',
          producer_id: 'x',
          producer_version: '1',
          execution_environment: 'local',
        },
      }),
    ).not.toThrow();
    expect(
      CPLRecord.fromDict({
        ...baseDict(),
        origin: {
          producer_type: 'x-acme-bot',
          producer_id: 'x',
          producer_version: '1',
          execution_environment: 'local',
        },
      }).origin.producer_type,
    ).toBe('x-acme-bot');
    expectError(
      () =>
        CPLRecord.fromDict({
          ...baseDict(),
          origin: {
            producer_type: 'local_llm',
            producer_id: 'x',
            producer_version: '1',
            execution_environment: 'cloud',
          },
        }),
      'invalid_field',
      '/origin/execution_environment',
    );
    expectError(
      () => CPLRecord.fromDict({ ...baseDict(), origin: 'nope' }),
      'invalid_field',
      '/origin',
    );
  });

  it('input_refs member errors', () => {
    expectError(
      () => CPLRecord.fromDict({ ...baseDict(), input_refs: {} }),
      'invalid_field',
      '/input_refs',
    );
    expectError(
      () => CPLRecord.fromDict({ ...baseDict(), input_refs: ['x'] }),
      'invalid_field',
      '/input_refs/0',
    );
    for (const key of ['ref_type', 'ref_id', 'hash']) {
      const data = baseDict();
      data.input_refs = [{ ref_type: 'user_input', ref_id: 'r:1', hash: EMPTY_HASH }];
      delete ((data.input_refs as unknown[])[0] as Record<string, unknown>)[key];
      expectError(() => CPLRecord.fromDict(data), 'missing_field', `/input_refs/0/${key}`);
    }
    expectError(
      () =>
        CPLRecord.fromDict({
          ...baseDict(),
          input_refs: [{ ref_type: 1, ref_id: 'r:1', hash: EMPTY_HASH }],
        }),
      'invalid_field',
      '/input_refs/0/ref_type',
    );
    expectError(
      () =>
        CPLRecord.fromDict({
          ...baseDict(),
          input_refs: [{ ref_type: 'user_input', ref_id: 'r:1', hash: 'nope' }],
        }),
      'invalid_field',
      '/input_refs/0/hash',
    );
  });

  it('duplicate_input_ref at /input_refs/<j>', () => {
    const pair = { ref_type: 'user_input', ref_id: 'r:1', hash: EMPTY_HASH };
    expectError(
      () =>
        CPLRecord.fromDict({
          ...baseDict(),
          input_refs: [pair, { ...pair }, { ...pair }],
        }),
      'duplicate_input_ref',
      '/input_refs/1',
    );
    expectError(
      () =>
        CPLRecord.fromDict({
          ...baseDict(),
          input_refs: [{ ...pair, hash: contentHash('other') }, pair],
        }),
      'duplicate_input_ref',
      '/input_refs/1',
    );
  });

  it('transformation member errors', () => {
    const data = baseDict();
    delete (data.transformation as Record<string, unknown>).operation;
    expectError(() => CPLRecord.fromDict(data), 'missing_field', '/transformation/operation');
    const noHash = baseDict();
    delete (noHash.transformation as Record<string, unknown>).parameters_hash;
    expectError(
      () => CPLRecord.fromDict(noHash),
      'missing_field',
      '/transformation/parameters_hash',
    );
    expectError(
      () =>
        CPLRecord.fromDict({
          ...baseDict(),
          transformation: { operation: 'transmogrify', parameters_hash: EMPTY_HASH },
        }),
      'invalid_field',
      '/transformation/operation',
    );
    expectError(
      () =>
        CPLRecord.fromDict({
          ...baseDict(),
          transformation: {
            operation: 'generate',
            parameters_hash: EMPTY_HASH,
            parameters: [1],
          },
        }),
      'invalid_field',
      '/transformation/parameters',
    );
    expectError(
      () =>
        CPLRecord.fromDict({
          ...baseDict(),
          transformation: {
            operation: 'generate',
            parameters_hash: 'sha256:ZZZ',
          },
        }),
      'invalid_field',
      '/transformation/parameters_hash',
    );
  });

  it('integrity member errors', () => {
    const noContent = baseDict();
    delete (noContent.integrity as Record<string, unknown>).content_hash;
    expectError(() => CPLRecord.fromDict(noContent), 'missing_field', '/integrity/content_hash');
    const noRecord = baseDict();
    delete (noRecord.integrity as Record<string, unknown>).record_hash;
    expectError(() => CPLRecord.fromDict(noRecord), 'missing_field', '/integrity/record_hash');
    expectError(
      () =>
        CPLRecord.fromDict({
          ...baseDict(),
          integrity: { content_hash: EMPTY_HASH, record_hash: 'not-a-hash' },
        }),
      'invalid_field',
      '/integrity/record_hash',
    );
    for (const key of ['algorithm', 'key_id', 'signer_id', 'signed_at', 'value']) {
      const data = baseDict();
      const signature: Record<string, unknown> = {
        algorithm: 'ed25519',
        key_id: 'ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk',
        signer_id: 'example-signer',
        signed_at: '2026-01-19T10:30:00.250Z',
        value: 'zN1N1',
      };
      delete signature[key];
      (data.integrity as Record<string, unknown>).signature = signature;
      expectError(() => CPLRecord.fromDict(data), 'missing_field', `/integrity/signature/${key}`);
    }
    expectError(
      () =>
        CPLRecord.fromDict({
          ...baseDict(),
          integrity: {
            content_hash: EMPTY_HASH,
            record_hash: EMPTY_HASH,
            signature: {
              algorithm: 'ed25519',
              key_id: 'k',
              signer_id: 's',
              signed_at: 'bogus',
              value: 'v',
            },
          },
        }),
      'invalid_timestamp',
      '/integrity/signature/signed_at',
    );
  });

  it('context member errors', () => {
    expectError(
      () => CPLRecord.fromDict({ ...baseDict(), context: 'nope' }),
      'invalid_field',
      '/context',
    );
    expectError(
      () =>
        CPLRecord.fromDict({
          ...baseDict(),
          context: { models_used: 'qwen3:30b' },
        }),
      'invalid_field',
      '/context/models_used',
    );
    expectError(
      () =>
        CPLRecord.fromDict({
          ...baseDict(),
          context: { provider_refs: 'nope' },
        }),
      'invalid_field',
      '/context/provider_refs',
    );
    expectError(
      () =>
        CPLRecord.fromDict({
          ...baseDict(),
          context: { provider_refs: [{ provider: 'ollama' }] },
        }),
      'missing_field',
      '/context/provider_refs/0/request_id',
    );
  });

  it('extensions member errors', () => {
    expectError(
      () => CPLRecord.fromDict({ ...baseDict(), extensions: {} }),
      'invalid_field',
      '/extensions',
    );
    expectError(
      () => CPLRecord.fromDict({ ...baseDict(), extensions: ['x-acme-bot'] }),
      'invalid_field',
      '/extensions',
    );
    expectError(
      () => CPLRecord.fromDict({ ...baseDict(), extensions: { acme_bot: 1 } }),
      'invalid_field',
      '/extensions/acme_bot',
    );
    expectError(
      () => CPLRecord.fromDict({ ...baseDict(), extensions: { 'x-acme': 1 } }),
      'invalid_field',
      '/extensions/x-acme',
    );
  });

  it('a malformed extension name is reported at its own pointer, as validateRecord does', () => {
    // CPL 6.2 member paths: /extensions/<key>, RFC 6901 escaped; with several
    // malformed names, the first in document order (UTF-16 code units).
    const cases: [Record<string, unknown>, string][] = [
      [{ acme: 1 }, '/extensions/acme'],
      [{ 'x-acme-ok': 1, BAD: 2 }, '/extensions/BAD'],
      [{ zeta: 1, Zeta: 2, alpha: 3 }, '/extensions/Zeta'],
      [{ 'a/b~c': 1 }, '/extensions/a~1b~0c'],
    ];
    for (const [extensions, path] of cases) {
      const data = { ...baseDict(), extensions };
      expectError(() => CPLRecord.fromDict(data), 'invalid_field', path);
      const report = validateRecord(data);
      expect([report.errorCode, report.errorPath]).toEqual(['invalid_field', path]);
    }
  });
});

describe('fromJSON parse codes (PEL 2.5)', () => {
  it('invalid_json for structural violations', () => {
    for (const text of [
      '{',
      '}',
      '{"a":1,}',
      '{"a":1 "b":2}',
      '{"a":1} extra',
      '{"a":01}',
      '{"a":1.}',
      '{"a":1e}',
      '{"a":+1}',
      'nul',
      'tru',
      '{"a":"\\q"}',
      '{"a":"\\u12"}',
    ]) {
      expectError(() => CPLRecord.fromJSON(text), 'invalid_json', '');
    }
  });

  it('duplicate_key takes precedence over a later non-finite number', () => {
    expectError(() => CPLRecord.fromJSON('{"a":NaN,"a":1}'), 'duplicate_key', '');
  });

  it('number_not_finite for non-finite numbers', () => {
    for (const text of ['{"a":NaN}', '{"a":Infinity}', '{"a":-Infinity}', '{"a":1e400}']) {
      expectError(() => CPLRecord.fromJSON(text), 'number_not_finite', '');
    }
  });

  it('a leading BOM is invalid_json', () => {
    expectError(() => CPLRecord.fromJSON(`\uFEFF{"a":1}`), 'invalid_json', '');
  });

  it('invalid_field "" when the JSON top level is not an object', () => {
    expectError(() => CPLRecord.fromJSON('[]'), 'invalid_field', '');
    expectError(() => CPLRecord.fromJSON('[1,2]'), 'invalid_field', '');
    expectError(() => CPLRecord.fromJSON('null'), 'invalid_field', '');
    expectError(() => CPLRecord.fromJSON('"x"'), 'invalid_field', '');
  });

  it('valid text with a trailing whitespace round-trips', () => {
    const data = baseDict();
    const text = JSON.stringify(data) + ' \n ';
    expect(CPLRecord.fromJSON(text).record_id).toBe(data.record_id as string);
  });
});

describe('create()', () => {
  function createBase(): {
    origin: Origin;
    transformation: Transformation;
    content: string;
  } {
    return {
      origin: {
        producer_type: 'local_llm',
        producer_id: 'm',
        producer_version: '1',
        execution_environment: 'local',
      },
      transformation: { operation: 'generate', parameters_hash: EMPTY_HASH },
      content: 'x',
    };
  }

  it('computes a valid, self-consistent record', () => {
    const record = createMinimalRecord('hello');
    expect(record.verifyRecordHash()).toBe(true);
    expect(record.verifyIntegrity('hello')).toBe(true);
    expect(record.verifyIntegrity('bye')).toBe(false);
    expect(record.cpl_version).toBe('0.2');
    expect(record.input_refs).toHaveLength(0);
    expect(record.context).toBeUndefined();
    expect(record.extensions).toBeUndefined();
  });

  it('defaults the record id to cpl:<uuid v4> and the time to now', () => {
    const record = CPLRecord.create(createBase());
    expect(record.record_id).toMatch(
      /^cpl:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(record.timestamp_utc).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  });

  it('precedes parent references and rejects duplicates', () => {
    const [r1, r2, r3] = createSampleChain();
    expect(r2.input_refs[0]).toEqual({
      ref_type: 'cpl_record',
      ref_id: r1.record_id,
      hash: r1.integrity.record_hash,
    });
    expect(r3.input_refs[0].ref_id).toBe(r2.record_id);
    const base = createBase();
    expect(() =>
      CPLRecord.create({
        origin: base.origin,
        transformation: base.transformation,
        content: base.content,
        parentRecords: [r1],
        inputRefs: [
          { ref_type: 'cpl_record', ref_id: r1.record_id, hash: r1.integrity.record_hash },
        ],
      }),
    ).toThrow(CPLRecordError);
  });

  it('rejects a malformed record id, timestamp or extensions', () => {
    const base = createBase();
    expectError(
      () => CPLRecord.create({ ...base, recordId: 'nope' }),
      'invalid_field',
      '/record_id',
    );
    expectError(
      () => CPLRecord.create({ ...base, timestampUtc: 'nope' }),
      'invalid_timestamp',
      '/timestamp_utc',
    );
    expectError(
      () => CPLRecord.create({ ...base, extensions: { acme: 1 } }),
      'invalid_field',
      '/extensions/acme',
    );
  });

  it('validate checks the closed record model before hashing', () => {
    const base = createBase();
    const params = { temperature: 0.5, k: 3 };
    const loose = CPLRecord.create({
      ...base,
      transformation: { ...base.transformation, parameters: params },
    });
    expect(loose.transformation.parameters).toEqual(params);
    expectError(
      () =>
        CPLRecord.create({
          ...base,
          transformation: { ...base.transformation, parameters: params },
          validate: true,
        }),
      'unknown_field',
      '/transformation/parameters/k',
    );
    // A warning (unknown_extension) does not fail.
    const warned = CPLRecord.create({ ...base, extensions: { 'x-acme-note': 1 }, validate: true });
    expect(warned.extensions).toEqual({ 'x-acme-note': 1 });
  });
});

describe('withSignature() (PEL 4.3)', () => {
  it('returns a signed copy whose record_hash does not change', () => {
    const unsigned = createMinimalRecord();
    const sig = {
      algorithm: 'ed25519',
      key_id: 'ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk',
      signer_id: 'example-signer',
      signed_at: '2026-01-19T10:30:00.250Z',
      value: 'zN1N1',
    };
    const signed = unsigned.withSignature(sig);
    expect(signed.integrity.signature).toEqual(sig);
    expect(signed.integrity.record_hash).toBe(unsigned.integrity.record_hash);
    expect(signed.record_id).toBe(unsigned.record_id);
    expect(unsigned.integrity.signature).toBeUndefined();
    expect(signed.verifyRecordHash()).toBe(true);
  });

  it('never adds members beyond integrity.signature', () => {
    const unsigned = createMinimalRecord();
    const signed = unsigned.withSignature({
      algorithm: 'ed25519',
      key_id: 'k',
      signer_id: 's',
      signed_at: '2026-01-19T10:30:00.250Z',
      value: 'v',
    });
    const before = Object.keys(unsigned.toDict()).sort();
    const after = Object.keys(signed.toDict()).sort();
    expect(after).toEqual(before);
  });
});

describe('toDict / toJSON / toCanonicalJson', () => {
  it('toDict returns a deep copy whose canonical bytes match the record', () => {
    const record = createSampleRecord();
    const original = record.toCanonicalJson();
    const dict = record.toDict();
    expect(CPLRecord.fromDict(dict).toCanonicalJson()).toBe(original);
    dict.note = 'changed';
    (dict.origin as Record<string, unknown>).producer_id = 'changed';
    expect(record.toCanonicalJson()).toBe(original);
    expect(record.toJSON()).toEqual(record.toDict());
  });
});
