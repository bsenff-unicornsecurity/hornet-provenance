/**
 * Tests for the CPL v0.2 emitter (src/typescript/src/emitter.ts).
 *
 * Reads the worked Examples A and B from docs/specs/CPL.md section 3.8 at
 * run time (like test/pel.test.ts) and checks that the emitter reproduces
 * both byte-exactly with a stub signer returning the example's signature
 * object; then covers the emitter defaults, the structural signer
 * boundary (PEL 4.3), prompt hashing (PEL 3.6), copy-on-emit semantics,
 * getRecords / clear and the vocabulary errors. Pure ASCII; non-ASCII test
 * data is written with \u escapes.
 */

import * as fs from 'fs';
import * as path from 'path';
import { EMPTY_HASH, parametersHash, promptHash, recordHash } from '../src/pel';
import { CPLRecordError, type InputRef } from '../src/types';
import { CPLRecord } from '../src/record';
import { CPLEmitter, type EmitOptions, type SignerLike } from '../src/emitter';
import { checkRecordModel, validateRecord } from '../src/validator';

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

/** A stub signer that always returns `signature` (PEL 4). */
function stubSigner(signature: Record<string, unknown>): SignerLike {
  return { signatureFor: () => signature };
}

describe('spec examples reproduced by the emitter (docs/specs/CPL.md 3.8)', () => {
  const examples = specExamples();
  const a = CPLRecord.fromJSON(examples[0]);
  const b = CPLRecord.fromJSON(examples[1]);
  const aCanon = a.toCanonicalJson();
  const bCanon = b.toCanonicalJson();
  const signatureA = a.integrity.signature as Record<string, unknown>;
  const signatureB = b.integrity.signature as Record<string, unknown>;

  it('reproduces example A byte-exactly', () => {
    const emitter = new CPLEmitter();
    const record = emitter.emit({
      producerType: 'local_llm',
      producerId: 'ollama:qwen3:30b',
      producerVersion: 'q4_k_m',
      operation: 'generate',
      parameters: { temperature: 0.7, max_tokens: 256 },
      inputRefs: [
        {
          ref_type: 'user_input',
          ref_id: 'request:abc123',
          hash: 'sha256:75f0c25f4b15c766fb42220b45d3208ee62b0a3938c86daa05bdb3ab890d961a',
        },
      ],
      modelsUsed: ['qwen3:30b@q4_k_m'],
      content: 'Release 0.2 binds every input by hash.',
      recordId: 'cpl:550e8400-e29b-41d4-a716-446655440000',
      timestampUtc: '2026-01-19T10:30:00.000Z',
      signer: stubSigner(signatureA),
    });
    expect(record.toCanonicalJson()).toBe(aCanon);
  });

  it('reproduces example B byte-exactly, chaining to A', () => {
    const emitter = new CPLEmitter();
    const record = emitter.emit({
      producerType: 'orchestrator',
      producerId: 'example-orchestrator',
      producerVersion: 'v2.1.0',
      operation: 'compose',
      description: 'Combined the model response with search results',
      toolsInvoked: ['search@v1.2'],
      inputRefs: [
        {
          ref_type: 'tool_result',
          ref_id: 'search:query123',
          hash: 'sha256:5021e624e752b001ce3e3846e8f158ed4aeb93a4c9a72fdb35a0c5b14a0eea84',
        },
      ],
      parentRecords: [a],
      extensions: {
        'x-hcpl-retroactive': {
          source: 'git+board',
          recorded_at: '2026-01-20T09:00:00.000Z',
        },
      },
      content: 'Release 0.2 binds every input by hash. No search results were found.',
      recordId: 'cpl:660e8400-e29b-41d4-a716-446655440001',
      timestampUtc: '2026-01-19T10:31:00.000Z',
      signer: stubSigner(signatureB),
    });
    expect(record.toCanonicalJson()).toBe(bCanon);
    expect(record.input_refs[0].ref_id).toBe(a.record_id);
    expect(record.input_refs[0].hash).toBe(a.integrity.record_hash);
  });
});

describe('emitter defaults', () => {
  it('defaults producer_version, environment and parameters_hash', () => {
    const emitter = new CPLEmitter('remote');
    const record = emitter.emit({
      producerType: 'tool',
      producerId: 'calc',
      operation: 'retrieve',
      content: 'result',
      recordId: 'cpl:11111111-1111-4111-8111-111111111111',
      timestampUtc: '2026-01-19T10:30:00.000Z',
    });
    expect(record.origin.producer_version).toBe('unknown');
    expect(record.origin.execution_environment).toBe('remote');
    expect(record.transformation.parameters_hash).toBe(EMPTY_HASH);
    expect(record.transformation.parameters).toBeUndefined();
    expect(record.context).toBeUndefined();
    expect(record.extensions).toBeUndefined();
    expect(record.input_refs).toHaveLength(0);
    expect(record.verifyRecordHash()).toBe(true);
  });

  it('accepts extension vocabulary values', () => {
    const emitter = new CPLEmitter();
    const record = emitter.emit({
      producerType: 'x-acme-bot',
      producerId: 'acme',
      operation: 'x-acme-op',
      content: 'x',
      recordId: 'cpl:22222222-2222-4222-8222-222222222222',
      timestampUtc: '2026-01-19T10:30:00.000Z',
    });
    expect(record.origin.producer_type).toBe('x-acme-bot');
    expect(record.transformation.operation).toBe('x-acme-op');
  });

  it('rejects unknown vocabulary values', () => {
    const emitter = new CPLEmitter();
    const base = {
      producerId: 'p',
      content: 'x',
      recordId: 'cpl:33333333-3333-4333-8333-333333333333',
      timestampUtc: '2026-01-19T10:30:00.000Z',
    };
    expect(() =>
      emitter.emit({ ...base, producerType: 'gpt' as never, operation: 'generate' }),
    ).toThrow(CPLRecordError);
    expect(() =>
      emitter.emit({ ...base, producerType: 'local_llm', operation: 'nope' as never }),
    ).toThrow(CPLRecordError);
    expect(() =>
      emitter.emit({
        ...base,
        producerType: 'local_llm',
        operation: 'generate',
        executionEnvironment: 'cloud' as never,
      }),
    ).toThrow(CPLRecordError);
  });
});

describe('the structural signer boundary (PEL 4.3)', () => {
  it('the signer sees an unsigned record whose record_hash verifies', () => {
    const emitter = new CPLEmitter();
    const seen: Record<string, unknown>[] = [];
    const signer: SignerLike = {
      signatureFor: (record) => {
        seen.push(record);
        return {
          algorithm: 'ed25519',
          key_id: 'k',
          signer_id: 's',
          signed_at: '2026-01-19T10:30:00.250Z',
          value: 'v',
        };
      },
    };
    const signed = emitter.emit({
      producerType: 'local_llm',
      producerId: 'p',
      operation: 'generate',
      content: 'x',
      recordId: 'cpl:44444444-4444-4444-8444-444444444444',
      timestampUtc: '2026-01-19T10:30:00.000Z',
      signer,
    });
    expect(seen).toHaveLength(1);
    const unsigned = seen[0];
    const integrity = unsigned.integrity as Record<string, unknown>;
    expect(Object.keys(integrity).sort()).toEqual(['content_hash', 'record_hash']);
    expect(recordHash(unsigned)).toBe(integrity.record_hash);
    expect(signed.integrity.record_hash).toBe(integrity.record_hash);
    expect(signed.integrity.signature?.signer_id).toBe('s');
  });

  it('withSignature never changes the record_hash', () => {
    const emitter = new CPLEmitter();
    const options = {
      producerType: 'local_llm' as const,
      producerId: 'p',
      operation: 'generate' as const,
      content: 'x',
      recordId: 'cpl:55555555-5555-4555-8555-555555555555',
      timestampUtc: '2026-01-19T10:30:00.000Z',
    };
    const unsigned = emitter.emit(options);
    const signed = emitter.emit({
      ...options,
      signer: stubSigner({
        algorithm: 'ed25519',
        key_id: 'k',
        signer_id: 's',
        signed_at: '2026-01-19T10:30:00.250Z',
        value: 'v',
      }),
    });
    expect(signed.integrity.record_hash).toBe(unsigned.integrity.record_hash);
    expect(signed.record_id).toBe(unsigned.record_id);
  });
});

describe('prompt hashing (PEL 3.6)', () => {
  it('stores only the hashes of the prompts', () => {
    const emitter = new CPLEmitter();
    const record = emitter.emit({
      producerType: 'local_llm',
      producerId: 'p',
      operation: 'generate',
      systemPrompt: 'You are terse.',
      inputPrompt: 'One word answer.',
      content: 'x',
      recordId: 'cpl:66666666-6666-4666-8666-666666666666',
      timestampUtc: '2026-01-19T10:30:00.000Z',
    });
    expect(record.transformation.system_prompt_hash).toBe(promptHash('You are terse.'));
    expect(record.transformation.input_hash).toBe(promptHash('One word answer.'));
    expect(record.transformation.hash_alg).toBeUndefined();
    expect(record.transformation.hash_key_id).toBeUndefined();
    expect(record.toJSON().transformation).not.toHaveProperty('system_prompt');
    expect(record.toJSON().transformation).not.toHaveProperty('input_prompt');
  });

  it('uses HMAC-SHA256 and records the key id when a key is given', () => {
    const key = new TextEncoder().encode('hmac-key-hmac-key-hmac-key-000000');
    const emitter = new CPLEmitter();
    const record = emitter.emit({
      producerType: 'local_llm',
      producerId: 'p',
      operation: 'generate',
      systemPrompt: 'S',
      inputPrompt: 'I',
      promptHashKey: key,
      hashKeyId: 'key:main',
      content: 'x',
      recordId: 'cpl:77777777-7777-4777-8777-777777777777',
      timestampUtc: '2026-01-19T10:30:00.000Z',
    });
    expect(record.transformation.hash_alg).toBe('hmac-sha256');
    expect(record.transformation.hash_key_id).toBe('key:main');
    expect(record.transformation.system_prompt_hash).toBe(promptHash('S', key));
    expect(record.transformation.input_hash).toBe(promptHash('I', key));
  });

  it('requires promptHashKey and hashKeyId together', () => {
    const emitter = new CPLEmitter();
    const base = {
      producerType: 'local_llm' as const,
      producerId: 'p',
      operation: 'generate' as const,
      content: 'x',
      recordId: 'cpl:88888888-8888-4888-8888-888888888888',
      timestampUtc: '2026-01-19T10:30:00.000Z',
    };
    expect(() =>
      emitter.emit({ ...base, systemPrompt: 'S', promptHashKey: new Uint8Array([1]) }),
    ).toThrow(RangeError);
    expect(() => emitter.emit({ ...base, systemPrompt: 'S', hashKeyId: 'key:main' })).toThrow(
      RangeError,
    );
  });
});

describe('copy-on-emit and record storage', () => {
  it('later mutation of caller-owned inputs never changes the record', () => {
    const emitter = new CPLEmitter();
    const parameters = { temperature: 0.7 };
    const refs: InputRef[] = [{ ref_type: 'user_input', ref_id: 'r:1', hash: EMPTY_HASH }];
    const record = emitter.emit({
      producerType: 'local_llm',
      producerId: 'p',
      operation: 'generate',
      parameters,
      inputRefs: refs,
      content: 'x',
      recordId: 'cpl:99999999-9999-4999-8999-999999999999',
      timestampUtc: '2026-01-19T10:30:00.000Z',
    });
    const original = record.toCanonicalJson();
    parameters.temperature = 0.1;
    refs.push({ ref_type: 'memory', ref_id: 'm:1', hash: EMPTY_HASH });
    expect(record.toCanonicalJson()).toBe(original);
    expect(record.transformation.parameters).toEqual({ temperature: 0.7 });
    expect(record.input_refs).toHaveLength(1);
  });

  it('parameters are stored exactly as hashed', () => {
    const emitter = new CPLEmitter();
    const record = emitter.emit({
      producerType: 'local_llm',
      producerId: 'p',
      operation: 'generate',
      parameters: { top_k: 1, provider_specific: { b: 1, a: { c: [3, 2, 1] } } },
      content: 'x',
      recordId: 'cpl:a1a1a1a1-a1a1-4a1a-8a1a-a1a1a1a1a1a1',
      timestampUtc: '2026-01-19T10:30:00.000Z',
    });
    // Only the CPL 3.4 members are accepted (the model is closed); anything
    // goes inside provider_specific.
    expect(record.transformation.parameters).toEqual({
      top_k: 1,
      provider_specific: { b: 1, a: { c: [3, 2, 1] } },
    });
    expect(record.transformation.parameters_hash).toBe(
      parametersHash({ top_k: 1, provider_specific: { b: 1, a: { c: [3, 2, 1] } } }),
    );
  });

  it('getRecords returns a copy in order; clear forgets', () => {
    const emitter = new CPLEmitter();
    const first = emitter.emit({
      producerType: 'local_llm',
      producerId: 'p',
      operation: 'generate',
      content: 'one',
      recordId: 'cpl:b1b1b1b1-b1b1-4b1b-8b1b-b1b1b1b1b1b1',
      timestampUtc: '2026-01-19T10:30:00.000Z',
    });
    const second = emitter.emit({
      producerType: 'local_llm',
      producerId: 'p',
      operation: 'summarize',
      content: 'two',
      recordId: 'cpl:c1c1c1c1-c1c1-4c1c-8c1c-c1c1c1c1c1c1',
      timestampUtc: '2026-01-19T10:31:00.000Z',
    });
    const all = emitter.getRecords();
    expect(all).toHaveLength(2);
    expect(all[0]).toBe(first);
    expect(all[1]).toBe(second);
    all.push(second);
    expect(emitter.getRecords()).toHaveLength(2);
    emitter.clear();
    expect(emitter.getRecords()).toHaveLength(0);
    expect(first).toBeInstanceOf(CPLRecord);
  });
});

describe('record model validation (parity with the Python emitter)', () => {
  // emit checks the record it builds with checkRecordModel and throws
  // CPLRecordError(code, path) for the first error before hashing or signing.
  function emitMinimal(emitter: CPLEmitter, extra: Partial<EmitOptions> = {}): CPLRecord {
    return emitter.emit({
      producerType: 'local_llm',
      producerId: 'p',
      operation: 'generate',
      content: 'x',
      ...extra,
    });
  }

  function expectRecordError(fn: () => unknown, code: string, path: string): void {
    let caught: unknown;
    try {
      fn();
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(CPLRecordError);
    const err = caught as CPLRecordError;
    expect([err.code, err.path]).toEqual([code, path]);
  }

  it('rejects an unknown parameters member without signing or recording', () => {
    const emitter = new CPLEmitter();
    let calls = 0;
    const signer: SignerLike = {
      signatureFor: () => {
        calls += 1;
        return {};
      },
    };
    expectRecordError(
      () => emitMinimal(emitter, { parameters: { k: 3 }, signer }),
      'unknown_field',
      '/transformation/parameters/k',
    );
    expect(calls).toBe(0);
    expect(emitter.getRecords()).toHaveLength(0);
  });

  it('throws the first finding (CPL 6.2 precedence, then document order)', () => {
    const params = { temperature: 3.0, top_k: -1, b: 1, a: 2 };
    const built = {
      cpl_version: '0.2',
      record_id: 'cpl:550e8400-e29b-41d4-a716-446655440000',
      timestamp_utc: '2026-01-19T10:30:00.000Z',
      origin: {
        producer_type: 'local_llm',
        producer_id: 'p',
        producer_version: 'unknown',
        execution_environment: 'local',
      },
      input_refs: [],
      transformation: {
        operation: 'generate',
        parameters: params,
        parameters_hash: parametersHash(params),
      },
      integrity: { content_hash: EMPTY_HASH, record_hash: EMPTY_HASH },
    };
    const errors = checkRecordModel(built).filter((f) => f.severity === 'error');
    expect([errors[0].code, errors[0].path]).toEqual([
      'unknown_field',
      '/transformation/parameters/a',
    ]);
    expectRecordError(
      () => emitMinimal(new CPLEmitter(), { parameters: params }),
      errors[0].code,
      errors[0].path,
    );
  });

  it.each([
    [{ temperature: 2.5 }, '/transformation/parameters/temperature'],
    [{ top_p: -0.1 }, '/transformation/parameters/top_p'],
    [{ max_tokens: 0 }, '/transformation/parameters/max_tokens'],
    [{ stop_sequences: ['a', 1] }, '/transformation/parameters/stop_sequences/1'],
    [{ provider_specific: [] }, '/transformation/parameters/provider_specific'],
  ])('rejects the invalid parameter value %j', (params, path) => {
    expectRecordError(
      () => emitMinimal(new CPLEmitter(), { parameters: params as Record<string, unknown> }),
      'invalid_field',
      path,
    );
  });

  it('rejects other model violations: an empty producer id, a bad input ref', () => {
    expectRecordError(
      () => emitMinimal(new CPLEmitter(), { producerId: '' }),
      'invalid_field',
      '/origin/producer_id',
    );
    expectRecordError(
      () =>
        emitMinimal(new CPLEmitter(), {
          inputRefs: [{ ref_type: 'user_input', ref_id: 'u', hash: 'sha256:XYZ' }],
        }),
      'invalid_field',
      '/input_refs/0/hash',
    );
  });

  it('still emits valid parameters; an unregistered extension is only a warning', () => {
    const params = {
      temperature: 0.2,
      top_p: 0.9,
      top_k: 40,
      max_tokens: 16,
      seed: 7,
      stop_sequences: ['END'],
      provider_specific: { anything: { goes: [1, null] } },
    };
    const record = emitMinimal(new CPLEmitter(), { parameters: params });
    expect(record.transformation.parameters).toEqual(params);
    expect(validateRecord(record.toDict()).valid).toBe(true);
    const warned = emitMinimal(new CPLEmitter(), { extensions: { 'x-acme-note': 1 } });
    expect(warned.extensions).toEqual({ 'x-acme-note': 1 });
  });
});
