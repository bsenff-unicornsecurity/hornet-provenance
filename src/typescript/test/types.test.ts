/**
 * Tests for the CPL v0.2 types module (src/typescript/src/types.ts).
 *
 * Covers the wire-format constants, the CPL 3.2 / 3.3 / 3.4 vocabulary,
 * the CPLRecordError shape (CPL 6.2) and the InputRef helpers (CPL 3.3).
 * Pure ASCII; non-ASCII test data is written with \u escapes.
 */

import { contentHash, EMPTY_HASH } from '../src/pel';
import {
  CPL_VERSION,
  CPLRecordError,
  EXT_PATTERN,
  EXECUTION_ENVIRONMENTS,
  OPERATIONS,
  PRODUCER_TYPES,
  REF_TYPES,
  InputRef,
} from '../src/types';
import { createSampleRecord } from './fixtures';

describe('wire-format constants (CPL 3.1, 3.10)', () => {
  it('cpl_version is 0.2', () => {
    expect(CPL_VERSION).toBe('0.2');
  });

  it('ext names match x-<vendor>-<name> (CPL 3.9)', () => {
    expect(EXT_PATTERN.test('x-acme-bot')).toBe(true);
    expect(EXT_PATTERN.test('x-a-b')).toBe(true);
    expect(EXT_PATTERN.test('x-a1-b2')).toBe(true);
    expect(EXT_PATTERN.test('x-acme')).toBe(false);
    expect(EXT_PATTERN.test('X-acme-bot')).toBe(false);
    expect(EXT_PATTERN.test('x-Acme-bot')).toBe(false);
    expect(EXT_PATTERN.test('xacme-bot')).toBe(false);
    expect(EXT_PATTERN.test('x-acme-bot-')).toBe(false);
    expect(EXT_PATTERN.test('x_ace_me_bot')).toBe(false);
    expect(EXT_PATTERN.test('x-a_b')).toBe(false);
  });
});

describe('vocabularies (CPL 3.2, 3.3, 3.4)', () => {
  it('producer types, in specification order', () => {
    expect(PRODUCER_TYPES).toEqual([
      'local_llm',
      'external_llm',
      'tool',
      'orchestrator',
      'agent',
      'human',
    ]);
  });

  it('execution environments, in specification order (no extensions)', () => {
    expect(EXECUTION_ENVIRONMENTS).toEqual(['local', 'remote', 'hybrid']);
  });

  it('operations, in specification order', () => {
    expect(OPERATIONS).toEqual([
      'generate',
      'summarize',
      'translate',
      'plan',
      'route',
      'compose',
      'retrieve',
      'edit',
      'review',
      'verify',
      'build',
      'publish',
      'decide',
    ]);
  });

  it('input reference types, in specification order', () => {
    expect(REF_TYPES).toEqual([
      'cpl_record',
      'user_input',
      'memory',
      'document',
      'tool_result',
      'artifact',
      'attestation',
    ]);
  });
});

describe('CPLRecordError (CPL 6.2)', () => {
  it('carries code and path, with a readable message', () => {
    const err = new CPLRecordError('invalid_field', '/origin/producer_id');
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('CPLRecordError');
    expect(err.code).toBe('invalid_field');
    expect(err.path).toBe('/origin/producer_id');
    expect(err.detail).toBe('');
    expect(err.message).toBe('invalid_field at /origin/producer_id');
  });

  it('an empty path names the whole document', () => {
    const err = new CPLRecordError('invalid_json', '');
    expect(err.path).toBe('');
    expect(err.message).toBe('invalid_json at /');
  });

  it('an optional detail is included in the message', () => {
    const err = new CPLRecordError('missing_field', '/integrity/content_hash', 'required');
    expect(err.detail).toBe('required');
    expect(err.message).toBe('missing_field at /integrity/content_hash (required)');
  });
});

describe('InputRef helpers (CPL 3.3)', () => {
  it('forContent hashes the exact input bytes', () => {
    const ref = InputRef.forContent('user_input', 'input:1', 'hello');
    expect(ref.ref_type).toBe('user_input');
    expect(ref.ref_id).toBe('input:1');
    expect(ref.hash).toBe(contentHash('hello'));
    expect(Object.isFrozen(ref)).toBe(true);
  });

  it('forContent accepts a byte array', () => {
    const bytes = new Uint8Array([0x68, 0x65, 0x6c, 0x6c, 0x6f]);
    expect(InputRef.forContent('document', 'doc:1', bytes).hash).toBe(contentHash('hello'));
  });

  it('forContent accepts extension reference types', () => {
    const ref = InputRef.forContent('x-acme-ref', 'x:1', 'data');
    expect(ref.ref_type).toBe('x-acme-ref');
    expect(ref.hash).toBe(contentHash('data'));
  });

  it('forRecord binds a record by its id and record_hash (CPL 3.7)', () => {
    const record = createSampleRecord();
    const ref = InputRef.forRecord(record);
    expect(ref.ref_type).toBe('cpl_record');
    expect(ref.ref_id).toBe(record.record_id);
    expect(ref.hash).toBe(record.integrity.record_hash);
    expect(Object.isFrozen(ref)).toBe(true);
  });
});

describe('pel cross-checks', () => {
  it('the empty hash is the content hash of the empty string (PEL 3.1)', () => {
    expect(contentHash('')).toBe(EMPTY_HASH);
  });
});
