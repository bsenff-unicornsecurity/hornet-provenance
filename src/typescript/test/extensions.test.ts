/**
 * Tests for the registered extensions of CPL v0.2 (src/extensions.ts,
 * CPL.md sections 3.9, 3.11 and 3.12) and the validator rules for them.
 *
 * The conformance vectors (test-vectors/v0.2) pin the verification results;
 * these tests cover the builders, the accessors and the emitter path.
 */

import { CPLEmitter, type EmitOptions } from '../src/emitter';
import * as extensions from '../src/extensions';
import {
  ContentProfile,
  LifecycleOperation,
  Relation,
  ResourceRefType,
  SigningProfile,
} from '../src/extensions';
import { EMPTY_HASH, canonicalize, contentHash } from '../src/pel';
import { collect, MemoryRecordStore, verifyBundle } from '../src/chain';
import { CPLRecordError } from '../src/types';
import { REGISTERED_EXTENSIONS, validateRecord } from '../src/validator';

const LEASE = 'lease:7f3a';

/** Emit a lease grant through the public API, with option overrides. */
function emitTransition(overrides: Partial<EmitOptions> = {}) {
  const value = extensions.transition(ResourceRefType.LEASE, LEASE, null, 'granted', 1);
  return new CPLEmitter().emit({
    producerType: 'orchestrator',
    producerId: 'lease-broker',
    operation: LifecycleOperation.GRANT,
    content: extensions.transitionContent(LifecycleOperation.GRANT, value),
    inputRefs: [extensions.subjectRef(ResourceRefType.LEASE, LEASE)],
    extensions: { [extensions.TRANSITION]: value },
    ...overrides,
  });
}

describe('vocabulary', () => {
  it('lifecycle operations are registered extension values', () => {
    const values = Object.values(LifecycleOperation);
    expect(values).toHaveLength(15);
    expect(values.every((v) => v.startsWith('x-hcpl-'))).toBe(true);
    expect(values).toContain('x-hcpl-grant');
    expect(values).toContain('x-hcpl-transition');
  });

  it('resource ref types', () => {
    expect(Object.values(ResourceRefType)).toEqual([
      'x-hcpl-lease',
      'x-hcpl-capability',
      'x-hcpl-lane',
      'x-hcpl-storage-object',
      'x-hcpl-unresolved-record',
    ]);
  });

  it('registered names', () => {
    expect(REGISTERED_EXTENSIONS.has(extensions.TRANSITION)).toBe(true);
    expect(REGISTERED_EXTENSIONS.has(extensions.RETROACTIVE)).toBe(true);
  });
});

describe('builders', () => {
  it('subjectRef is an identity binding', () => {
    const ref = extensions.subjectRef(ResourceRefType.LANE, 'lane:vllm-8010');
    expect(ref).toEqual({
      ref_type: 'x-hcpl-lane',
      ref_id: 'lane:vllm-8010',
      hash: contentHash(Buffer.from('lane:vllm-8010')),
    });
  });

  it('unresolvedRecordRef', () => {
    const id = 'cpl:00000001-0000-4000-8000-000000000001';
    const ref = extensions.unresolvedRecordRef(id);
    expect(ref.ref_type).toBe('x-hcpl-unresolved-record');
    expect(ref.hash).toBe(contentHash(Buffer.from(id)));
  });

  it('transition omits an absent sequence', () => {
    const value = extensions.transition('x-hcpl-lease', LEASE, 'granted', null);
    expect(value).toEqual({
      subject_type: 'x-hcpl-lease',
      subject_id: LEASE,
      from: 'granted',
      to: null,
    });
    expect('sequence' in value).toBe(false);
  });

  it('transitionDocument and transitionContent', () => {
    const value = extensions.transition(ResourceRefType.LEASE, LEASE, null, 'granted', 3);
    const doc = extensions.transitionDocument('x-hcpl-grant', value, { actor: 'broker' });
    expect(doc).toEqual({
      operation: 'x-hcpl-grant',
      subject_type: 'x-hcpl-lease',
      subject_id: LEASE,
      from: null,
      to: 'granted',
      actor: 'broker',
    });
    expect('sequence' in doc).toBe(false);
    expect(extensions.transitionContent('x-hcpl-grant', value, { actor: 'broker' })).toEqual(
      canonicalize(doc),
    );
  });

  it('transitionDocument refuses to replace members', () => {
    const value = extensions.transition(ResourceRefType.LEASE, LEASE, null, 'granted');
    expect(() => extensions.transitionDocument('x-hcpl-grant', value, { to: 'other' })).toThrow(
      /to/,
    );
  });
});

describe('emit and validate', () => {
  it('an emitted transition verifies with its content', () => {
    const record = emitTransition();
    const value = extensions.transitionOf(record);
    expect(value).not.toBeNull();
    expect(value?.to).toBe('granted');
    const content = extensions.transitionContent(
      LifecycleOperation.GRANT,
      value as unknown as extensions.TransitionValue,
    );
    const report = validateRecord(record.toDict(), null, { content });
    expect(report.valid).toBe(true);
    expect(report.warnings).toHaveLength(0);
  });

  it('emitting without the subject reference fails', () => {
    let error: unknown;
    try {
      emitTransition({ inputRefs: [] });
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(CPLRecordError);
    expect((error as CPLRecordError).code).toBe('invalid_field');
    expect((error as CPLRecordError).path).toBe('/extensions/x-hcpl-transition/subject_id');
  });

  it('transitionOf of absent or malformed', () => {
    expect(extensions.transitionOf({ extensions: { 'x-acme-a': 1 } })).toBeNull();
    expect(extensions.transitionOf({ extensions: { 'x-hcpl-transition': [] } })).toBeNull();
    expect(extensions.transitionOf([])).toBeNull();
  });

  it('old-style private extension values still validate', () => {
    const record = new CPLEmitter().emit({
      producerType: 'orchestrator',
      producerId: 'svc',
      operation: 'x-acme-grant',
      content: '{}',
      inputRefs: [
        { ref_type: 'x-acme-lease', ref_id: LEASE, hash: contentHash(Buffer.from(LEASE)) },
      ],
    });
    expect(validateRecord(record.toDict()).valid).toBe(true);
  });
});

describe('relations and iterations', () => {
  function loop() {
    const emitter = new CPLEmitter();
    const plan = emitter.emit({
      producerType: 'agent',
      producerId: 'planner',
      operation: 'plan',
      content: 'plan',
    });
    const first = emitter.emit({
      producerType: 'agent',
      producerId: 'worker',
      operation: 'generate',
      content: 'draft 1',
      parentRecords: [plan],
      extensions: { [extensions.ITERATION]: extensions.iteration('loop', 1) },
    });
    const review = emitter.emit({
      producerType: 'agent',
      producerId: 'reviewer',
      operation: 'review',
      content: 'rejected',
      parentRecords: [first],
    });
    const second = emitter.emit({
      producerType: 'agent',
      producerId: 'worker',
      operation: 'generate',
      content: 'draft 2',
      parentRecords: [plan, first, review],
      extensions: {
        [extensions.ITERATION]: extensions.iteration('loop', 2),
        [extensions.RELATIONS]: extensions.relations({
          [first.record_id]: Relation.SUPERSEDES,
          [review.record_id]: 'triggered_by',
        }),
      },
    });
    return { plan, first, review, second };
  }

  it('registered names include relations and iteration', () => {
    expect(REGISTERED_EXTENSIONS.has(extensions.RELATIONS)).toBe(true);
    expect(REGISTERED_EXTENSIONS.has(extensions.ITERATION)).toBe(true);
    expect(REGISTERED_EXTENSIONS.has('x-hcpl-release-source')).toBe(true);
    expect(REGISTERED_EXTENSIONS.size).toBe(6);
  });

  it('parents distinguish consumed, trigger and superseded', () => {
    const { plan, first, review, second } = loop();
    expect(extensions.parents(second)).toEqual([
      [plan.record_id, 'derived_from'],
      [first.record_id, 'supersedes'],
      [review.record_id, 'triggered_by'],
    ]);
    expect(extensions.iterationOf(second)).toEqual({ loop_id: 'loop', iteration: 2 });
    expect(validateRecord(second.toDict()).valid).toBe(true);
  });

  it('parents ignore non-record inputs', () => {
    const record = {
      input_refs: [
        { ref_type: 'user_input', ref_id: 'u', hash: EMPTY_HASH },
        { ref_type: 'cpl_record', ref_id: 'cpl:x', hash: EMPTY_HASH },
      ],
      extensions: { [extensions.RELATIONS]: { 'cpl:x': 7 } },
    };
    expect(extensions.parents(record)).toEqual([['cpl:x', '']]);
    expect(extensions.parents({ input_refs: null })).toEqual([]);
    expect(extensions.iterationOf({})).toBeNull();
  });

  it('relations builder errors', () => {
    expect(() => extensions.relations({})).toThrow();
  });

  it('a relation to a non-parent is refused on emit', () => {
    let error: unknown;
    try {
      new CPLEmitter().emit({
        producerType: 'agent',
        producerId: 'worker',
        operation: 'generate',
        content: 'x',
        extensions: { [extensions.RELATIONS]: { 'cpl:nope': 'supersedes' } },
      });
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(CPLRecordError);
    expect((error as CPLRecordError).path).toBe('/extensions/x-hcpl-relations/cpl:nope');
  });
});

describe('profiles', () => {
  it('profile builder and accessors', () => {
    const value = extensions.profile(
      SigningProfile.CHAINED_ONLY,
      ContentProfile.DIGEST_ONLY,
      'policy',
    );
    expect(value).toEqual({
      signing: 'chained-only',
      content: 'digest-only',
      content_reason: 'policy',
    });
    const record = { extensions: { [extensions.PROFILE]: value } };
    expect(extensions.profileOf(record)).toEqual(value);
    expect(extensions.contentWithheld(record)).toBe(true);
    expect(extensions.contentWithheld({ extensions: { 'x-acme-a': 1 } })).toBe(false);
    expect(() => extensions.profile()).toThrow();
  });

  it('a chained-only record verifies unsigned', () => {
    const record = new CPLEmitter().emit({
      producerType: 'tool',
      producerId: 'lease-broker',
      operation: 'x-hcpl-grant',
      content: 'granted',
      extensions: { [extensions.PROFILE]: extensions.profile('chained-only') },
    });
    const report = validateRecord(record.toDict());
    expect(report.valid).toBe(true);
    expect(report.signed).toBe(false);
    const refused = validateRecord(record.toDict(), null, { requireSignature: true });
    expect(refused.errorCode).toBe('profile_not_accepted');
    expect(refused.errorPath).toBe('/extensions/x-hcpl-profile/signing');
  });

  it('the emitter refuses to sign a chained-only record', () => {
    const signer = {
      signatureFor: (): Record<string, unknown> => {
        throw new Error('must not be called');
      },
    };
    let error: unknown;
    try {
      new CPLEmitter().emit({
        producerType: 'tool',
        producerId: 't',
        operation: 'generate',
        content: 'x',
        extensions: { [extensions.PROFILE]: { signing: 'chained-only' } },
        signer,
      });
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(CPLRecordError);
    expect((error as CPLRecordError).path).toBe('/extensions/x-hcpl-profile/signing');
  });
});

describe('profile negotiation', () => {
  function bundle() {
    const emitter = new CPLEmitter();
    const profileExt = { [extensions.PROFILE]: extensions.profile('chained-only') };
    const root = emitter.emit({
      producerType: 'tool',
      producerId: 't',
      operation: 'generate',
      content: 'root',
      extensions: profileExt,
    });
    const tip = emitter.emit({
      producerType: 'tool',
      producerId: 't',
      operation: 'compose',
      content: 'tip',
      parentRecords: [root],
      extensions: profileExt,
    });
    return collect(tip, new MemoryRecordStore([root, tip]), 'tip.txt');
  }

  it('the default verifier refuses by name', () => {
    const report = verifyBundle(bundle(), null);
    expect(report.errorCode).toBe('profile_not_accepted');
    expect(report.errorPath).toBe('/records/0/extensions/x-hcpl-profile/signing');
  });

  it('an accepting verifier reports unsigned records', () => {
    const report = verifyBundle(bundle(), null, { acceptProfiles: ['chained-only'] });
    expect(report.valid).toBe(true);
    expect(report.records.map((entry) => entry.signed)).toEqual([false, false]);
  });

  it.each([['chained-only'], [['unsigned']], [3]])(
    'a malformed acceptProfiles is a caller error (%p)',
    (bad) => {
      expect(() => verifyBundle(bundle(), null, { acceptProfiles: bad as never })).toThrow();
    },
  );
});
