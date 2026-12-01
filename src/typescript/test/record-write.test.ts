import {
  CPLEmitter,
  MemoryRecordStore,
  putIfAbsentOrIdentical,
  requireStoredParents,
} from '../src/core';

it('accepts an identical replay and rejects a conflicting signature on the same record', () => {
  const store = new MemoryRecordStore();
  const record = new CPLEmitter().emit({
    producerType: 'tool',
    producerId: 'intake',
    operation: 'retrieve',
    content: 'alert',
  });
  expect(putIfAbsentOrIdentical(store, record)).toBe(true);
  expect(putIfAbsentOrIdentical(store, record)).toBe(false);
  const changed = record.withSignature({ value: 'new signature' });
  expect(changed.integrity.record_hash).toBe(record.integrity.record_hash);
  expect(() => putIfAbsentOrIdentical(store, changed)).toThrow('record_conflict');
  expect(store.get(record.record_id)).toEqual(record.toDict());
});

it('checks parent identity and hash before a child can be signed or stored', () => {
  const store = new MemoryRecordStore();
  const emitter = new CPLEmitter();
  const options = {
    producerType: 'tool',
    producerId: 'intake',
    operation: 'retrieve',
    content: 'alert',
  } as const;
  const parent = emitter.emit(options);
  const child = emitter.emit({ ...options, parentRecords: [parent] });
  expect(() => requireStoredParents(store, child)).toThrow('missing_ancestor');
  expect(() => putIfAbsentOrIdentical(store, child)).toThrow('missing_ancestor');
  expect(store.get(child.record_id)).toBeNull();
  store.put(emitter.emit({ ...options, recordId: parent.record_id, content: 'other' }));
  expect(() => requireStoredParents(store, child)).toThrow('input_hash_mismatch');
  store.put(parent);
  expect(putIfAbsentOrIdentical(store, child)).toBe(true);
});
