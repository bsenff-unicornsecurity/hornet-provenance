import type { RecordStore } from './chain';
import { canonicalize } from './pel';
import type { CPLRecord } from './record';
import { CPLRecordError } from './types';

/** Refuse to sign or persist a child before its referenced parents are stored. */
export function requireStoredParents(store: RecordStore, record: CPLRecord): void {
  record.input_refs.forEach((ref, index) => {
    if (ref.ref_type !== 'cpl_record') return;
    const path = `/input_refs/${index}`;
    const parent = store.get(ref.ref_id);
    if (parent == null) {
      throw new CPLRecordError('missing_ancestor', path, ref.ref_id);
    }
    const integrity = parent.integrity as Record<string, unknown> | undefined;
    if (parent.record_id !== ref.ref_id || integrity?.record_hash !== ref.hash) {
      throw new CPLRecordError('input_hash_mismatch', `${path}/hash`, ref.ref_id);
    }
  });
}

interface WritableRecordStore extends RecordStore {
  put(record: CPLRecord): void;
}

/**
 * Insert a record or accept an exact canonical replay, including its signature.
 * Call inside a transaction or serialized write boundary for shared storage.
 * The store is expected to contain records already verified by the caller.
 */
export function putIfAbsentOrIdentical(store: WritableRecordStore, record: CPLRecord): boolean {
  const existing = store.get(record.record_id);
  if (existing != null) {
    if (!canonicalize(existing).equals(canonicalize(record.toDict()))) {
      throw new CPLRecordError('record_conflict', '/record_id', record.record_id);
    }
    return false;
  }
  requireStoredParents(store, record);
  store.put(record);
  return true;
}
