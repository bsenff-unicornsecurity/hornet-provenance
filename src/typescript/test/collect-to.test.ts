/**
 * Tests for the streaming bundle collection collectTo (CPL 5.3, note on
 * paged collection). collectTo must write exactly the JCS bytes of the bundle
 * collect returns; the fixture is the chain-valid-review-loop-relations
 * vector, whose records are already in collect order.
 */

import * as fs from 'fs';
import * as path from 'path';
import {
  CollectError,
  MemoryRecordStore,
  collect,
  collectTo,
  type CollectToOptions,
  type RecordStore,
} from '../src/chain';
import { CPLEmitter } from '../src/emitter';
import { canonicalize } from '../src/pel';

const VECTOR = path.join(
  __dirname,
  '..',
  '..',
  '..',
  'test-vectors/v0.2/chain/positive/chain-valid-review-loop-relations.json',
);

function bundle(): any {
  return JSON.parse(JSON.parse(fs.readFileSync(VECTOR, 'utf8')).bundle.utf8);
}

/** Run collectTo into a Buffer. */
function run(
  subject: unknown,
  store: RecordStore,
  name: string,
  options?: CollectToOptions,
): { count: number; bytes: Buffer } {
  const chunks: Uint8Array[] = [];
  const count = collectTo(subject, store, name, (c) => chunks.push(c), options);
  return { count, bytes: Buffer.concat(chunks) };
}

/** A store with getMany that records the size of every call. */
class PagedStore implements RecordStore {
  readonly calls: number[] = [];
  readonly #inner: MemoryRecordStore;
  constructor(records: any[]) {
    this.#inner = new MemoryRecordStore(records);
  }
  get(id: string) {
    this.calls.push(1);
    return this.#inner.get(id);
  }
  getMany(ids: string[]) {
    this.calls.push(ids.length);
    const out: Record<string, any> = {};
    for (const id of ids) {
      const record = this.#inner.get(id);
      if (record) {
        out[id] = record;
      }
    }
    return out;
  }
}

describe('collectTo', () => {
  it.each([1, 2, 3, 256])('writes the bundle collect returns (page size %i)', (pageSize) => {
    const b = bundle();
    const records = b.records;
    const store = new PagedStore(records);
    const { count, bytes } = run(records[records.length - 1], store, 'answer.txt', { pageSize });
    expect(count).toBe(records.length);
    expect(count).toBe(8);
    expect(bytes).toEqual(canonicalize(b));
    expect(bytes).toEqual(
      canonicalize(
        collect(records[records.length - 1], new MemoryRecordStore(records), 'answer.txt'),
      ),
    );
    expect(Math.max(...store.calls)).toBeLessThanOrEqual(pageSize);
  });

  it('writes keys and works with a get-only store', () => {
    const records = bundle().records;
    const keys = [{ key_id: 'k', algorithm: 'ed25519', public_key: 'p' }];
    const id = records[records.length - 1].record_id;
    const { bytes } = run(id, new MemoryRecordStore(records), 'a', { keys });
    expect(bytes).toEqual(canonicalize(collect(id, new MemoryRecordStore(records), 'a', keys)));
  });

  it('reports a missing ancestor and bad arguments', () => {
    const records = bundle().records;
    const tip = records[records.length - 1];
    let error: unknown;
    try {
      run(tip, new MemoryRecordStore(records.slice(3)), 'a');
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(CollectError);
    expect((error as CollectError).code).toBe('missing_ancestor');
    expect(() => run(tip, new MemoryRecordStore(records), 'a', { pageSize: 0 })).toThrow(
      RangeError,
    );
    expect(() => run(tip, new MemoryRecordStore(records), '')).toThrow(RangeError);
  });

  it('detects a store that changed between the passes', () => {
    const emitter = new CPLEmitter();
    const base = { producerType: 'tool', producerId: 't' } as const;
    const root = emitter.emit({ ...base, operation: 'generate', content: 'a' });
    const tip = emitter.emit({
      ...base,
      operation: 'compose',
      content: 'b',
      parentRecords: [root],
    });
    const other = emitter.emit({
      ...base,
      operation: 'generate',
      content: 'c',
      recordId: root.record_id,
    });
    let reads = 0;
    const flaky: RecordStore = {
      get: () => {
        reads += 1;
        return (reads === 1 ? root : other).toDict();
      },
    };
    let error: unknown;
    try {
      run(tip, flaky, 'a');
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(CollectError);
    expect([(error as CollectError).code, (error as CollectError).recordId]).toEqual([
      'store_changed',
      root.record_id,
    ]);
  });
});
