/** Node entry point for chain operations and the filesystem record store. */
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { RecordStore } from './chain';
import { asDict, compareCodePoints, isPlainObject, own } from './chain-data';
import * as pel from './pel';
import { parseStrict } from './validator';

export * from './chain';

type JsonObject = Record<string, unknown>;

/**
 * A {@link RecordStore} over a directory of record files (one JSON record per
 * file). put writes `<record_id with ':' replaced by '_'>.json` (JCS bytes);
 * get reads that file when it holds the record, otherwise the first `*.json`
 * file (names in code point order) whose parsed value has the record_id.
 */
export class DirectoryRecordStore implements RecordStore {
  /** The directory. */
  readonly dir: string;

  /**
   * @param dir - the directory (created by put when missing)
   */
  constructor(dir: string) {
    this.dir = dir;
  }

  private file(recordId: string): string {
    return path.join(this.dir, recordId.replace(/:/g, '_') + '.json');
  }

  /**
   * Write the record as its RFC 8785 bytes.
   *
   * @throws RangeError when record_id is not a string usable as a file name
   */
  put(record: unknown): void {
    const value = asDict(record);
    const recordId = own(value, 'record_id');
    if (typeof recordId !== 'string' || recordId.includes('/') || recordId.includes('\\')) {
      throw new RangeError('record_id must be a string usable as a file name');
    }
    fs.mkdirSync(this.dir, { recursive: true });
    fs.writeFileSync(this.file(recordId), pel.canonicalize(value));
  }

  /** The parsed record with this record_id, or null. */
  get(recordId: string): JsonObject | null {
    const candidates = [this.file(recordId)];
    let names: string[] = [];
    try {
      if (fs.statSync(this.dir).isDirectory()) {
        names = fs.readdirSync(this.dir).filter((n) => n.endsWith('.json'));
      }
    } catch {
      names = [];
    }
    names.sort(compareCodePoints);
    candidates.push(...names.map((n) => path.join(this.dir, n)));
    for (const file of candidates) {
      let value: unknown;
      try {
        if (!fs.statSync(file).isFile()) {
          continue;
        }
        value = parseStrict(fs.readFileSync(file));
      } catch {
        continue;
      }
      if (isPlainObject(value) && own(value, 'record_id') === recordId) {
        return value;
      }
    }
    return null;
  }
}
