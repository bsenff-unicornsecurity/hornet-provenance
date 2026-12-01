/**
 * Internal: {@link CanonicalRecord}, the canonical form of one record
 * serialized once per top-level member (the TypeScript counterpart of
 * `hornet_cpl.pel.CanonicalRecord`). Not part of the public API (not
 * exported from the package index).
 *
 * A JCS object is `{` + its members in UTF-16 key order, each written as
 * `"name":value`, joined by `,` + `}`; the text of one member does not depend
 * on the others. So the canonical bytes of the record with one existing
 * top-level member replaced (the record hash drops two members of
 * `integrity`, the signing input two members of `integrity.signature`) are
 * the stored member texts with only that member re-serialized, and they are
 * byte-identical to `pel.canonicalize` of the modified record. This is how
 * `verifyBundle` checks the record size, computes the record hash and builds
 * the signing input with one serialization of the large members, and how the
 * signer computes the record hash and the signing input with one.
 *
 * Every method returns `null` (never throws) when the fast path does not
 * apply; the caller then runs the reference code path, which gives the same
 * result or raises the documented error.
 */

import { hashText, isPlainObject, serializeMemberFast } from './jcs';

/**
 * Store `value` on `target` under `key` as an own enumerable data property
 * (exactly as `pel.recordHash` builds R', so a member named `__proto__`
 * stays an ordinary member).
 */
function setMember(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

/** The canonical member texts of one record; the record must not be mutated while in use. */
export class CanonicalRecord {
  /** The record these texts were built from. */
  readonly record: Record<string, unknown>;
  /** Length in bytes of `pel.canonicalize(record)`. */
  readonly size: number;

  readonly #keys: readonly string[];
  readonly #parts: string[];
  #recordHash: string | null = null;

  private constructor(record: Record<string, unknown>, keys: string[], parts: string[]) {
    this.record = record;
    this.#keys = keys;
    this.#parts = parts;
    this.size = Buffer.byteLength(this.#join(-1, ''), 'utf8');
  }

  /**
   * Serialize every top-level member of `record` once. Returns `null` when
   * `record` is not a plain object or `pel.canonicalize(record)` would
   * throw (the caller then uses `pel.canonicalize`, which throws).
   */
  static create(record: unknown): CanonicalRecord | null {
    if (!isPlainObject(record)) {
      return null;
    }
    const keys = Object.keys(record).sort();
    const parts = new Array<string>(keys.length);
    for (let i = 0; i < keys.length; i++) {
      // The record is at depth 1, so its member values are at depth 2.
      const part = serializeMemberFast(keys[i], record[keys[i]], 2);
      if (part === null) {
        return null;
      }
      parts[i] = part;
    }
    return new CanonicalRecord(record, keys, parts);
  }

  #join(replaced: number, text: string): string {
    const parts = this.#parts;
    let out = '{';
    for (let i = 0; i < parts.length; i++) {
      if (i > 0) {
        out += ',';
      }
      out += i === replaced ? text : parts[i];
    }
    return out + '}';
  }

  /** The canonical text of the record itself. */
  text(): string {
    return this.#join(-1, '');
  }

  /**
   * The canonical text of the record with its existing own member `key`
   * set to `value`, or `null` when the record has no own member `key` or
   * `value` cannot take the fast path.
   */
  replacingText(key: string, value: unknown): string | null {
    const index = this.#keys.indexOf(key);
    if (index === -1) {
      return null;
    }
    const part = serializeMemberFast(key, value, 2);
    return part === null ? null : this.#join(index, part);
  }

  /**
   * `Buffer` of {@link replacingText}: the bytes of
   * `pel.canonicalize({...record, [key]: value})`, or `null`.
   */
  replacing(key: string, value: unknown): Buffer | null {
    const text = this.replacingText(key, value);
    return text === null ? null : Buffer.from(text, 'utf8');
  }

  /**
   * `pel.recordHash(record)` (PEL 3.4), computed once and cached, or `null`
   * when the fast path does not apply (the caller then calls
   * `pel.recordHash`, which returns the same value or throws).
   */
  recordHash(): string | null {
    if (this.#recordHash !== null) {
      return this.#recordHash;
    }
    const record = this.record;
    const integrity = record.integrity;
    let text: string | null;
    if (integrity === undefined) {
      text = this.#keys.includes('integrity') ? null : this.text();
    } else if (!isPlainObject(integrity)) {
      text = null;
    } else {
      const kept: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(integrity)) {
        if (key !== 'record_hash' && key !== 'signature') {
          setMember(kept, key, value);
        }
      }
      text = this.replacingText('integrity', kept);
    }
    if (text === null) {
      return null;
    }
    this.#recordHash = hashText(text);
    return this.#recordHash;
  }
}

// ---------------------------------------------------------------------------
// Handing a prepared record to the verification steps
// ---------------------------------------------------------------------------

/**
 * The key of the internal option through which `verifyBundle` and the
 * validator hand the {@link CanonicalRecord} they prepared for a record to
 * `validateRecord` and `signing.verifySignature` (same result, fewer
 * serializations). A symbol known only to this module and its callers
 * inside the SDK: it is never exported from the package, it is invisible to
 * JSON and `Object.keys`, and it is passed explicitly with each call (there
 * is no module-level state), so nothing carries over between calls.
 */
export const PREPARED: unique symbol = Symbol('hornet-cpl.prepared');

/** An options object that may carry a prepared {@link CanonicalRecord}. */
export interface Prepared {
  readonly [PREPARED]?: CanonicalRecord | null;
}

/**
 * The CanonicalRecord carried by `options` under {@link PREPARED} when it
 * was built from `record` (the same object), or `null`.
 */
export function preparedFor(record: unknown, options: unknown): CanonicalRecord | null {
  if (options === null || typeof options !== 'object') {
    return null;
  }
  const canonical = (options as Prepared)[PREPARED];
  return canonical instanceof CanonicalRecord && canonical.record === record ? canonical : null;
}
