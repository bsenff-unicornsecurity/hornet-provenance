/**
 * Internal: the fast RFC 8785 (JCS) serializer behind `pel.canonicalize` and
 * {@link CanonicalRecord}. Not part of the public API (not exported from the
 * package index).
 *
 * {@link serializeFast} writes the canonical JSON text of a value in one
 * pass, validating while it writes. It handles every value that
 * `pel.canonicalize` accepts and produces exactly the same text. For any
 * value that `pel.canonicalize` rejects (unsupported type, non-finite
 * number, bigint out of range, lone surrogate, nesting deeper than
 * `MAX_NESTING_DEPTH`, a cycle) it returns `null` instead of throwing, so
 * the caller falls back to the reference implementation, which raises the
 * documented error. The fast path therefore never changes an output byte
 * or an error.
 */

import { createHash } from 'node:crypto';

/** Deepest accepted nesting (CPL 4.4, PEL 2.2); must equal pel.MAX_NESTING_DEPTH. */
const MAX_DEPTH = 256;

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

/**
 * Whether the finite number `value` canonicalizes to an out-of-range integer:
 * JCS writes every number of magnitude above 2^53-1 and below 1e21 as an
 * integer literal, which PEL 2.2 rule 4 rejects (integer_out_of_range),
 * whatever token it was parsed from (`1e16`, `9007199254740992.0`).
 */
export function isUnsafeIntegralNumber(value: number): boolean {
  const magnitude = Math.abs(value);
  return magnitude > Number.MAX_SAFE_INTEGER && magnitude < 1e21;
}

/** A character that a JSON string must escape or reject: `"`, `\`, U+0000-U+001F, or a surrogate. */
const NEEDS_ESCAPE = /[\u0000-\u001f"\\\ud800-\udfff]/;

/** A surrogate code unit (paired or lone). */
const SURROGATE = /[\ud800-\udfff]/;

/**
 * Whether the UTF-16 code units of `text` contain a surrogate code unit that
 * is not part of an adjacent high/low pair (PEL 2.2 rule 5).
 */
export function hasLoneSurrogate(text: string): boolean {
  if (!SURROGATE.test(text)) {
    return false;
  }
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit < 0xd800 || unit > 0xdfff) {
      continue;
    }
    if (unit > 0xdbff) {
      return true; // a low surrogate not preceded by a high one
    }
    const next = i + 1 < text.length ? text.charCodeAt(i + 1) : 0;
    if (next < 0xdc00 || next > 0xdfff) {
      return true;
    }
    i++;
  }
  return false;
}

/**
 * The canonical JSON text of the string `text`, or `null` when it contains a
 * lone surrogate. Text with nothing to escape is emitted raw; otherwise the
 * escaping is `JSON.stringify`'s, which for well-formed text is exactly the
 * PEL 2.1 escaping (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, `\u00xx` in
 * lowercase hex for the other control characters, everything else raw).
 */
export function serializeStringFast(text: string): string | null {
  if (!NEEDS_ESCAPE.test(text)) {
    return '"' + text + '"';
  }
  if (hasLoneSurrogate(text)) {
    return null;
  }
  return JSON.stringify(text);
}

/** Whether `value` is a plain object (prototype `Object.prototype` or `null`). */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * The canonical JSON text of `value`, where `depth` is the nesting depth a
 * container at this position has (1 for the top-level value), or `null`
 * when `pel.canonicalize` would reject the value.
 */
export function serializeFast(value: unknown, depth: number): string | null {
  switch (typeof value) {
    case 'string':
      return serializeStringFast(value);
    case 'number':
      if (!Number.isFinite(value) || isUnsafeIntegralNumber(value)) {
        return null;
      }
      return value === 0 ? '0' : String(value);
    case 'boolean':
      return value ? 'true' : 'false';
    case 'bigint':
      if (value < -MAX_SAFE_BIGINT || value > MAX_SAFE_BIGINT) {
        return null;
      }
      return value.toString();
    case 'object':
      break;
    default:
      return null;
  }
  if (value === null) {
    return 'null';
  }
  if (depth > MAX_DEPTH) {
    return null; // too deep, or a cycle
  }
  if (Array.isArray(value)) {
    const n = value.length;
    if (n === 0) {
      return '[]';
    }
    let out = '[';
    for (let i = 0; i < n; i++) {
      const item = serializeFast(value[i], depth + 1);
      if (item === null) {
        return null;
      }
      out += i === 0 ? item : ',' + item;
    }
    return out + ']';
  }
  if (!isPlainObject(value)) {
    return null;
  }
  // Default sort order is by UTF-16 code units, the RFC 8785 member order.
  const keys = Object.keys(value).sort();
  const n = keys.length;
  if (n === 0) {
    return '{}';
  }
  let out = '{';
  for (let i = 0; i < n; i++) {
    const member = serializeMemberFast(keys[i], value[keys[i]], depth + 1);
    if (member === null) {
      return null;
    }
    out += i === 0 ? member : ',' + member;
  }
  return out + '}';
}

/**
 * The canonical `"name":value` text of one object member whose value sits at
 * `depth`, or `null` when `pel.canonicalize` would reject it.
 */
export function serializeMemberFast(key: string, value: unknown, depth: number): string | null {
  const name = serializeStringFast(key);
  if (name === null) {
    return null;
  }
  const text = serializeFast(value, depth);
  return text === null ? null : name + ':' + text;
}

/** H(b) (PEL 3.1) of the UTF-8 encoding of `text`. */
export function hashText(text: string): string {
  return 'sha256:' + createHash('sha256').update(text, 'utf8').digest('hex');
}
