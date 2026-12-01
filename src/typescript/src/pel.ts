/**
 * PEL module: RFC 8785 (JSON Canonicalization Scheme) canonicalization plus
 * the PEL hashing helpers and the Ed25519 key identifier.
 *
 * This is the TypeScript counterpart of `src/python/hornet_cpl/pel.py`; both
 * modules MUST produce identical bytes and hash values for the same values
 * (spec: docs/specs/PEL.md sections 2, 3 and 4.2).
 */

import { createHash, createHmac } from 'node:crypto';
import {
  hasLoneSurrogate as hasLoneSurrogateFast,
  isUnsafeIntegralNumber,
  serializeFast,
} from './jcs';

/**
 * Maximum nesting depth accepted by {@link canonicalize} (CPL section 4.4,
 * `max_nesting_depth`): a scalar has depth 0, an array or object has depth 1
 * plus the largest depth of its elements or member values, so an empty
 * array or object has depth 1. Depth exactly `MAX_NESTING_DEPTH` (256) is
 * accepted; deeper values are rejected with a RangeError before any stack
 * overflow can occur.
 */
export const MAX_NESTING_DEPTH = 256;

/**
 * H(empty byte string) (PEL section 3.1).
 */
export const EMPTY_HASH = 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

const MAX_SAFE_INTEGER = 2 ** 53 - 1;

/** A frame of the explicit serialization stack: an open array. */
interface ArrayFrame {
  kind: 'array';
  items: unknown[];
  index: number;
  first: boolean;
}

/** A frame of the explicit serialization stack: an open object. */
interface ObjectFrame {
  kind: 'object';
  entries: [string, unknown][];
  index: number;
  first: boolean;
}

type Frame = ArrayFrame | ObjectFrame;

/**
 * Whether the UTF-16 code units of `text` contain a surrogate code unit that
 * is not part of an adjacent high/low pair (PEL 2.2 rule 5).
 */
function hasLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit < 0xd800 || unit > 0xdfff) {
      continue;
    }
    if (unit <= 0xdbff) {
      const next = i + 1 < text.length ? text.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        return true;
      }
      i++;
    } else if (i > 0) {
      const prev = text.charCodeAt(i - 1);
      if (prev < 0xd800 || prev > 0xdbff) {
        return true;
      }
    } else {
      return true;
    }
  }
  return false;
}

/**
 * Serialize `text` with ECMAScript `JSON.stringify` escaping: only `"`,
 * `\\` and U+0000-U+001F are escaped, using the short forms `\b`, `\f`,
 * `\n`, `\r` and `\t` where they exist and `\u00xx` (lowercase hex)
 * otherwise; every other character, including U+2028/U+2029 and non-ASCII
 * characters, is emitted raw. A lone surrogate raises RangeError.
 */
function serializeString(text: string): string {
  if (hasLoneSurrogate(text)) {
    throw new RangeError('string contains a lone surrogate and is not allowed');
  }
  let out = '"';
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit === 0x22) {
      out += '\\"';
    } else if (unit === 0x5c) {
      out += '\\\\';
    } else if (unit < 0x20) {
      switch (unit) {
        case 0x08:
          out += '\\b';
          break;
        case 0x0c:
          out += '\\f';
          break;
        case 0x0a:
          out += '\\n';
          break;
        case 0x0d:
          out += '\\r';
          break;
        case 0x09:
          out += '\\t';
          break;
        default:
          out += '\\u' + unit.toString(16).padStart(4, '0');
          break;
      }
    } else {
      out += text.charAt(i);
    }
  }
  return out + '"';
}

/**
 * Whether `value` is a plain object (own prototype `Object.prototype` or
 * `null`), as opposed to an array, a class instance or any other exotic
 * object.
 */
function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Whether `value` is an array or a plain object (the only JSON containers
 * accepted by the canonicalizer).
 */
function isContainer(value: unknown): value is unknown[] | Record<string, unknown> {
  return Array.isArray(value) || isPlainObject(value);
}

/**
 * Validate one non-container value: `undefined` and unsupported types raise
 * TypeError; NaN, Infinity, -Infinity, bigints outside
 * -(2^53-1)..2^53-1 and strings with a lone surrogate raise RangeError.
 */
function assertScalar(value: unknown, where: string): void {
  if (value === undefined) {
    throw new TypeError(`unsupported value type undefined in ${where}`);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new RangeError(`non-finite number ${String(value)} is not allowed`);
    }
    if (isUnsafeIntegralNumber(value)) {
      throw new RangeError(
        `number ${String(value)} canonicalizes to an integer outside +/-(${MAX_SAFE_INTEGER})`,
      );
    }
    return;
  }
  if (typeof value === 'bigint') {
    if (value < -MAX_SAFE_INTEGER || value > MAX_SAFE_INTEGER) {
      throw new RangeError(`bigint ${value.toString()} is outside +/-(${MAX_SAFE_INTEGER})`);
    }
    return;
  }
  if (typeof value === 'string') {
    if (hasLoneSurrogate(value)) {
      throw new RangeError('string contains a lone surrogate and is not allowed');
    }
    return;
  }
  if (value === null || typeof value === 'boolean') {
    return;
  }
  throw new TypeError(`unsupported value type ${typeof value} in ${where}`);
}

/**
 * The nesting depth of `value` (CPL 4.4): 0 for a scalar, 1 plus the largest
 * depth of the elements or member values for an array or object. Computed
 * iteratively so arbitrarily deep structures cannot exhaust the call stack.
 */
function depthOf(value: unknown): number {
  if (!isContainer(value)) {
    return 0;
  }
  const stack: [unknown, number][] = [[value, 1]];
  let depth = 0;
  while (stack.length > 0) {
    const [v, d] = stack.pop() as [unknown, number];
    if (d > MAX_NESTING_DEPTH) {
      // Too deep, or a cycle (whose path depth grows without bound).
      return d;
    }
    if (d > depth) {
      depth = d;
    }
    if (Array.isArray(v)) {
      for (const x of v) {
        if (isContainer(x)) {
          stack.push([x, d + 1]);
        }
      }
    } else {
      for (const x of Object.values(v as Record<string, unknown>)) {
        if (isContainer(x)) {
          stack.push([x, d + 1]);
        }
      }
    }
  }
  return depth;
}

/**
 * Validate every value in `value` (types per {@link assertScalar}, no
 * duplicate-key check needed: plain objects cannot hold duplicates)
 * iteratively, so deep structures cannot exhaust the call stack.
 */
function validateValue(value: unknown, where: string): void {
  const stack: unknown[] = [value];
  while (stack.length > 0) {
    const v = stack.pop() as unknown;
    if (Array.isArray(v)) {
      stack.push(...v);
      continue;
    }
    if (isPlainObject(v)) {
      stack.push(...Object.values(v));
      continue;
    }
    assertScalar(v, where);
  }
}

/**
 * Serialize a scalar (null, boolean, finite number, bigint or string) to
 * its canonical JSON text.
 */
function serializeScalar(value: unknown): string {
  if (value === null) {
    return 'null';
  }
  if (typeof value === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (typeof value === 'number') {
    if (Object.is(value, -0)) {
      return '0';
    }
    return String(value);
  }
  if (typeof value === 'bigint') {
    return value.toString();
  }
  return serializeString(value as string);
}

/**
 * Serialize `value` (an array or plain object) and every nested value to
 * canonical JSON text with an explicit stack, so values far deeper than the
 * engine call stack cannot cause a stack overflow. `value` must already
 * have passed {@link depthOf} and {@link validateValue}.
 */
function serializeContainer(value: unknown): string {
  const parts: string[] = [];
  const stack: Frame[] = [];

  const open = (v: unknown): void => {
    if (Array.isArray(v)) {
      parts.push('[');
      if (v.length === 0) {
        parts.push(']');
        return;
      }
      stack.push({ kind: 'array', items: v, index: 0, first: true });
    } else {
      const entries = Object.entries(v as Record<string, unknown>).sort((a, b) =>
        a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0,
      );
      parts.push('{');
      if (entries.length === 0) {
        parts.push('}');
        return;
      }
      stack.push({ kind: 'object', entries, index: 0, first: true });
    }
  };

  open(value);
  while (stack.length > 0) {
    const frame = stack[stack.length - 1];
    const length = frame.kind === 'array' ? frame.items.length : frame.entries.length;
    if (frame.index >= length) {
      parts.push(frame.kind === 'array' ? ']' : '}');
      stack.pop();
      continue;
    }
    if (frame.first) {
      frame.first = false;
    } else {
      parts.push(',');
    }
    const entry: [string, unknown] =
      frame.kind === 'array' ? ['', frame.items[frame.index]] : frame.entries[frame.index];
    if (frame.kind === 'object') {
      parts.push(serializeString(entry[0]) + ':');
    }
    frame.index += 1;
    const item = entry[1];
    if (isContainer(item)) {
      open(item);
    } else {
      parts.push(serializeScalar(item));
    }
  }
  return parts.join('');
}

/**
 * Return the RFC 8785 canonical JSON serialization of `value` as UTF-8
 * bytes, byte-identical to the Python reference canonicalizer for the same
 * value (spec: docs/specs/PEL.md section 2).
 *
 * Accepted types: `null`, `boolean`, finite `number`, `bigint` within
 * -(2^53-1)..2^53-1, `string`, `Array` and plain objects (prototype
 * `Object.prototype` or `null`); anything else raises TypeError. Object
 * members are sorted by UTF-16 code units (plain `<` comparison of JS
 * strings, never locale comparison), no whitespace is emitted, strings are
 * escaped exactly like `JSON.stringify`, finite numbers are serialized with
 * ECMAScript Number-to-String (`-0` becomes `0`), and `true`, `false` and
 * `null` are serialized as literals; the output is UTF-8.
 *
 * Raises RangeError for NaN, Infinity and -Infinity, for bigints outside
 * -(2^53-1)..2^53-1, for strings or member names containing a lone
 * surrogate, and when the nesting depth exceeds `MAX_NESTING_DEPTH` (depth
 * exactly `MAX_NESTING_DEPTH` is accepted; the depth is checked before
 * descending, so 100000 levels or a self-referencing array raise that
 * RangeError rather than a stack overflow).
 */
export function canonicalize(value: unknown): Buffer {
  // Fast path: one validating pass that writes the same text; any value it
  // does not accept goes through the reference path below, which throws the
  // documented error.
  const fast = serializeFast(value, 1);
  if (fast !== null) {
    return Buffer.from(fast, 'utf8');
  }
  const depth = depthOf(value);
  if (depth > MAX_NESTING_DEPTH) {
    throw new RangeError(`nesting depth ${depth} exceeds max_nesting_depth ${MAX_NESTING_DEPTH}`);
  }
  validateValue(value, 'value');
  const text = isContainer(value) ? serializeContainer(value) : serializeScalar(value);
  return Buffer.from(text, 'utf8');
}

/**
 * H(b) (PEL section 3.1): `"sha256:"` followed by the 64 lowercase
 * hexadecimal digits of the SHA-256 (FIPS 180-4) digest of `data`.
 */
export function hashBytes(data: Uint8Array): string {
  return 'sha256:' + createHash('sha256').update(data).digest('hex');
}

/**
 * integrity.content_hash (PEL section 3.2): H(the exact bytes of the output
 * content). Bytes are hashed exactly; a string is hashed as its exact UTF-8
 * encoding with no normalization. A string containing a lone surrogate
 * raises RangeError; any other type raises TypeError.
 */
export function contentHash(content: Uint8Array | string): string {
  if (typeof content === 'string') {
    if (hasLoneSurrogateFast(content)) {
      throw new RangeError('string contains a lone surrogate and is not allowed');
    }
    return hashBytes(Buffer.from(content, 'utf8'));
  }
  if (content instanceof Uint8Array) {
    return hashBytes(content);
  }
  throw new TypeError('content must be a Uint8Array or a string');
}

/**
 * integrity.parameters_hash (PEL section 3.3): H(JCS(parameters)) of the
 * object exactly as it appears in the record; `undefined` or `null` give
 * EMPTY_HASH. A non-plain-object `parameters` raises TypeError.
 */
export function parametersHash(parameters?: Record<string, unknown> | null): string {
  if (parameters === undefined || parameters === null) {
    return EMPTY_HASH;
  }
  if (!isPlainObject(parameters)) {
    throw new TypeError('parameters must be a plain object');
  }
  return hashBytes(canonicalize(parameters));
}

/**
 * Store `value` on `target` under `key` as an own enumerable data property.
 *
 * A plain assignment (`target[key] = value`) would invoke the inherited
 * `__proto__` accessor of `Object.prototype` for a member named
 * `__proto__`, silently dropping the member (and, for object values,
 * replacing the target's prototype); names such as `constructor`,
 * `prototype`, `toString`, `hasOwnProperty`, `valueOf` and
 * `__defineGetter__` must be stored the same way to stay ordinary members.
 * Member names are data (PEL 2.3: every member of the parsed value is
 * hashed), so every copy made by this module defines properties this way.
 */
function setMember(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

/**
 * integrity.record_hash (PEL section 3.4): H(JCS(R')) where R' is `record`
 * with exactly the two members `integrity.record_hash` and
 * `integrity.signature` deleted (integrity itself, with content_hash, is
 * kept; every other member, including extensions and unknown members, is
 * covered). The argument is not mutated; only shallow copies are made.
 * Member names are data: a member named `__proto__` (created as an
 * ordinary own property by `JSON.parse`) or any other name inherited from
 * `Object.prototype` (`constructor`, `toString`, ...) is copied into R'
 * exactly like any other member. Raises TypeError when `record` is not a
 * plain object or when `integrity` is present and not a plain object.
 */
export function recordHash(record: Record<string, unknown>): string {
  if (!isPlainObject(record)) {
    throw new TypeError('record must be a plain object');
  }
  const integrity = record.integrity;
  if (integrity !== undefined && !isPlainObject(integrity)) {
    throw new TypeError('integrity must be a plain object');
  }
  const reduced: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    if (key === 'integrity') {
      const kept: Record<string, unknown> = {};
      for (const [ik, iv] of Object.entries(integrity as Record<string, unknown>)) {
        if (ik !== 'record_hash' && ik !== 'signature') {
          setMember(kept, ik, iv);
        }
      }
      setMember(reduced, 'integrity', kept);
    } else {
      setMember(reduced, key, value);
    }
  }
  return hashBytes(canonicalize(reduced));
}

/**
 * system_prompt_hash / input_hash (PEL section 3.6). Without `key` (mode
 * `sha256`): H(the UTF-8 bytes of `prompt` exactly). With `key` (mode
 * `hmac-sha256`): `"hmac-sha256:"` followed by the 64 lowercase hexadecimal
 * digits of HMAC-SHA256 (RFC 2104 with SHA-256) keyed with `key`, over the
 * same bytes. A `key` shorter than 32 bytes raises RangeError.
 */
export function promptHash(prompt: Uint8Array | string, key?: Uint8Array): string {
  const bytes =
    typeof prompt === 'string'
      ? (() => {
          if (hasLoneSurrogateFast(prompt)) {
            throw new RangeError('string contains a lone surrogate and is not allowed');
          }
          return Buffer.from(prompt, 'utf8');
        })()
      : prompt instanceof Uint8Array
        ? prompt
        : (() => {
            throw new TypeError('prompt must be a Uint8Array or a string');
          })();
  if (key === undefined) {
    return hashBytes(bytes);
  }
  if (!(key instanceof Uint8Array)) {
    throw new TypeError('key must be a Uint8Array');
  }
  if (key.byteLength < 32) {
    throw new RangeError('key must be at least 32 bytes');
  }
  return 'hmac-sha256:' + createHmac('sha256', key).update(bytes).digest('hex');
}

/**
 * integrity.signature.key_id (PEL section 4.2): `"ed25519:"` followed by
 * base64url without padding of SHA-256(`publicKey`), so a key_id has 51
 * characters in total. `publicKey` must be a Uint8Array of exactly 32 bytes
 * (the Ed25519 public key encoding of RFC 8032 section 5.1.5) or
 * RangeError/TypeError is raised.
 */
export function keyId(publicKey: Uint8Array): string {
  if (!(publicKey instanceof Uint8Array)) {
    throw new TypeError('publicKey must be a Uint8Array');
  }
  if (publicKey.byteLength !== 32) {
    throw new RangeError('publicKey must be exactly 32 bytes');
  }
  return 'ed25519:' + createHash('sha256').update(publicKey).digest('base64url');
}
