/**
 * Pinned-key trust for HORNET CPL (v0.2, decision D4).
 *
 * Trust comes only from a key file supplied by the verifier (PEL 5.1): a JSON
 * array of entries, each pinning one Ed25519 public key addressed by its
 * stable `key_id` and optionally bound to a `signer_id` and a validity
 * window. Keys carried inside records or bundles do not confer trust.
 *
 * `key_id` uses the derivation of `keyId` from `./pel`
 * (`"ed25519:" + base64url-without-padding(SHA-256(public_key))` over the
 * full 43-character digest); {@link TrustStore.add} enforces that a pinned
 * key's declared key_id matches the derived one and that the key is a
 * canonical point encoding that is not small-order (PEL 4.6).
 */

import { isUnsafeIntegralNumber } from './jcs';
import { keyId as pelKeyId, MAX_NESTING_DEPTH } from './pel';
import { b64urlDecode, InvalidKeyFileError, isCanonicalPoint, isSmallOrder } from './signing';

// The members a key file entry may carry (PEL 5.1); anything else fails the
// file.
const KEY_FILE_FIELDS = new Set([
  'key_id',
  'algorithm',
  'public_key',
  'signer_id',
  'not_before',
  'not_after',
]);

// Largest integer literal accepted by the strict parser (PEL 2.2, rule 4).
const MAX_SAFE_INT = 2 ** 53 - 1;

// CPL 3.1 timestamp rule: RFC 3339 UTC, exactly three fractional digits.
const TIMESTAMP_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;

const DAYS_IN_MONTH = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/** Whether `text` is a valid CPL 3.1 timestamp (shape and real date/time). */
function isValidTimestamp(text: unknown): boolean {
  if (typeof text !== 'string' || !TIMESTAMP_RE.test(text)) {
    return false;
  }
  const year = Number(text.slice(0, 4));
  const month = Number(text.slice(5, 7));
  const day = Number(text.slice(8, 10));
  const hour = Number(text.slice(11, 13));
  const minute = Number(text.slice(14, 16));
  const second = Number(text.slice(17, 19));
  if (month < 1 || month > 12 || year < 1) {
    return false;
  }
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const days = DAYS_IN_MONTH[month - 1] + (month === 2 && leap ? 1 : 0);
  if (day < 1 || day > days || hour > 23 || minute > 59 || second > 59) {
    return false;
  }
  return true;
}

/**
 * A pinned Ed25519 public key with an optional validity window (PEL 5.1).
 *
 * Attributes:
 * - `keyId`: stable key identifier
 *   (`"ed25519:" + base64url-without-padding(SHA-256(raw))`, the full
 *   43-character digest, so 51 characters total). Must match the public
 *   key; enforced by {@link TrustStore.add}.
 * - `publicKey`: base64url-encoded (without padding) raw 32-byte Ed25519
 *   public key.
 * - `notBefore`: optional earliest time the key is valid (CPL 3.1 timestamp).
 * - `notAfter`: optional latest time the key is valid (CPL 3.1 timestamp,
 *   inclusive).
 * - `signerId`: optional `signer_id` this key may sign as (PEL 5.1); when
 *   pinned, verification fails otherwise.
 */
export interface PinnedKey {
  readonly keyId: string;
  readonly publicKey: string;
  readonly signerId?: string;
  readonly notBefore?: string;
  readonly notAfter?: string;
}

/**
 * Key-id -> public-key lookups (the TypeScript twin of Python's
 * `hornet_cpl.trust.KeyResolver` protocol).
 *
 * Implementations return the base64url raw (32-byte) Ed25519 public key for
 * a key_id, or `null` if the key is unknown or outside its validity window.
 * {@link TrustStore} implements it; `verifySignature` accepts any object
 * implementing it (see there for how a resolver is consulted).
 */
export interface KeyResolver {
  /**
   * Return the base64url public key for `keyId`, or `null`.
   *
   * @param keyId - the key identifier to look up
   * @param at - optional reference time (a `Date` or a CPL 3.1 timestamp
   *   string). When given, the key's validity window is honoured; when
   *   omitted (or `null`), windows are ignored.
   * @returns the base64url raw public key, or `null`
   */
  resolve(keyId: string, at?: Date | string | null): string | null;
}

/**
 * Convert the `at` argument of {@link TrustStore.resolve} into epoch
 * milliseconds.
 *
 * A `Date` must be valid; a string must be a CPL 3.1 timestamp. A `Date` is
 * always an absolute instant, so the timezone-unaware rejection of Python's
 * `resolve` has no counterpart here; an invalid `Date` or a malformed string
 * is rejected instead.
 *
 * @throws {RangeError} if `at` is an invalid `Date` or not a CPL 3.1
 *   timestamp string
 * @throws {TypeError} if `at` is neither a `Date` nor a string
 */
function atMillis(at: Date | string): number {
  if (at instanceof Date) {
    const ms = at.getTime();
    if (Number.isNaN(ms)) {
      throw new RangeError('at must be a valid Date, got Invalid Date');
    }
    return ms;
  }
  if (typeof at === 'string') {
    if (!isValidTimestamp(at)) {
      throw new RangeError(`at must be a CPL 3.1 timestamp, got ${JSON.stringify(at)}`);
    }
    return timestampMillis(at);
  }
  throw new TypeError(`at must be a Date or a string, got ${at === null ? 'null' : typeof at}`);
}

/**
 * Epoch milliseconds of a valid CPL 3.1 timestamp (always UTC, exactly three
 * fractional digits), matching Python's
 * `datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")` in UTC.
 */
function timestampMillis(text: string): number {
  // setUTCFullYear, not Date.UTC: Date.UTC maps years 0 to 99 to 1900 to
  // 1999, while CPL 3.1 (and Python's datetime) allow years 0001 to 0099.
  const date = new Date(0);
  date.setUTCFullYear(
    Number(text.slice(0, 4)),
    Number(text.slice(5, 7)) - 1,
    Number(text.slice(8, 10)),
  );
  date.setUTCHours(
    Number(text.slice(11, 13)),
    Number(text.slice(14, 16)),
    Number(text.slice(17, 19)),
    Number(text.slice(20, 23)),
  );
  return date.getTime();
}

/**
 * Strictly decode a public key (PEL 4.4) and enforce the 4.6 point rules.
 *
 * @param publicKey - the candidate public key (unpadded base64url)
 * @returns the 32-byte raw public key
 * @throws {RangeError} if the key is not strict base64url of 32 bytes, is
 *   not a canonical point encoding, or matches the small-order table
 */
function validatePublicKey(publicKey: unknown): Buffer {
  if (typeof publicKey !== 'string') {
    throw new RangeError(
      `public_key must be a string, got ${publicKey === null ? 'null' : typeof publicKey}`,
    );
  }
  let raw: Buffer;
  try {
    raw = b64urlDecode(publicKey, 32);
  } catch (err) {
    throw new RangeError(
      `public_key fails strict decoding: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!isCanonicalPoint(raw)) {
    throw new RangeError('public_key is not a canonical Ed25519 point encoding');
  }
  if (isSmallOrder(raw)) {
    throw new RangeError('public_key matches the small-order table of PEL 4.6');
  }
  return raw;
}

/**
 * In-memory store of pinned Ed25519 public keys, keyed by key_id.
 *
 * Implements {@link KeyResolver}. Pinned keys may carry a validity window
 * and a pinned `signer_id`; {@link TrustStore.get} ignores validity windows
 * (PEL 5.2, step 9) -- window and signer checks are the verifier's job
 * (steps 10 to 11) in `verifySignature` -- while {@link TrustStore.resolve}
 * honours the window when a reference time is given.
 *
 * Load a verifier-supplied key file (PEL 5.1) with {@link loadKeyFile}.
 */
export class TrustStore implements KeyResolver {
  #keys = new Map<string, PinnedKey>();

  /** Number of pinned keys. */
  get size(): number {
    return this.#keys.size;
  }

  /**
   * Pin a public key in the store.
   *
   * @param key - the pinned key to add
   * @throws {TypeError} if `key` is not an object
   * @throws {RangeError} if `key.publicKey` is not strict base64url of
   *   32 bytes, is not a canonical point encoding or matches the
   *   small-order table of PEL 4.6, if `key.keyId` is missing or does not
   *   match the key_id derived from `key.publicKey`, if `notBefore`/
   *   `notAfter` is not a valid CPL 3.1 timestamp or `notBefore` is later
   *   than `notAfter`, or if `key.keyId` is already pinned
   */
  add(key: PinnedKey): void {
    if (typeof key !== 'object' || key === null) {
      throw new TypeError(`expected object, got ${key === null ? 'null' : typeof key}`);
    }
    const raw = validatePublicKey(key.publicKey);
    const derivedKeyId = pelKeyId(raw);
    if (typeof key.keyId !== 'string' || key.keyId !== derivedKeyId) {
      throw new RangeError(
        `key_id ${JSON.stringify(key.keyId)} does not match the derived key_id ` +
          `${derivedKeyId} for the given public key`,
      );
    }
    if (key.notBefore !== undefined && !isValidTimestamp(key.notBefore)) {
      throw new RangeError(
        `notBefore is not a valid CPL 3.1 timestamp: ${JSON.stringify(key.notBefore)}`,
      );
    }
    if (key.notAfter !== undefined && !isValidTimestamp(key.notAfter)) {
      throw new RangeError(
        `notAfter is not a valid CPL 3.1 timestamp: ${JSON.stringify(key.notAfter)}`,
      );
    }
    if (key.notBefore !== undefined && key.notAfter !== undefined && key.notBefore > key.notAfter) {
      throw new RangeError('notBefore is later than notAfter');
    }
    if (this.#keys.has(key.keyId)) {
      throw new RangeError(`key_id ${key.keyId} is already pinned`);
    }
    const entry: PinnedKey = {
      keyId: key.keyId,
      publicKey: key.publicKey,
      signerId: key.signerId,
      notBefore: key.notBefore,
      notAfter: key.notAfter,
    };
    this.#keys.set(key.keyId, entry);
  }

  /**
   * Return the pinned key entry for `keyId`, or `undefined`.
   *
   * The lookup is by exact key_id string match and ignores validity windows
   * (PEL 5.2, step 9); window and signer checks are the verifier's job
   * (steps 10 to 11).
   *
   * @param keyId - the key identifier to look up
   * @returns the pinned key entry, or `undefined` when not pinned
   */
  get(keyId: string): PinnedKey | undefined {
    return this.#keys.get(keyId);
  }

  /**
   * The pinned keys whose legacy (v0.1) key identifier is `legacyKeyId`
   * (PEL 4.2, note), sorted by `keyId`.
   *
   * A legacy identifier keeps 96 bits of the key digest, so more than one
   * match is possible in principle; callers treat any count other than one
   * as unresolved. The v0.2 `key_id` of a match is its `keyId`.
   *
   * @param legacyKeyId - the legacy identifier to look for
   * @returns the matching entries (possibly none)
   */
  findLegacy(legacyKeyId: string): PinnedKey[] {
    // Every pinned key_id is derived from its public key, so its first 24
    // characters are the legacy identifier.
    return [...this.#keys.values()]
      .filter((key) => key.keyId.slice(0, 24) === legacyKeyId)
      .sort((a, b) => (a.keyId < b.keyId ? -1 : a.keyId > b.keyId ? 1 : 0));
  }

  /**
   * Whether `keyId` is a pinned key (ignores validity windows).
   *
   * @param keyId - the key identifier to look up
   * @returns true when the key is pinned
   */
  has(keyId: string): boolean {
    return this.#keys.has(keyId);
  }

  /**
   * Return the base64url public key for `keyId`, or `null`.
   *
   * Same semantics as Python's `TrustStore.resolve`: the lookup is by exact
   * key_id string match; when `at` is given, the key is only resolvable
   * while `notBefore <= at <= notAfter` (missing bounds are unbounded; both
   * bounds inclusive, PEL 5.1). When `at` is omitted or `null`, validity
   * windows are ignored.
   *
   * @param keyId - the key identifier to look up
   * @param at - optional reference time: a `Date` or a CPL 3.1 timestamp
   *   string (`YYYY-MM-DDTHH:MM:SS.mmmZ`)
   * @returns the base64url raw Ed25519 public key, or `null` if the key is
   *   unknown or outside its validity window at `at`
   * @throws {RangeError} if `at` is an invalid `Date` or a string that is
   *   not a CPL 3.1 timestamp (Python raises `ValueError` for a
   *   timezone-unaware `at`)
   * @throws {TypeError} if `at` is neither a `Date`, a string nor `null`
   */
  resolve(keyId: string, at?: Date | string | null): string | null {
    // The reference time is validated before the lookup, as in Python.
    const atMs = at === undefined || at === null ? null : atMillis(at);

    const key = this.#keys.get(keyId);
    if (key === undefined) {
      return null;
    }

    if (atMs !== null) {
      if (key.notBefore !== undefined && atMs < timestampMillis(key.notBefore)) {
        return null;
      }
      if (key.notAfter !== undefined && atMs > timestampMillis(key.notAfter)) {
        return null;
      }
    }

    return key.publicKey;
  }
}

/**
 * Return the maximum container nesting depth of a JSON text.
 *
 * Counts `[`/`{` outside of string literals in a single pass, so it never
 * recurses and cannot fail on a deep document (PEL 2.2: the depth check runs
 * before parsing). A syntax error in the text does not matter here: the depth
 * scan is best-effort, and a malformed document is rejected later anyway.
 *
 * @param text - the JSON text to scan
 * @returns the maximum nesting depth (0 for a document without containers)
 */
function scanMaxDepth(text: string): number {
  let depth = 0;
  let maxDepth = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
    } else if (ch === '"') {
      inString = true;
    } else if (ch === '[' || ch === '{') {
      depth += 1;
      if (depth > maxDepth) {
        maxDepth = depth;
      }
    } else if (ch === ']' || ch === '}') {
      depth -= 1;
    }
  }
  return maxDepth;
}

/** Reject a lone surrogate in a string (PEL 2.2, rule 5). */
function checkLoneSurrogates(value: unknown, path: string): void {
  if (typeof value === 'string') {
    for (const ch of value) {
      const code = ch.codePointAt(0) as number;
      if (code >= 0xd800 && code <= 0xdfff) {
        throw new InvalidKeyFileError(
          `lone surrogate U+${code.toString(16).toUpperCase().padStart(4, '0')} at ${path || '/'}`,
        );
      }
    }
  } else if (Array.isArray(value)) {
    value.forEach((item, i) => checkLoneSurrogates(item, `${path}/${i}`));
  } else if (typeof value === 'object' && value !== null) {
    for (const [k, item] of Object.entries(value as Record<string, unknown>)) {
      checkLoneSurrogates(k, `${path}/${k}`);
      checkLoneSurrogates(item, `${path}/${k}`);
    }
  }
}

/**
 * A strict JSON parse failure.
 *
 * Attributes:
 * - `message`: a human-readable description of the failure.
 */
class StrictJsonError extends Error {
  /**
   * Build a strict JSON parse error.
   *
   * @param message - a human-readable description of the failure
   */
  constructor(message: string) {
    super(message);
    this.name = 'StrictJsonError';
  }
}

/**
 * A strict JSON parser per PEL 2.2.
 *
 * Enforces, in addition to the JSON grammar: no duplicate object member
 * names (rule 2), no non-finite numbers (rule 3), integer literals within
 * `+/- (2**53 - 1)` (rule 4), and no lone surrogates in strings (rule 5).
 * The nesting-depth check (rule 1) runs before parsing, in a non-recursive
 * scan, so a deep document is rejected without any recursion overflow.
 */
class StrictJsonParser {
  private readonly text: string;
  private pos = 0;

  /**
   * Build a strict parser over `text`.
   *
   * @param text - the JSON text to parse
   */
  constructor(text: string) {
    this.text = text;
  }

  /**
   * Parse the text and return the value.
   *
   * @returns the parsed value
   * @throws {StrictJsonError} on any grammar or strictness failure
   */
  parse(): unknown {
    this.skipWs();
    const value = this.parseValue();
    this.skipWs();
    if (this.pos < this.text.length) {
      throw new StrictJsonError(`unexpected trailing content at offset ${this.pos}`);
    }
    checkLoneSurrogates(value, '');
    return value;
  }

  /** Skip insignificant whitespace (RFC 8259 section 2). */
  private skipWs(): void {
    while (this.pos < this.text.length) {
      const ch = this.text[this.pos];
      if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
        this.pos += 1;
      } else {
        break;
      }
    }
  }

  private peek(): string {
    return this.text[this.pos] ?? '';
  }

  private parseValue(): unknown {
    const ch = this.peek();
    if (ch === '{') {
      return this.parseObject();
    }
    if (ch === '[') {
      return this.parseArray();
    }
    if (ch === '"') {
      return this.parseString();
    }
    if (ch === 't') {
      this.parseLiteral('true');
      return true;
    }
    if (ch === 'f') {
      this.parseLiteral('false');
      return false;
    }
    if (ch === 'n') {
      this.parseLiteral('null');
      return null;
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      return this.parseNumber();
    }
    throw new StrictJsonError(`unexpected character ${JSON.stringify(ch)} at offset ${this.pos}`);
  }

  private parseLiteral(literal: string): void {
    if (!this.text.startsWith(literal, this.pos)) {
      throw new StrictJsonError(`invalid literal at offset ${this.pos}`);
    }
    this.pos += literal.length;
  }

  private parseObject(): Record<string, unknown> {
    this.pos += 1; // consume '{'
    const obj: Record<string, unknown> = {};
    this.skipWs();
    if (this.peek() === '}') {
      this.pos += 1;
      return obj;
    }
    for (;;) {
      this.skipWs();
      if (this.peek() !== '"') {
        throw new StrictJsonError(`expected object member name at offset ${this.pos}`);
      }
      const name = this.parseString();
      this.skipWs();
      if (this.peek() !== ':') {
        throw new StrictJsonError(`expected ':' at offset ${this.pos}`);
      }
      this.pos += 1;
      if (name in obj) {
        throw new StrictJsonError(`duplicate member name ${JSON.stringify(name)}`);
      }
      this.skipWs();
      obj[name] = this.parseValue();
      this.skipWs();
      const next = this.peek();
      if (next === ',') {
        this.pos += 1;
        continue;
      }
      if (next === '}') {
        this.pos += 1;
        return obj;
      }
      throw new StrictJsonError(`expected ',' or '}' at offset ${this.pos}`);
    }
  }

  private parseArray(): unknown[] {
    this.pos += 1; // consume '['
    const arr: unknown[] = [];
    this.skipWs();
    if (this.peek() === ']') {
      this.pos += 1;
      return arr;
    }
    for (;;) {
      this.skipWs();
      arr.push(this.parseValue());
      this.skipWs();
      const next = this.peek();
      if (next === ',') {
        this.pos += 1;
        continue;
      }
      if (next === ']') {
        this.pos += 1;
        return arr;
      }
      throw new StrictJsonError(`expected ',' or ']' at offset ${this.pos}`);
    }
  }

  private parseString(): string {
    this.pos += 1; // consume opening '"'
    let out = '';
    for (;;) {
      if (this.pos >= this.text.length) {
        throw new StrictJsonError('unterminated string');
      }
      const ch = this.text[this.pos];
      if (ch === '"') {
        this.pos += 1;
        return out;
      }
      if (ch === '\\') {
        this.pos += 1;
        if (this.pos >= this.text.length) {
          throw new StrictJsonError('unterminated escape sequence');
        }
        const esc = this.text[this.pos];
        this.pos += 1;
        switch (esc) {
          case '"':
            out += '"';
            break;
          case '\\':
            out += '\\';
            break;
          case '/':
            out += '/';
            break;
          case 'b':
            out += '\b';
            break;
          case 'f':
            out += '\f';
            break;
          case 'n':
            out += '\n';
            break;
          case 'r':
            out += '\r';
            break;
          case 't':
            out += '\t';
            break;
          case 'u': {
            const hex = this.text.slice(this.pos, this.pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
              throw new StrictJsonError(`invalid \\u escape at offset ${this.pos}`);
            }
            this.pos += 4;
            const code = parseInt(hex, 16);
            // A low surrogate that does not complete a pair is a lone
            // surrogate (PEL 2.2, rule 5).
            if (code >= 0xdc00 && code <= 0xdfff) {
              throw new StrictJsonError(`lone surrogate U+${hex} in string`);
            }
            if (code >= 0xd800 && code <= 0xdbff) {
              // A high surrogate must be completed by a low-surrogate escape
              // to form a valid pair; anything else is a lone surrogate.
              const pairHex = this.text.slice(this.pos + 2, this.pos + 6);
              if (this.text.startsWith('\\u', this.pos) && /^[0-9a-fA-F]{4}$/.test(pairHex)) {
                const pairCode = parseInt(pairHex, 16);
                if (pairCode >= 0xdc00 && pairCode <= 0xdfff) {
                  this.pos += 6;
                  const combined = 0x10000 + ((code - 0xd800) << 10) + (pairCode - 0xdc00);
                  out += String.fromCodePoint(combined);
                  break;
                }
              }
              throw new StrictJsonError(`lone surrogate U+${hex} in string`);
            }
            out += String.fromCharCode(code);
            break;
          }
          default:
            throw new StrictJsonError(`invalid escape character ${JSON.stringify(esc)}`);
        }
      } else if (ch < ' ') {
        throw new StrictJsonError(
          `control character at offset ${this.pos} must be escaped in a JSON string`,
        );
      } else {
        out += ch;
        this.pos += 1;
      }
    }
  }

  private parseNumber(): number {
    const start = this.pos;
    if (this.peek() === '-') {
      this.pos += 1;
    }
    const first = this.peek();
    if (first === '0') {
      this.pos += 1;
    } else if (first >= '1' && first <= '9') {
      while (
        this.pos < this.text.length &&
        this.text[this.pos] >= '0' &&
        this.text[this.pos] <= '9'
      ) {
        this.pos += 1;
      }
    } else {
      throw new StrictJsonError(`invalid number at offset ${start}`);
    }
    let isInteger = true;
    if (this.peek() === '.') {
      isInteger = false;
      this.pos += 1;
      if (!(this.peek() >= '0' && this.peek() <= '9')) {
        throw new StrictJsonError(`invalid fraction at offset ${start}`);
      }
      while (
        this.pos < this.text.length &&
        this.text[this.pos] >= '0' &&
        this.text[this.pos] <= '9'
      ) {
        this.pos += 1;
      }
    }
    if (this.peek() === 'e' || this.peek() === 'E') {
      isInteger = false;
      this.pos += 1;
      if (this.peek() === '+' || this.peek() === '-') {
        this.pos += 1;
      }
      if (!(this.peek() >= '0' && this.peek() <= '9')) {
        throw new StrictJsonError(`invalid exponent at offset ${start}`);
      }
      while (
        this.pos < this.text.length &&
        this.text[this.pos] >= '0' &&
        this.text[this.pos] <= '9'
      ) {
        this.pos += 1;
      }
    }
    const literal = this.text.slice(start, this.pos);
    // Integer-literal range (PEL 2.2, rule 4): json hands the raw integer
    // literal to a hook, so the magnitude check applies to the literal.
    // Literals of 15 digits or fewer (ignoring the sign) always fit in
    // +/- (2**53 - 1); longer ones are compared with BigInt.
    if (isInteger) {
      const digits = literal.replace('-', '');
      if (digits.length > 15) {
        const magnitude = BigInt(digits);
        if (magnitude > BigInt(MAX_SAFE_INT)) {
          throw new StrictJsonError(`integer literal ${literal} is outside +/-(${MAX_SAFE_INT})`);
        }
      }
    }
    const value = Number(literal);
    // Reject non-finite values (PEL 2.2, rule 3); the grammar above already
    // excludes NaN/Infinity tokens, so only a magnitude overflow (for
    // example 1e400) can remain.
    if (!Number.isFinite(value)) {
      throw new StrictJsonError(`number ${literal} is not finite`);
    }
    // A number that canonicalizes to an integer literal outside the range
    // of rule 4 (for example 1e16) is rejected like that literal.
    if (isUnsafeIntegralNumber(value)) {
      throw new StrictJsonError(`number ${literal} is an integer outside +/-(${MAX_SAFE_INT})`);
    }
    return value;
  }
}

/**
 * Parse `text` per PEL 2.2, raising `InvalidKeyFileError` on any failure.
 */
function strictLoad(text: string): unknown {
  if (text.startsWith('\ufeff')) {
    throw new InvalidKeyFileError('document begins with a byte order mark');
  }
  if (scanMaxDepth(text) > MAX_NESTING_DEPTH) {
    throw new InvalidKeyFileError(`nesting depth exceeds MAX_NESTING_DEPTH (${MAX_NESTING_DEPTH})`);
  }
  let data: unknown;
  try {
    // The parser itself skips only JSON whitespace (space, tab, LF, CR)
    // around the value (PEL 2.2 rule 1); `trim()` would also strip Unicode
    // whitespace such as U+00A0 or U+2028.
    data = new StrictJsonParser(text).parse();
  } catch (err) {
    if (err instanceof InvalidKeyFileError) {
      throw err;
    }
    const message = err instanceof Error ? err.message : String(err);
    throw new InvalidKeyFileError(`invalid JSON: ${message}`);
  }
  return data;
}

/**
 * Validate one key file entry (PEL 5.1) and build its PinnedKey.
 *
 * @param entry - the candidate entry (a parsed JSON value)
 * @returns the pinned key
 * @throws {InvalidKeyFileError} on any rule violation of PEL 5.1
 */
function entryToPinnedKey(entry: unknown): PinnedKey {
  if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
    throw new InvalidKeyFileError(
      `key file entry must be an object, got ${
        Array.isArray(entry) ? 'array' : entry === null ? 'null' : typeof entry
      }`,
    );
  }
  const obj = entry as Record<string, unknown>;
  const unknown = Object.keys(obj).filter((k) => !KEY_FILE_FIELDS.has(k));
  if (unknown.length > 0) {
    throw new InvalidKeyFileError(
      `key file entry has unknown members: ${JSON.stringify([...unknown].sort())}`,
    );
  }

  for (const field of ['key_id', 'algorithm', 'public_key'] as const) {
    if (!(field in obj) || obj[field] === null) {
      throw new InvalidKeyFileError(`key file entry lacks required member '${field}'`);
    }
  }

  const keyId = obj['key_id'];
  const algorithm = obj['algorithm'];
  const publicKey = obj['public_key'];
  if (typeof keyId !== 'string' || keyId === '') {
    throw new InvalidKeyFileError("key file member 'key_id' must be a non-empty string");
  }
  if (algorithm !== 'ed25519') {
    throw new InvalidKeyFileError(`algorithm must be 'ed25519', got ${JSON.stringify(algorithm)}`);
  }
  if (typeof publicKey !== 'string' || publicKey === '') {
    throw new InvalidKeyFileError("key file member 'public_key' must be a non-empty string");
  }

  let signerId: string | undefined;
  const rawSignerId: unknown = obj['signer_id'];
  if ('signer_id' in obj) {
    // A present member must be a non-empty string; `null` is a wrong type,
    // not an abbreviation for "absent" (PEL 5.1).
    if (typeof rawSignerId !== 'string' || rawSignerId === '') {
      throw new InvalidKeyFileError("key file member 'signer_id' must be a non-empty string");
    }
    signerId = rawSignerId;
  }

  let notBefore: string | undefined;
  const rawNotBefore: unknown = obj['not_before'];
  if (rawNotBefore !== undefined) {
    // A present member must be a CPL 3.1 timestamp string; `null` is a
    // rejected value, not an abbreviation for "absent".
    if (typeof rawNotBefore !== 'string' || !isValidTimestamp(rawNotBefore)) {
      throw new InvalidKeyFileError(
        `key file member 'not_before' must be a CPL 3.1 timestamp ` +
          `(YYYY-MM-DDTHH:MM:SS.mmmZ), got ${JSON.stringify(rawNotBefore)}`,
      );
    }
    notBefore = rawNotBefore;
  }
  let notAfter: string | undefined;
  const rawNotAfter: unknown = obj['not_after'];
  if (rawNotAfter !== undefined) {
    if (typeof rawNotAfter !== 'string' || !isValidTimestamp(rawNotAfter)) {
      throw new InvalidKeyFileError(
        `key file member 'not_after' must be a CPL 3.1 timestamp ` +
          `(YYYY-MM-DDTHH:MM:SS.mmmZ), got ${JSON.stringify(rawNotAfter)}`,
      );
    }
    notAfter = rawNotAfter;
  }
  if (notBefore !== undefined && notAfter !== undefined && notBefore > notAfter) {
    throw new InvalidKeyFileError('not_before is later than not_after');
  }

  // Strict decode + point rules, and the derived key_id must match.
  let keyBytes: Buffer;
  try {
    keyBytes = b64urlDecode(publicKey, 32);
  } catch (err) {
    throw new InvalidKeyFileError(
      `public_key fails strict decoding: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!isCanonicalPoint(keyBytes)) {
    throw new InvalidKeyFileError('public_key is not a canonical Ed25519 point encoding');
  }
  if (isSmallOrder(keyBytes)) {
    throw new InvalidKeyFileError('public_key matches the small-order table of PEL 4.6');
  }
  const derived = pelKeyId(keyBytes);
  if (keyId !== derived) {
    throw new InvalidKeyFileError(
      `key_id ${JSON.stringify(keyId)} does not match the derived key_id ${derived} ` +
        'for the given public_key',
    );
  }

  const pinned: PinnedKey = {
    keyId,
    publicKey,
    signerId: signerId,
    notBefore: notBefore,
    notAfter: notAfter,
  };
  return pinned;
}

/**
 * Load a pinned-key trust store from a key file (PEL 5.1).
 *
 * The file is a JSON array of entries; each entry is an object with exactly
 * the members `key_id`, `algorithm`, `public_key` and the optional
 * `signer_id`, `not_before`, `not_after`. Any failure -- not UTF-8, a byte
 * order mark, not exactly one JSON text, nesting depth above
 * `MAX_NESTING_DEPTH`, duplicate member names, `NaN`/`Infinity`, a number
 * outside the finite range, an integer literal outside `+/- (2**53 - 1)`, a
 * lone surrogate, an unknown member, a `null` required member, a `null`
 * `signer_id`/`not_before`/`not_after` (a present optional member with the
 * wrong type, `null` included, is rejected), an
 * empty string, a bad timestamp, a non-array document, a non-object entry, a
 * missing required member, a wrong type or format, an algorithm other than
 * `"ed25519"`, a public key that fails strict decoding or is not 32 bytes, a
 * public key that is not a canonical point encoding or matches the
 * small-order table, a key_id that does not match the derived one, two
 * entries with the same key_id, or `not_before` later than `not_after` --
 * raises {@link InvalidKeyFileError}
 * and nothing else. Timestamps are kept as CPL 3.1 timestamp strings. An
 * empty array (`"[]"`) is valid and trusts nothing.
 *
 * @param data - the key file content as bytes or text
 * @returns a new {@link TrustStore} holding the pinned keys
 * @throws {InvalidKeyFileError} if the file fails any rule of PEL 5.1
 */
export function loadKeyFile(data: Uint8Array | string): TrustStore {
  let text: string;
  if (typeof data === 'string') {
    text = data;
  } else if (data instanceof Uint8Array) {
    // ignoreBOM keeps a leading U+FEFF in the text so strictLoad's BOM
    // rejection (PEL 2.2) can see it; the decoder's default strips it.
    const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
    try {
      text = decoder.decode(data);
    } catch (err) {
      throw new InvalidKeyFileError(
        `key file is not valid UTF-8: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  } else {
    throw new InvalidKeyFileError(
      `key file must be bytes or string, got ${data === null ? 'null' : typeof data}`,
    );
  }

  const document = strictLoad(text);
  if (!Array.isArray(document)) {
    throw new InvalidKeyFileError(
      `key file must be a JSON array of entries, got ${
        document === null ? 'null' : Array.isArray(document) ? 'array' : typeof document
      }`,
    );
  }

  const store = new TrustStore();
  const pinnedKeys = document.map((entry) => entryToPinnedKey(entry));
  const seen = new Set<string>();
  for (const key of pinnedKeys) {
    if (seen.has(key.keyId)) {
      throw new InvalidKeyFileError(`key file has duplicate key_id ${JSON.stringify(key.keyId)}`);
    }
    seen.add(key.keyId);
    store.add(key);
  }
  return store;
}
