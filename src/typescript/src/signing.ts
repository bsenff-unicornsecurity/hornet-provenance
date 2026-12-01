/**
 * Ed25519 signing and verification for HORNET CPL records (PEL sections 4-5).
 *
 * This module is the single source of truth for record signing: it computes
 * the signing input (PEL 4.3), signs it with pure Ed25519 (RFC 8032 section
 * 5.1.6, no pre-hashing, no context), and verifies signatures against the
 * pinned keys of a trust store (PEL 5.1 to 5.4).
 *
 * It is the TypeScript port of `src/python/hornet_cpl/signing.py`; both
 * modules MUST produce identical signatures and verification results for
 * the same input (Ed25519 is deterministic).
 *
 * All hashing and canonicalization is delegated to `./pel` (JCS bytes per
 * RFC 8785); no JSON re-serialization or hash is computed here. Only
 * `node:crypto` (OpenSSL Ed25519) is used for the raw sign/verify calls;
 * all point, scalar and small-order checks of PEL 4.6 run in JavaScript
 * (BigInt) BEFORE `crypto.verify`, because OpenSSL's Ed25519 verification
 * accepts small-order forgeries (a signature whose R is an order-8 point
 * verifies for any message whose `k = SHA-512(R || A || M) mod L` is
 * congruent to 7 mod 8).
 */

import {
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';

import { CanonicalRecord, preparedFor } from './canonical';
import { canonicalize, keyId as pelKeyId, recordHash as pelRecordHash } from './pel';
import type { KeyResolver, PinnedKey, TrustStore } from './trust';

// The order of the Ed25519 prime-order subgroup (PEL 4.6).
const ED25519_P: bigint = 2n ** 255n - 19n;

// d of the twisted Edwards curve, -121665/121666 mod p (RFC 8032 section 3.1).
function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  base = base % mod;
  if (base < 0n) {
    base += mod;
  }
  while (exp > 0n) {
    if (exp & 1n) {
      result = (result * base) % mod;
    }
    base = (base * base) % mod;
    exp >>= 1n;
  }
  return result;
}

const ED25519_D: bigint =
  (((-121665n * modPow(121666n, ED25519_P - 2n, ED25519_P)) % ED25519_P) + ED25519_P) % ED25519_P;

const MASK_255: bigint = (1n << 255n) - 1n;

/**
 * a * b modulo p = 2^255 - 19, partially reduced: the result is congruent
 * to a * b and below 2^256 for inputs below 2^256 (2^255 is congruent to 19),
 * so products can be chained; reduce with `% ED25519_P` at the end.
 */
function fieldMul(a: bigint, b: bigint): bigint {
  let t = a * b;
  t = (t & MASK_255) + 19n * (t >> 255n);
  return (t & MASK_255) + 19n * (t >> 255n);
}

/** x^(2^n) modulo p, partially reduced (see {@link fieldMul}). */
function fieldSquareTimes(x: bigint, n: number): bigint {
  for (let i = 0; i < n; i++) {
    x = fieldMul(x, x);
  }
  return x;
}

/**
 * Euler's criterion: z^((p-1)/2) mod p, which is 1 when z is a non-zero
 * quadratic residue, p - 1 when it is a non-residue and 0 when z is 0. The
 * exponent (p-1)/2 = 2^254 - 10 is reached with the addition chain of the
 * ref10 field inversion (254 squarings and 12 multiplications) instead of
 * square-and-multiply.
 */
function legendre(z: bigint): bigint {
  const z2 = fieldMul(z, z);
  const z9 = fieldMul(z, fieldSquareTimes(z2, 2));
  const z11 = fieldMul(z2, z9);
  const z2_5_1 = fieldMul(z9, fieldMul(z11, z11)); // z^(2^5 - 1)
  const z2_10_1 = fieldMul(fieldSquareTimes(z2_5_1, 5), z2_5_1);
  const z2_20_1 = fieldMul(fieldSquareTimes(z2_10_1, 10), z2_10_1);
  const z2_40_1 = fieldMul(fieldSquareTimes(z2_20_1, 20), z2_20_1);
  const z2_50_1 = fieldMul(fieldSquareTimes(z2_40_1, 10), z2_10_1);
  const z2_100_1 = fieldMul(fieldSquareTimes(z2_50_1, 50), z2_50_1);
  const z2_200_1 = fieldMul(fieldSquareTimes(z2_100_1, 100), z2_100_1);
  const z2_250_1 = fieldMul(fieldSquareTimes(z2_200_1, 50), z2_50_1);
  const z6 = fieldMul(z2, fieldMul(z2, z2));
  // (2^250 - 1) * 2^4 + 6 = 2^254 - 10
  return fieldMul(fieldSquareTimes(z2_250_1, 4), z6) % ED25519_P;
}

const ED25519_KEY_BYTES = 32;
const ED25519_SIG_BYTES = 64;

// The base64url alphabet (RFC 4648 section 5), strict decoding per PEL 4.4.
const B64URL_RE = /^[A-Z0-9a-z_-]*$/;

// The encodings of the points of small order (order 1, 2, 4 or 8), exactly as
// listed in the table of PEL 4.6 (high bit of the last byte cleared).
export const SMALL_ORDER_ENCODINGS: readonly Buffer[] = [
  Buffer.from('0000000000000000000000000000000000000000000000000000000000000000', 'hex'),
  Buffer.from('0100000000000000000000000000000000000000000000000000000000000000', 'hex'),
  Buffer.from('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', 'hex'),
  Buffer.from('c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', 'hex'),
  Buffer.from('ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', 'hex'),
  Buffer.from('edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', 'hex'),
  Buffer.from('eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', 'hex'),
];

// prefix (first 31 bytes) -> last byte (high bit already cleared) of the table
const SMALL_ORDER_PREFIXES = new Map<string, number>();
for (const entry of SMALL_ORDER_ENCODINGS) {
  SMALL_ORDER_PREFIXES.set(entry.subarray(0, 31).toString('hex'), entry[31]);
}

// CPL 3.1 timestamp rule: RFC 3339 UTC, exactly three fractional digits.
const TIMESTAMP_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;

const DAYS_IN_MONTH = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/** DER/SPKI prefix for a raw 32-byte Ed25519 public key (RFC 8032 section 5). */
const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/** DER/PKCS8 prefix for a raw 32-byte Ed25519 seed (RFC 8032 section 5). */
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/**
 * A PEL error carrying its `code` (PEL 2.5 / 5.4) and JSON Pointer `path`.
 *
 * Attributes:
 * - `code`: the error code, for example `"invalid_key_file"`.
 * - `path`: the RFC 6901 JSON Pointer into the document, or `null`.
 */
export class PELError extends Error {
  readonly code: string;
  readonly path: string | null;

  /**
   * Build a PEL error.
   *
   * @param code - the error code (PEL 2.5 / 5.4)
   * @param message - a human-readable message (defaults to the code)
   * @param path - the JSON Pointer of the failure, or `null`
   */
  constructor(code: string, message = '', path: string | null = null) {
    super(message || code);
    this.name = 'PELError';
    this.code = code;
    this.path = path;
  }
}

/**
 * A key file (PEL 5.1) or private key file failed its checks.
 * `code` is always `"invalid_key_file"`.
 */
export class InvalidKeyFileError extends PELError {
  /**
   * Build an invalid key file error.
   *
   * @param message - a human-readable message
   */
  constructor(message: string) {
    super('invalid_key_file', message);
    this.name = 'InvalidKeyFileError';
  }
}

/**
 * The order of the Ed25519 prime-order subgroup (PEL 4.6):
 * `2^252 + 27742317777372353535851937790883648493`.
 */
export const ED25519_L: bigint = 2n ** 252n + 27742317777372353535851937790883648493n;

/**
 * Return the unpadded base64url encoding (RFC 4648 section 5) of `data`.
 *
 * @param data - the bytes to encode
 * @returns the encoding without `=` padding, over `A-Z a-z 0-9 - _`
 * @throws {TypeError} if `data` is not a Uint8Array
 */
export function b64urlEncode(data: Uint8Array): string {
  if (!(data instanceof Uint8Array)) {
    throw new TypeError(`expected Uint8Array, got ${typeName(data)}`);
  }
  return Buffer.from(data).toString('base64url');
}

/**
 * Strictly decode unpadded base64url (PEL 4.4).
 *
 * Fails when any character is outside `A-Z a-z 0-9 - _` (including `=`, `+`,
 * `/`, whitespace and line breaks), when the length is 1 mod 4, when
 * re-encoding the decoded bytes does not reproduce `text` exactly (non-zero
 * trailing bits), or when `length` is given and either the text length or the
 * decoded length disagrees with it (43 characters for 32 bytes, 86
 * characters for 64 bytes).
 *
 * @param text - the unpadded base64url string
 * @param length - the decoded byte length that `text` must encode
 * @returns the decoded bytes
 * @throws {TypeError} if `text` is not a string
 * @throws {RangeError} on any strict-decoding failure
 */
export function b64urlDecode(text: string, length?: number): Buffer {
  if (typeof text !== 'string') {
    throw new TypeError(`expected string, got ${typeName(text)}`);
  }
  if (!B64URL_RE.test(text)) {
    throw new RangeError('base64url text contains characters outside the alphabet');
  }
  if (text.length % 4 === 1) {
    throw new RangeError('base64url text length is 1 mod 4');
  }
  const raw = Buffer.from(text, 'base64url');
  if (raw.toString('base64url') !== text) {
    throw new RangeError('base64url text has non-zero trailing bits');
  }
  if (length !== undefined) {
    const expectedChars = Math.ceil((4 * length) / 3); // ceil(4*length/3), unpadded
    if (text.length !== expectedChars || raw.length !== length) {
      throw new RangeError(
        `base64url text for ${length} bytes must be ${expectedChars} characters`,
      );
    }
  }
  return raw;
}

/**
 * Return True when `encoding` is a canonical Ed25519 point (PEL 4.6).
 *
 * A 32-byte string is a canonical point encoding when its y coordinate (the
 * string with the high bit of the last byte cleared, read little-endian) is
 * less than `p = 2**255 - 19` and it decodes to a curve point per
 * RFC 8032 section 5.1.3. Decoding fails exactly when `y >= p`, when
 * `x**2` is a non-zero quadratic residue of no root, or when `x**2 == 0`
 * with the high bit set (`x == 0` with the sign bit set). The sign bit
 * otherwise only selects which of the two opposite-parity roots the encoding
 * stands for, so it never invalidates a point that exists.
 *
 * @param encoding - the 32-byte candidate encoding
 * @returns true for a canonical encoding, false otherwise (including any
 *   other length)
 * @throws {TypeError} if `encoding` is not a Uint8Array
 */
export function isCanonicalPoint(encoding: Uint8Array): boolean {
  if (!(encoding instanceof Uint8Array)) {
    throw new TypeError(`expected Uint8Array, got ${typeName(encoding)}`);
  }
  if (encoding.length !== 32) {
    return false;
  }
  const signBit = encoding[31] >> 7;
  // Little-endian: encoding[0] is the least significant byte; the high bit
  // of the last byte is the sign bit and does not contribute to y.
  let y = 0n;
  for (let i = 31; i >= 0; i--) {
    y = (y << 8n) | BigInt(i === 31 ? encoding[31] & 0x7f : encoding[i]);
  }
  if (y >= ED25519_P) {
    return false;
  }
  // x**2 = (y**2 - 1) / (d*y**2 + 1)  (mod p). The high bit of the last byte
  // is the sign bit of x; for x**2 != 0 exactly one of the two roots x and -x
  // (opposite parity, as p is odd) carries that sign, so the decoding
  // succeeds iff x**2 is a quadratic residue. For x**2 == 0 the sign bit must
  // be unset (x = 0 with the sign bit set is rejected by the RFC 8032
  // section 5.1.3 decoding, per PEL 4.6).
  const y2 = (y * y) % ED25519_P;
  // BigInt % keeps the dividend's sign (unlike Python), so the -1 case is
  // brought back into the [0, p) range explicitly.
  const u = (y2 - 1n + ED25519_P) % ED25519_P;
  // x**2 = u / v is 0 exactly when u is 0 (v = d*y**2 + 1 is never 0: -1/d
  // is not a square because d is not and -1 is).
  if (u === 0n) {
    return signBit === 0;
  }
  // The RFC 8032 decoding (x = x2^((p + 3) / 8), fixed up by a square root
  // of -1 when it squares to -x2) finds a root exactly when x2 = u / v is a
  // quadratic residue, and u / v is a residue exactly when u * v is (they
  // differ by the square v**2). One exponentiation decides it.
  const v = (ED25519_D * y2 + 1n) % ED25519_P;
  return legendre((u * v) % ED25519_P) === 1n;
}

/**
 * Return True when `encoding` matches the small-order table of PEL 4.6.
 *
 * An encoding matches the table when its first 31 bytes equal those of an
 * entry and its last byte, with the high bit cleared, equals the last byte
 * of that entry; each entry therefore stands for two encodings (with and
 * without the sign bit set).
 *
 * @param encoding - the 32-byte candidate encoding
 * @returns true when `encoding` decodes (canonically or not) to a point
 *   whose order divides 8, false otherwise (including any other length)
 * @throws {TypeError} if `encoding` is not a Uint8Array
 */
export function isSmallOrder(encoding: Uint8Array): boolean {
  if (!(encoding instanceof Uint8Array)) {
    throw new TypeError(`expected Uint8Array, got ${typeName(encoding)}`);
  }
  if (encoding.length !== 32) {
    return false;
  }
  return (
    SMALL_ORDER_PREFIXES.get(Buffer.from(encoding.subarray(0, 31)).toString('hex')) ===
    (encoding[31] & 0x7f)
  );
}

/**
 * Return True when `text` is a valid CPL 3.1 timestamp.
 *
 * A CPL 3.1 timestamp (CPL section 3.1) is RFC 3339 UTC with exactly three
 * fractional digits, so a candidate must match
 * `YYYY-MM-DDTHH:MM:SS.mmmZ` and be a real calendar date and time
 * (month 1..12, day in range for the month and year, hour 0..23,
 * minute/second 0..59, leap years handled, no leap seconds).
 *
 * @param text - the candidate timestamp
 * @returns true when `text` is a string that is a valid CPL 3.1 timestamp
 */
export function isValidTimestamp(text: unknown): boolean {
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
 * Return the signing input M (PEL 4.3): the JCS of the record with exactly
 * `integrity.signature.value` and, when present,
 * `integrity.signature.timestamp_token` removed.
 *
 * So `algorithm`, `key_id`, `signer_id`, `signed_at`, `integrity.record_hash`,
 * `integrity.content_hash`, `extensions` and every other member are signed.
 * The argument is not mutated; only shallow copies are made.
 *
 * @param record - the record (a plain object) to sign
 * @returns the JCS bytes M
 * @throws {TypeError} if `record` is not a plain object, or if `integrity`
 *   or `integrity.signature` is present but not a plain object
 * @throws {RangeError} if the record has no `integrity.signature` (an
 *   unsigned record has no signing input), or if the record is too deep
 *   for PEL 2.2
 */
export function signingInput(record: unknown): Buffer {
  return signingInputFor(record, null);
}

/**
 * {@link signingInput}, reusing `canonical` (the canonical member texts of
 * this very record) when given: the bytes and the errors are identical.
 */
function signingInputFor(record: unknown, canonical: CanonicalRecord | null): Buffer {
  if (!isPlainObject(record)) {
    throw new TypeError(`expected object, got ${typeName(record)}`);
  }
  if (!('integrity' in record)) {
    throw new RangeError('record has no integrity block; nothing to sign');
  }
  const integrity = record['integrity'];
  if (!isPlainObject(integrity)) {
    throw new TypeError(`integrity must be an object, got ${typeName(integrity)}`);
  }
  if (!('signature' in integrity)) {
    throw new RangeError('record has no integrity.signature; nothing to sign');
  }
  const signature = integrity['signature'];
  if (!isPlainObject(signature)) {
    throw new TypeError(`integrity.signature must be an object, got ${typeName(signature)}`);
  }
  const strippedSignature: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(signature)) {
    if (key !== 'value' && key !== 'timestamp_token') {
      strippedSignature[key] = value;
    }
  }
  const strippedIntegrity = { ...integrity, signature: strippedSignature };
  if (canonical !== null && canonical.record === record) {
    const bytes = canonical.replacing('integrity', strippedIntegrity);
    if (bytes !== null) {
      return bytes;
    }
  }
  const stripped = { ...record, integrity: strippedIntegrity };
  return canonicalize(stripped);
}

/**
 * Verify a pure Ed25519 signature (PEL 4.6), never raising on bad input.
 *
 * The checks run in order in JavaScript first: `publicKey` and the R half of
 * `signature` must be 32-byte canonical point encodings that are not
 * small-order, and S (the last 32 bytes, little-endian) must be less than
 * the group order L; only then is the library's cofactorless check
 * `[S]B = R + [k]A` (RFC 8032 section 5.1.7) run, which is why the
 * pre-checks matter: the library accepts small-order forgeries.
 *
 * @param publicKey - the 32-byte public key encoding
 * @param signature - the 64-byte signature (R || S)
 * @param message - the message the signature is over
 * @returns true only when every check passes; never throws on malformed
 *   input
 */
export function verifyEd25519(
  publicKey: Uint8Array,
  signature: Uint8Array,
  message: Uint8Array,
): boolean {
  if (!(publicKey instanceof Uint8Array)) {
    return false;
  }
  if (!(signature instanceof Uint8Array)) {
    return false;
  }
  if (!(message instanceof Uint8Array)) {
    return false;
  }
  if (publicKey.length !== ED25519_KEY_BYTES || signature.length !== ED25519_SIG_BYTES) {
    return false;
  }
  const publicHandle = publicKeyHandle(publicKey);
  if (publicHandle === null) {
    return false;
  }
  let s = 0n;
  for (let i = signature.length - 1; i >= 32; i--) {
    s = (s << 8n) | BigInt(signature[i]);
  }
  if (s >= ED25519_L) {
    return false;
  }
  const rPoint = signature.subarray(0, 32);
  if (!isCanonicalPoint(rPoint) || isSmallOrder(rPoint)) {
    return false;
  }
  try {
    return cryptoVerify(null, message, publicHandle, signature);
  } catch {
    return false;
  }
}

/** Largest number of public keys whose checks and handles are cached. */
const PUBLIC_KEY_CACHE_SIZE = 1024;

/**
 * Public key encoding (hex) -> its Node.js key handle, or null when the
 * encoding is not canonical, is small-order or is rejected by the library.
 * Every check is a pure function of the 32 bytes, so the result is cached.
 */
const publicKeyCache = new Map<string, KeyObject | null>();

/**
 * The key handle of a 32-byte public key that passes the PEL 4.6 checks
 * (canonical point, not small-order), or `null`; cached per encoding.
 */
function publicKeyHandle(publicKey: Uint8Array): KeyObject | null {
  const bytes = Buffer.from(publicKey.buffer, publicKey.byteOffset, publicKey.byteLength);
  const cacheKey = bytes.toString('hex');
  const cached = publicKeyCache.get(cacheKey);
  if (cached !== undefined) {
    return cached;
  }
  let handle: KeyObject | null = null;
  if (isCanonicalPoint(publicKey) && !isSmallOrder(publicKey)) {
    try {
      handle = createPublicKey({
        key: Buffer.concat([SPKI_ED25519_PREFIX, bytes]),
        format: 'der',
        type: 'spki',
      });
    } catch {
      handle = null;
    }
  }
  if (publicKeyCache.size >= PUBLIC_KEY_CACHE_SIZE) {
    publicKeyCache.clear();
  }
  publicKeyCache.set(cacheKey, handle);
  return handle;
}

/**
 * Build a Node.js private key handle from a raw 32-byte Ed25519 seed.
 */
function privateKeyFromSeed(seed: Buffer): KeyObject {
  return createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
}

/**
 * Sign `message` with a raw 32-byte Ed25519 seed (pure Ed25519, RFC 8032
 * section 5.1.6: no pre-hashing, no context).
 *
 * @param privateKeyB64url - unpadded base64url of the 32-byte seed
 * @param message - the message to sign
 * @returns the 64-byte signature (R || S)
 * @throws {TypeError} if `privateKeyB64url` is not a string or `message`
 *   is not a Uint8Array
 * @throws {RangeError} if the seed is not strict base64url of 32 bytes
 */
export function signEd25519(privateKeyB64url: string, message: Uint8Array): Buffer {
  if (typeof privateKeyB64url !== 'string') {
    throw new TypeError(`expected string, got ${typeName(privateKeyB64url)}`);
  }
  if (!(message instanceof Uint8Array)) {
    throw new TypeError(`expected Uint8Array, got ${typeName(message)}`);
  }
  const seed = b64urlDecode(privateKeyB64url, 32);
  return cryptoSign(null, Buffer.from(message), privateKeyFromSeed(seed));
}

/**
 * Generate a new Ed25519 keypair.
 *
 * @returns `{ privateKey, publicKey }`: the 32-byte seed and the 32-byte
 *   public key, each unpadded base64url
 */
export function generateKeypair(): { privateKey: string; publicKey: string } {
  const seed = randomBytes(32);
  return {
    privateKey: seed.toString('base64url'),
    publicKey: derivePublicKey(seed.toString('base64url')),
  };
}

/**
 * Derive the base64url public key of a base64url Ed25519 seed.
 *
 * @param privateKeyB64url - unpadded base64url of the 32-byte seed
 * @returns unpadded base64url of the 32-byte public key
 * @throws {TypeError} if `privateKeyB64url` is not a string
 * @throws {RangeError} if the seed is not strict base64url of 32 bytes
 */
export function derivePublicKey(privateKeyB64url: string): string {
  if (typeof privateKeyB64url !== 'string') {
    throw new TypeError(`expected string, got ${typeName(privateKeyB64url)}`);
  }
  const seed = b64urlDecode(privateKeyB64url, 32);
  const publicHandle = createPublicKey(privateKeyFromSeed(seed));
  const jwk = publicHandle.export({ format: 'jwk' }) as { x?: string };
  if (typeof jwk.x !== 'string') {
    throw new PELError('invalid_field', 'could not derive the Ed25519 public key');
  }
  return b64urlEncode(b64urlDecode(jwk.x, 32));
}

/**
 * Return the key identifier (PEL 4.2) of a public key.
 *
 * `"ed25519:"` plus the full 43-character unpadded base64url of SHA-256 of
 * the 32-byte public key: a 51-character `key_id`, no truncation.
 *
 * @param publicKeyB64url - unpadded base64url of the 32-byte public key
 * @returns the derived `key_id`
 * @throws {TypeError} if `publicKeyB64url` is not a string
 * @throws {RangeError} if it is not strict base64url of 32 bytes
 */
export function keyIdFor(publicKeyB64url: string): string {
  if (typeof publicKeyB64url !== 'string') {
    throw new TypeError(`expected string, got ${typeName(publicKeyB64url)}`);
  }
  return pelKeyId(b64urlDecode(publicKeyB64url, 32));
}

/**
 * The legacy (v0.1) key identifier of a public key (PEL 4.2, note).
 *
 * v0.1 SDKs kept only the first 16 characters of the PEL 4.2 encoding:
 * `"ed25519:"` plus 16 characters, the first 24 characters of
 * {@link keyIdFor}. Use it only to match registry rows written by a v0.1 SDK
 * against public keys; a v0.2 `key_id` is always derived from the public key,
 * and a v0.2 verifier never matches a legacy identifier.
 *
 * @param publicKeyB64url - unpadded base64url of the 32-byte public key
 * @returns the legacy identifier
 * @throws {TypeError} if `publicKeyB64url` is not a string
 * @throws {RangeError} if it is not strict base64url of 32 bytes
 */
export function legacyKeyId(publicKeyB64url: string): string {
  return keyIdFor(publicKeyB64url).slice(0, 'ed25519:'.length + 16);
}

/** Return the current UTC time as a CPL 3.1 timestamp (millisecond precision). */
function utcNowTimestamp(): string {
  return new Date().toISOString();
}

/** Whether `value` is a plain object (own prototype `Object.prototype` or null). */
function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** The JavaScript type name of `value`, for error messages. */
function typeName(value: unknown): string {
  if (value === null) {
    return 'null';
  }
  if (Array.isArray(value)) {
    return 'array';
  }
  return typeof value;
}

/**
 * Sign `record` and return a NEW signed record (the argument is untouched).
 *
 * Any existing `integrity.signature` is dropped, `integrity.record_hash` is
 * set to the record hash (PEL 3.4) recomputed over the unsigned record, and
 * the signature object `{algorithm: "ed25519", key_id, signer_id,
 * signed_at, value}` is added, where `value` is the unpadded base64url of
 * the pure Ed25519 signature of {@link signingInput}.
 *
 * @param record - the unsigned record (a plain object)
 * @param privateKeyB64url - unpadded base64url of the 32-byte seed
 * @param signerId - the signing party (CPL 3.6): a non-empty string
 * @param signedAt - the claimed signing time (CPL 3.1 timestamp); defaults
 *   to now (UTC, three fractional digits, `Z`)
 * @returns a new object equal to `record` with its signature, never the
 *   argument itself
 * @throws {TypeError} if `record` is not a plain object, or if `integrity`
 *   is present but not a plain object
 * @throws {RangeError} if `record` has no `integrity` block, if `signerId`
 *   is not a non-empty string, if `signedAt` is not a valid CPL 3.1
 *   timestamp, or if the record is too deep for PEL 2.2
 */
export function signRecord(
  record: Record<string, unknown>,
  privateKeyB64url: string,
  signerId: string,
  signedAt?: string,
): Record<string, unknown> {
  return signRecordWith(record, signerId, signedAt, () => {
    const publicKeyB64url = derivePublicKey(privateKeyB64url);
    return {
      keyId: keyIdFor(publicKeyB64url),
      sign: (message: Uint8Array) => signEd25519(privateKeyB64url, message),
    };
  });
}

/** The key material {@link signRecordWith} signs with. */
interface SigningKey {
  /** The key_id (PEL 4.2) of the public key. */
  keyId: string;
  /** Pure Ed25519 signature of a message. */
  sign(message: Uint8Array): Buffer;
}

/**
 * {@link signRecord} with the key given as a callback that is invoked at the
 * point where signRecord derives the key (so every error comes from the same
 * step and in the same order); the record is canonicalized once.
 */
function signRecordWith(
  record: Record<string, unknown>,
  signerId: string,
  signedAt: string | undefined,
  key: () => SigningKey,
): Record<string, unknown> {
  if (!isPlainObject(record)) {
    throw new TypeError(`expected object, got ${typeName(record)}`);
  }
  if (!('integrity' in record)) {
    throw new RangeError('record has no integrity block');
  }
  if (typeof signerId !== 'string' || signerId === '') {
    throw new RangeError('signer_id must be a non-empty string');
  }
  if (signedAt === undefined) {
    signedAt = utcNowTimestamp();
  }
  if (!isValidTimestamp(signedAt)) {
    throw new RangeError(`signed_at is not a valid CPL 3.1 timestamp: ${signedAt}`);
  }
  const integrity = record['integrity'];
  if (!isPlainObject(integrity)) {
    throw new TypeError(`integrity must be an object, got ${typeName(integrity)}`);
  }

  const unsigned: Record<string, unknown> = { ...record };
  const strippedIntegrity: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(integrity)) {
    if (key !== 'signature') {
      strippedIntegrity[key] = value;
    }
  }
  // `unsigned` has the same members as `record` (integrity included), so
  // the canonical member texts of `record` serve both the record hash and
  // the signing input below.
  const canonical = CanonicalRecord.create(record);
  strippedIntegrity['record_hash'] = canonical?.recordHash() ?? pelRecordHash(unsigned);
  unsigned['integrity'] = strippedIntegrity;

  const signingKey = key();
  const signatureFields: Record<string, string> = {
    algorithm: 'ed25519',
    key_id: signingKey.keyId,
    signer_id: signerId,
    signed_at: signedAt,
  };
  // PEL 4.3, steps 4 to 5: the signature object (without its value) is
  // present in the signing input M, so M is the JCS of the unsigned record
  // with the record hash and the signature fields filled in.
  const signingIntegrity = { ...strippedIntegrity, signature: { ...signatureFields } };
  const message =
    canonical?.replacing('integrity', signingIntegrity) ??
    signingInput({ ...unsigned, integrity: signingIntegrity });
  const signature: Record<string, string> = {
    ...signatureFields,
    value: b64urlEncode(signingKey.sign(message)),
  };
  (unsigned['integrity'] as Record<string, unknown>)['signature'] = signature;
  return unsigned;
}

/** A `{code, path}` warning entry of the verification result (CPL 6). */
export interface VerificationWarning {
  readonly code: string;
  readonly path: string;
}

/**
 * The result of {@link verifySignature} (PEL 5.3), frozen at construction.
 *
 * Attributes:
 * - `valid`: true only when every step of PEL 5.2 passed.
 * - `errorCode`: the failing step's code, or `null` when valid.
 * - `errorPath`: the JSON Pointer of the failure, or `null`.
 * - `recordHash`: the recomputed record hash, or `null` when it could not
 *   be computed.
 * - `signed`: true only when step 12 passed.
 * - `keyId`: `signature.key_id` when it is a string, else `null`.
 * - `warnings`: warnings recorded by the steps before the signature ones.
 */
export class VerificationResult {
  readonly valid: boolean;
  readonly errorCode: string | null;
  readonly errorPath: string | null;
  readonly recordHash: string | null;
  readonly signed: boolean;
  readonly keyId: string | null;
  readonly warnings: readonly VerificationWarning[];

  /**
   * Build a frozen verification result (PEL 5.3).
   *
   * @param valid - true only when every step of PEL 5.2 passed
   * @param errorCode - the failing step's code, or `null` when valid
   * @param errorPath - the JSON Pointer of the failure, or `null`
   * @param recordHash - the recomputed record hash, or `null`
   * @param signed - true only when step 12 passed
   * @param keyId - `signature.key_id` when it is a string, else `null`
   * @param warnings - warnings recorded before the signature steps
   */
  constructor(
    valid: boolean,
    errorCode: string | null,
    errorPath: string | null,
    recordHash: string | null,
    signed: boolean,
    keyId: string | null,
    warnings: readonly VerificationWarning[] = [],
  ) {
    this.valid = valid;
    this.errorCode = errorCode;
    this.errorPath = errorPath;
    this.recordHash = recordHash;
    this.signed = signed;
    this.keyId = keyId;
    this.warnings = warnings;
    Object.freeze(this);
  }

  /**
   * Return the PEL 5.3 object: exactly the seven members, in order
   * (`valid`, `error_code`, `error_path`, `record_hash`, `signed`,
   * `key_id`, `warnings`), snake_case.
   */
  toDict(): Record<string, unknown> {
    return {
      valid: this.valid,
      error_code: this.errorCode,
      error_path: this.errorPath,
      record_hash: this.recordHash,
      signed: this.signed,
      key_id: this.keyId,
      warnings: this.warnings.map((w) => ({ code: w.code, path: w.path })),
    };
  }
}

/**
 * A pinned-key lookup by exact key_id (PEL 5.2, step 9): the `get` side of
 * {@link TrustStore}, which {@link verifySignature} accepts from any object.
 */
export interface KeyLookup {
  /**
   * Return the pinned key entry for `keyId`, or `undefined` (or `null`).
   *
   * @param keyId - the key identifier to look up
   */
  get(keyId: string): PinnedKey | undefined | null;
}

/**
 * Resolve the trust argument of {@link verifySignature} into a key lookup,
 * mirroring Python's `load_trust`: an object with `get` is used as is; an
 * object with only `resolve` is adapted (`resolve(keyId)` without a
 * reference time; a string result becomes a pinned key without signer or
 * window, anything else is no entry).
 *
 * @throws {TypeError} for any other non-null argument
 */
function asKeyLookup(trust: unknown): KeyLookup | null {
  if (trust === null || trust === undefined) {
    return null;
  }
  if (typeof trust === 'object' || typeof trust === 'function') {
    const candidate = trust as { get?: unknown; resolve?: unknown };
    if (typeof candidate.get === 'function') {
      return trust as KeyLookup;
    }
    if (typeof candidate.resolve === 'function') {
      const resolver = trust as KeyResolver;
      return {
        get(keyId: string): PinnedKey | undefined {
          const publicKey: unknown = resolver.resolve(keyId);
          if (typeof publicKey !== 'string') {
            return undefined;
          }
          return { keyId, publicKey };
        },
      };
    }
  }
  throw new TypeError(
    `unsupported trust argument of type ${trust === null ? 'null' : typeof trust}: ` +
      'expected a TrustStore, a KeyResolver or an object with get(keyId)',
  );
}

/**
 * The signing profile `record` declares (CPL 3.14): the value of
 * `extensions["x-hcpl-profile"].signing` when it is a string, else null.
 *
 * @param record - the parsed record (any value)
 * @returns the declared profile name, or null when none is declared
 */
export function declaredSigning(record: unknown): string | null {
  if (!isPlainObject(record)) {
    return null;
  }
  const extensions = record['extensions'];
  const profile = isPlainObject(extensions) ? extensions['x-hcpl-profile'] : undefined;
  const signing = isPlainObject(profile) ? profile['signing'] : undefined;
  return typeof signing === 'string' ? signing : null;
}

/**
 * Verify the signature of `record` (PEL 5.2, steps 6 to 13).
 *
 * Steps 1 to 5 (parsing, record model, parameters hash, record hash,
 * content hash) are composed by the validator; this function takes the
 * parsed record (a plain object) and the already-loaded trust store, runs
 * the first-failing-step procedure over the signature steps and never
 * raises on malformed input: it always returns a result, and any condition
 * that does not explicitly pass yields `valid = false`.
 *
 * The trust argument takes the same forms as Python's
 * `hornet_cpl.validator.load_trust` (other than key-file text): `null` (no
 * trust); a {@link TrustStore}, or any object with a `get(keyId)` method
 * returning a {@link PinnedKey} or `undefined`, used as is (the entry's
 * `signerId` and validity window apply, steps 10 and 11); or any other
 * {@link KeyResolver} (an object with only `resolve`), adapted exactly as
 * Python adapts one: `resolve(keyId)` is called without a reference time,
 * and a string result becomes a pinned key with no `signerId` and no
 * validity window, while any other result is `unknown_key`. A resolver
 * therefore enforces its own windows by returning `null`
 * (`unknown_key`), never `key_outside_validity`.
 *
 * Everything the result depends on is read from `record` before the key
 * lookup, so a lookup or resolver that mutates `record` does not change the
 * result: it is computed from the record as it was when verification
 * started. Nothing is kept between calls.
 *
 * @param record - the parsed record (a plain object)
 * @param trustStore - a loaded pinned-key store (PEL 5.1), any other
 *   {@link KeyResolver}, or `null`
 * @param options - `requireSignature`: when true, a record without a
 *   signature fails with `signature_missing` (`profile_not_accepted` when it
 *   declares the `chained-only` profile, CPL 3.14) instead of stopping as
 *   valid/unsigned; a record that declares `signed` fails either way
 * @returns the verification result (PEL 5.3). `timestamp_token` never
 *   changes the result (PEL 7.5)
 * @throws {TypeError} if `trustStore` is not `null` and has neither a `get`
 *   nor a `resolve` method (Python's step 0 rejects it as
 *   `invalid_key_file`); an error thrown by the resolver itself propagates,
 *   as in Python
 */
export function verifySignature(
  record: unknown,
  trustStore: TrustStore | KeyResolver | KeyLookup | null = null,
  options: { requireSignature?: boolean } = {},
): VerificationResult {
  const lookup = asKeyLookup(trustStore);
  if (!isPlainObject(record)) {
    return new VerificationResult(false, 'invalid_field', '', null, false, null);
  }

  // The record hash is reported whenever it can be computed (PEL 5.3),
  // including when a later step fails; it is null when the record cannot be
  // hashed (missing fields the hash needs, depth beyond PEL 2.2, ...).
  // The canonical member texts of this record, when verifyBundle or the
  // validator prepared them and handed them over with this call (same hash
  // and signing input, one serialization).
  const canonical = preparedFor(record, options);
  let resultHash: string | null;
  try {
    resultHash = canonical?.recordHash() ?? pelRecordHash(record);
  } catch {
    resultHash = null;
  }

  if (!('integrity' in record)) {
    return new VerificationResult(false, 'missing_field', '/integrity', resultHash, false, null);
  }
  const integrity = record['integrity'];
  if (!isPlainObject(integrity)) {
    return new VerificationResult(false, 'invalid_field', '/integrity', resultHash, false, null);
  }

  const hasSignature = 'signature' in integrity;
  const signature = hasSignature ? integrity['signature'] : undefined;
  if (!hasSignature || signature === null) {
    // Step 6: no signature (absent or null).
    // A declared signing profile (CPL 3.14) decides: "signed" always needs a
    // signature, "chained-only" is refused by name when one is required.
    const declared = declaredSigning(record);
    if (declared === 'chained-only' && options.requireSignature) {
      return new VerificationResult(
        false,
        'profile_not_accepted',
        '/extensions/x-hcpl-profile/signing',
        resultHash,
        false,
        null,
      );
    }
    if (options.requireSignature || declared === 'signed') {
      return new VerificationResult(
        false,
        'signature_missing',
        '/integrity/signature',
        resultHash,
        false,
        null,
      );
    }
    return new VerificationResult(true, null, null, resultHash, false, null);
  }
  if (!isPlainObject(signature)) {
    return new VerificationResult(
      false,
      'invalid_field',
      '/integrity/signature',
      resultHash,
      false,
      null,
    );
  }

  const keyIdValue = signature['key_id'];
  const keyIdOut = typeof keyIdValue === 'string' ? keyIdValue : null;

  // Step 7: the algorithm must be exactly "ed25519".
  if (signature['algorithm'] !== 'ed25519') {
    return new VerificationResult(
      false,
      'unsupported_algorithm',
      '/integrity/signature/algorithm',
      resultHash,
      false,
      keyIdOut,
    );
  }

  // Step 8: strict decoding of the signature value.
  const value = signature['value'];
  let decodedValue: Buffer;
  if (typeof value !== 'string') {
    return new VerificationResult(
      false,
      'malformed_signature',
      '/integrity/signature/value',
      resultHash,
      false,
      keyIdOut,
    );
  }
  try {
    decodedValue = b64urlDecode(value, ED25519_SIG_BYTES);
  } catch {
    return new VerificationResult(
      false,
      'malformed_signature',
      '/integrity/signature/value',
      resultHash,
      false,
      keyIdOut,
    );
  }

  // The key lookup below may run caller code (a TrustStore subclass, a
  // lookup or a resolver), which could mutate the record. Everything the
  // remaining steps read from the record (signer_id, signed_at and the
  // signing input of step 12) is therefore read now, so the result is
  // computed from the record as it was when verification started. The
  // signing input is only needed when the lookup can succeed; its error, if
  // any, is reported at step 12, as before.
  const signerId = signature['signer_id'];
  const signedAt = signature['signed_at'];
  let message: Buffer | null = null;
  if (typeof keyIdValue === 'string' && lookup !== null) {
    try {
      message = signingInputFor(record, canonical);
    } catch {
      message = null;
    }
  }

  // Step 9: exact key_id lookup in the trust store.
  let entry: PinnedKey | undefined;
  if (typeof keyIdValue !== 'string' || lookup === null) {
    entry = undefined;
  } else {
    entry = lookup.get(keyIdValue) ?? undefined;
  }
  if (entry === undefined) {
    return new VerificationResult(
      false,
      'unknown_key',
      '/integrity/signature/key_id',
      resultHash,
      false,
      keyIdOut,
    );
  }

  // Step 10: the entry's pinned signer_id, when present, must match.
  if (entry.signerId !== undefined && entry.signerId !== null && entry.signerId !== signerId) {
    return new VerificationResult(
      false,
      'signer_mismatch',
      '/integrity/signature/signer_id',
      resultHash,
      false,
      keyIdOut,
    );
  }

  // Step 11: the validity window bounds signed_at (inclusive).
  if (entry.notBefore !== undefined || entry.notAfter !== undefined) {
    if (!isValidTimestamp(signedAt)) {
      return new VerificationResult(
        false,
        'key_outside_validity',
        '/integrity/signature/signed_at',
        resultHash,
        false,
        keyIdOut,
      );
    }
    const signedAtText = signedAt as string;
    if (entry.notBefore !== undefined && signedAtText < entry.notBefore) {
      return new VerificationResult(
        false,
        'key_outside_validity',
        '/integrity/signature/signed_at',
        resultHash,
        false,
        keyIdOut,
      );
    }
    if (entry.notAfter !== undefined && signedAtText > entry.notAfter) {
      return new VerificationResult(
        false,
        'key_outside_validity',
        '/integrity/signature/signed_at',
        resultHash,
        false,
        keyIdOut,
      );
    }
  }

  // Step 12: the signature itself (PEL 4.6, cofactorless).
  if (message === null) {
    return new VerificationResult(
      false,
      'signature_invalid',
      '/integrity/signature/value',
      resultHash,
      false,
      keyIdOut,
    );
  }
  let entryKeyBytes: Buffer;
  try {
    entryKeyBytes = b64urlDecode(entry.publicKey, ED25519_KEY_BYTES);
  } catch {
    return new VerificationResult(
      false,
      'signature_invalid',
      '/integrity/signature/value',
      resultHash,
      false,
      keyIdOut,
    );
  }
  if (!verifyEd25519(entryKeyBytes, decodedValue, message)) {
    return new VerificationResult(
      false,
      'signature_invalid',
      '/integrity/signature/value',
      resultHash,
      false,
      keyIdOut,
    );
  }

  // Step 13: valid and signed.
  return new VerificationResult(true, null, null, resultHash, true, keyIdOut);
}

/**
 * A high-level Ed25519 signer for CPL records (PEL 4).
 *
 * Wraps a raw 32-byte seed and a `signerId`. The public key and `keyId` are
 * derived at construction time so repeated signing does not re-derive them.
 *
 * `signatureFor` is the emitter's call boundary (HCPL-40-4): it returns the
 * signature object to attach to an unsigned record whose
 * `integrity.record_hash` already matches the recomputed hash.
 */
export class Signer {
  readonly keyId: string;
  readonly publicKeyB64url: string;
  readonly signerId: string;

  #privateKey: KeyObject;

  /**
   * Build a signer.
   *
   * @param privateKeyB64url - unpadded base64url of the 32-byte seed
   * @param signerId - the signing party (CPL 3.6): a non-empty string
   * @throws {TypeError} if `privateKeyB64url` is not a string
   * @throws {RangeError} if `signerId` is empty, or if the seed is not
   *   strict base64url of 32 bytes
   */
  constructor(privateKeyB64url: string, signerId: string) {
    if (typeof signerId !== 'string' || signerId === '') {
      throw new RangeError('signer_id must be a non-empty string');
    }
    if (typeof privateKeyB64url !== 'string') {
      throw new TypeError(`expected string, got ${typeName(privateKeyB64url)}`);
    }
    this.signerId = signerId;
    this.publicKeyB64url = derivePublicKey(privateKeyB64url);
    this.keyId = keyIdFor(this.publicKeyB64url);
    // The seed was checked by derivePublicKey; the key handle is built once
    // (building it is the most expensive step of signing).
    this.#privateKey = privateKeyFromSeed(b64urlDecode(privateKeyB64url, 32));
  }

  /** Pure Ed25519 signature of `message` with the cached key handle. */
  #sign(message: Uint8Array): Buffer {
    return cryptoSign(null, message, this.#privateKey);
  }

  /**
   * Sign `record` and return a NEW signed record.
   *
   * See {@link signRecord}; the signer's key and `signerId` are used.
   *
   * @param record - the unsigned record (a plain object)
   * @param signedAt - the claimed signing time; defaults to now
   * @returns a new signed record
   */
  signRecord(record: Record<string, unknown>, signedAt?: string): Record<string, unknown> {
    return signRecordWith(record, this.signerId, signedAt, () => ({
      keyId: this.keyId,
      sign: (message: Uint8Array) => this.#sign(message),
    }));
  }

  /**
   * Return the signature object for `record`, without the record.
   *
   * `record` must be an unsigned record (no `integrity.signature`) whose
   * `integrity.record_hash` equals the hash recomputed over it (PEL 3.4), so
   * the returned object can be attached verbatim.
   *
   * @param record - the unsigned record to attach a signature to
   * @param signedAt - the claimed signing time; defaults to now
   * @returns `{algorithm, key_id, signer_id, signed_at, value}`
   * @throws {RangeError} if the record is not a record object with an
   *   `integrity` block, if it already carries a signature, if its
   *   `integrity.record_hash` is missing or disagrees with the hash
   *   recomputed over the record, if `signedAt` is not a valid CPL 3.1
   *   timestamp, or if the record is too deep for PEL 2.2
   */
  signatureFor(record: Record<string, unknown>, signedAt?: string): Record<string, string> {
    if (!isPlainObject(record) || !('integrity' in record)) {
      // RangeError is the documented contract for a record of the wrong
      // shape (the JS analogue of Python's ValueError), even where the shape
      // is a type issue.
      throw new RangeError('signature_for expects a record object with an integrity block');
    }
    const integrity = record['integrity'];
    if (!isPlainObject(integrity)) {
      throw new RangeError('integrity must be an object');
    }
    if ('signature' in integrity) {
      throw new RangeError('record already has a signature');
    }
    const canonical = CanonicalRecord.create(record);
    let recomputed: string;
    try {
      recomputed = canonical?.recordHash() ?? pelRecordHash(record);
    } catch (err) {
      throw new RangeError(err instanceof Error ? err.message : String(err));
    }
    if (integrity['record_hash'] !== recomputed) {
      throw new RangeError(
        'integrity.record_hash does not equal the hash recomputed over the record',
      );
    }
    if (signedAt === undefined) {
      signedAt = utcNowTimestamp();
    }
    if (!isValidTimestamp(signedAt)) {
      throw new RangeError(`signed_at is not a valid CPL 3.1 timestamp: ${signedAt}`);
    }
    const fields: Record<string, string> = {
      algorithm: 'ed25519',
      key_id: this.keyId,
      signer_id: this.signerId,
      signed_at: signedAt,
    };
    // PEL 4.3: the signing input carries the signature object without its
    // value; with the preconditions above this is exactly the M that
    // signRecord would sign, so the returned value attaches verbatim.
    const signingIntegrity = { ...integrity, signature: { ...fields } };
    const message =
      canonical?.replacing('integrity', signingIntegrity) ??
      signingInput({ ...record, integrity: signingIntegrity });
    return {
      ...fields,
      value: b64urlEncode(this.#sign(message)),
    };
  }
}
