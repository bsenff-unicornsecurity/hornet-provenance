/**
 * CPL v0.2 record implementation (docs/specs/CPL.md section 3; PEL sections 2-3).
 *
 * A {@link CPLRecord} is a frozen view of one JSON record. `fromDict` performs
 * the structural parse of CPL 6.1 (raising `CPLRecordError` with the CPL 6.3
 * codes); it keeps members the model does not know at every level so a
 * round-tripped record has identical canonical bytes (PEL 2.3). `toDict`
 * writes them back unchanged and builds fresh containers on every call.
 * `fromJSON` parses strictly per PEL 2.2. Every hash comes from the PEL
 * module.
 */

import { randomUUID } from 'node:crypto';
import { EMPTY_HASH, canonicalize, contentHash, recordHash as pelRecordHash } from './pel';
import {
  CPL_VERSION,
  CPLRecordError,
  EXT_PATTERN,
  EXECUTION_ENVIRONMENTS,
  OPERATIONS,
  PRODUCER_TYPES,
  REF_TYPES,
  RECORD_ID_PATTERN,
} from './types';
import type { Context, Integrity, InputRef, Origin, Transformation } from './types';
import { PELError } from './signing';
import { checkRecordModel, parseStrict, pointer } from './validator';

/** Wire-format version of the record model (CPL 3.1, 3.10). */
export { CPL_VERSION };

/** Timestamp pattern: UTC date-time with millisecond precision (CPL 3.1). */
const TIMESTAMP_PATTERN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;

/** Hash value pattern: `sha256:` followed by 64 lowercase hex digits. */
const HASH_PATTERN = /^sha256:[0-9a-f]{64}$/;

/** Allowed `transformation.hash_alg` values. */
const HASH_ALGORITHMS: readonly string[] = ['sha256', 'hmac-sha256'];

/** Key identifier pattern (PEL 4.2). */
const KEY_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

/** Base64url time-stamp token pattern (PEL 4.5). */
const TOKEN_PATTERN = /^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-]{2,3})?$/;

const KNOWN_ORIGIN: readonly string[] = [
  'producer_type',
  'producer_id',
  'producer_version',
  'execution_environment',
];

const KNOWN_TRANSFORMATION: readonly string[] = [
  'operation',
  'parameters_hash',
  'parameters',
  'system_prompt_hash',
  'input_hash',
  'hash_alg',
  'hash_key_id',
  'description',
];

const KNOWN_CONTEXT: readonly string[] = [
  'models_used',
  'datasets',
  'planning_docs',
  'memory_sources',
  'tools_invoked',
  'provider_refs',
];

const CONTEXT_STRING_LISTS: readonly string[] = [
  'models_used',
  'datasets',
  'planning_docs',
  'memory_sources',
  'tools_invoked',
];

const KNOWN_PROVIDER_REF: readonly string[] = ['provider', 'request_id'];

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasMember(object: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(object, key);
}

function isStringList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function isValidTimestamp(value: string): boolean {
  if (!TIMESTAMP_PATTERN.test(value)) {
    return false;
  }
  const year = Number(value.slice(0, 4));
  const month = Number(value.slice(5, 7));
  const day = Number(value.slice(8, 10));
  const hour = Number(value.slice(11, 13));
  const minute = Number(value.slice(14, 16));
  const second = Number(value.slice(17, 19));
  if (hour > 23 || minute > 59 || second > 59) {
    return false;
  }
  const date = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  return (
    date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day
  );
}

function inVocabulary(value: string, vocabulary: readonly string[]): boolean {
  return vocabulary.indexOf(value) !== -1;
}

/**
 * Deep-freeze a parsed JSON value: the value itself and every nested plain
 * object and array.
 */
function deepFreeze(value: unknown): void {
  if (value === null || typeof value !== 'object') {
    return;
  }
  Object.freeze(value);
  const container: unknown[] = Array.isArray(value) ? value : Object.values(value as object);
  for (const child of container) {
    deepFreeze(child);
  }
}

/**
 * Build a fresh, mutable deep copy of a parsed JSON value.
 *
 * Member names are data: a member named `__proto__` (created as an ordinary
 * own property by the strict parser) or any other name inherited from
 * `Object.prototype` (`constructor`, `toString`, ...) is defined as an
 * ordinary own data property, never assigned through the prototype.
 */
function cloneValue(value: unknown): unknown {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => cloneValue(item));
  }
  const source = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(source)) {
    const item = cloneValue(source[key]);
    if (key in out) {
      // `__proto__` or another name inherited from Object.prototype: define
      // it as an own data member instead of assigning through the prototype.
      Object.defineProperty(out, key, {
        value: item,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    } else {
      // Same own enumerable, writable, configurable data member, faster.
      out[key] = item;
    }
  }
  return out;
}

/**
 * Coerce a vocabulary value: a known value, or an extension value for the
 * fields that allow them (CPL 3.9). Throws `invalid_field` at `path`
 * otherwise.
 */
function coerceVocabulary(
  value: unknown,
  vocabulary: readonly string[],
  allowExtensions: boolean,
  path: string,
): string {
  if (typeof value === 'string') {
    if (inVocabulary(value, vocabulary)) {
      return value;
    }
    if (allowExtensions && EXT_PATTERN.test(value)) {
      return value;
    }
  }
  throw new CPLRecordError('invalid_field', path);
}

function requiredStr(
  data: Record<string, unknown>,
  key: string,
  path: string,
  nonEmpty: boolean,
): string {
  if (!hasMember(data, key)) {
    throw new CPLRecordError('missing_field', path);
  }
  const value = data[key];
  if (typeof value !== 'string' || (nonEmpty && value === '')) {
    throw new CPLRecordError('invalid_field', path);
  }
  return value;
}

function requiredHash(data: Record<string, unknown>, key: string, path: string): string {
  if (!hasMember(data, key)) {
    throw new CPLRecordError('missing_field', path);
  }
  const value = data[key];
  if (typeof value !== 'string' || !HASH_PATTERN.test(value)) {
    throw new CPLRecordError('invalid_field', path);
  }
  return value;
}

function parseInputRef(entry: unknown, path: string): void {
  if (!isPlainObject(entry)) {
    throw new CPLRecordError('invalid_field', path, 'expected an object');
  }
  if (!hasMember(entry, 'ref_type')) {
    throw new CPLRecordError('missing_field', `${path}/ref_type`);
  }
  coerceVocabulary(entry.ref_type, REF_TYPES, true, `${path}/ref_type`);
  requiredStr(entry, 'ref_id', `${path}/ref_id`, true);
  requiredHash(entry, 'hash', `${path}/hash`);
}

function parseOrigin(data: unknown): void {
  const path = '/origin';
  if (!isPlainObject(data)) {
    throw new CPLRecordError('invalid_field', path, 'expected an object');
  }
  if (!hasMember(data, 'producer_type')) {
    throw new CPLRecordError('missing_field', `${path}/producer_type`);
  }
  coerceVocabulary(data.producer_type, PRODUCER_TYPES, true, `${path}/producer_type`);
  requiredStr(data, 'producer_id', `${path}/producer_id`, true);
  requiredStr(data, 'producer_version', `${path}/producer_version`, true);
  if (!hasMember(data, 'execution_environment')) {
    throw new CPLRecordError('missing_field', `${path}/execution_environment`);
  }
  coerceVocabulary(
    data.execution_environment,
    EXECUTION_ENVIRONMENTS,
    false,
    `${path}/execution_environment`,
  );
}

function parseTransformation(data: unknown): void {
  const path = '/transformation';
  if (!isPlainObject(data)) {
    throw new CPLRecordError('invalid_field', path, 'expected an object');
  }
  if (!hasMember(data, 'operation')) {
    throw new CPLRecordError('missing_field', `${path}/operation`);
  }
  coerceVocabulary(data.operation, OPERATIONS, true, `${path}/operation`);
  requiredHash(data, 'parameters_hash', `${path}/parameters_hash`);
  if (hasMember(data, 'parameters')) {
    if (!isPlainObject(data.parameters)) {
      throw new CPLRecordError('invalid_field', `${path}/parameters`, 'expected an object');
    }
  }
  if (hasMember(data, 'system_prompt_hash')) {
    const value = data.system_prompt_hash;
    if (typeof value !== 'string' || value === '') {
      throw new CPLRecordError('invalid_field', `${path}/system_prompt_hash`);
    }
  }
  if (hasMember(data, 'input_hash')) {
    const value = data.input_hash;
    if (typeof value !== 'string' || value === '') {
      throw new CPLRecordError('invalid_field', `${path}/input_hash`);
    }
  }
  if (hasMember(data, 'hash_alg')) {
    if (!inVocabulary(String(data.hash_alg), HASH_ALGORITHMS)) {
      throw new CPLRecordError('invalid_field', `${path}/hash_alg`);
    }
  }
  if (hasMember(data, 'hash_key_id')) {
    const value = data.hash_key_id;
    if (typeof value !== 'string' || !KEY_ID_PATTERN.test(value)) {
      throw new CPLRecordError('invalid_field', `${path}/hash_key_id`);
    }
  }
  if (hasMember(data, 'description')) {
    if (typeof data.description !== 'string') {
      throw new CPLRecordError('invalid_field', `${path}/description`);
    }
  }
}

function parseContext(data: unknown): void {
  const path = '/context';
  if (!isPlainObject(data)) {
    throw new CPLRecordError('invalid_field', path, 'expected an object');
  }
  for (const key of CONTEXT_STRING_LISTS) {
    if (hasMember(data, key) && !isStringList(data[key])) {
      throw new CPLRecordError('invalid_field', `${path}/${key}`);
    }
  }
  if (hasMember(data, 'provider_refs')) {
    const entries = data.provider_refs;
    if (!Array.isArray(entries)) {
      throw new CPLRecordError('invalid_field', `${path}/provider_refs`);
    }
    for (let index = 0; index < entries.length; index += 1) {
      const entry = entries[index];
      const entryPath = `${path}/provider_refs/${index}`;
      if (!isPlainObject(entry)) {
        throw new CPLRecordError('invalid_field', entryPath, 'expected an object');
      }
      requiredStr(entry, 'provider', `${entryPath}/provider`, true);
      requiredStr(entry, 'request_id', `${entryPath}/request_id`, true);
    }
  }
}

function parseSignature(data: unknown): void {
  const path = '/integrity/signature';
  if (!isPlainObject(data)) {
    throw new CPLRecordError('invalid_field', path, 'expected an object');
  }
  requiredStr(data, 'algorithm', `${path}/algorithm`, true);
  requiredStr(data, 'key_id', `${path}/key_id`, true);
  requiredStr(data, 'signer_id', `${path}/signer_id`, true);
  requiredStr(data, 'signed_at', `${path}/signed_at`, true);
  if (!isValidTimestamp(data.signed_at as string)) {
    throw new CPLRecordError('invalid_timestamp', `${path}/signed_at`);
  }
  requiredStr(data, 'value', `${path}/value`, true);
  if (hasMember(data, 'timestamp_token')) {
    const token = data.timestamp_token;
    if (typeof token !== 'string' || token.length < 64 || !TOKEN_PATTERN.test(token)) {
      throw new CPLRecordError('invalid_field', `${path}/timestamp_token`);
    }
  }
}

function parseIntegrity(data: unknown): void {
  const path = '/integrity';
  if (!isPlainObject(data)) {
    throw new CPLRecordError('invalid_field', path, 'expected an object');
  }
  requiredHash(data, 'content_hash', `${path}/content_hash`);
  requiredHash(data, 'record_hash', `${path}/record_hash`);
  if (hasMember(data, 'signature')) {
    parseSignature(data.signature);
  }
}

function parseExtensions(data: unknown): void {
  if (!isPlainObject(data) || Object.keys(data).length === 0) {
    throw new CPLRecordError('invalid_field', '/extensions', 'expected a non-empty object');
  }
  // The member's own pointer, as validateRecord reports it (CPL 6.2); with
  // several malformed names, the first in document order (UTF-16 code units).
  const bad = Object.keys(data)
    .filter((key) => !EXT_PATTERN.test(key))
    .sort();
  if (bad.length > 0) {
    throw new CPLRecordError('invalid_field', pointer(['extensions', bad[0]]));
  }
}

/**
 * Raise `duplicate_input_ref` at the pointer of the first (smallest) index
 * whose `(ref_type, ref_id)` pair already occurs at a lower index (CPL 6.3).
 */
function checkDuplicateInputRefs(refs: unknown[]): void {
  const seen = new Set<string>();
  for (let index = 0; index < refs.length; index += 1) {
    const entry = refs[index];
    if (!isPlainObject(entry)) {
      continue; // already reported by the per-entry parse
    }
    const key = JSON.stringify([
      typeof entry.ref_type === 'string' ? entry.ref_type : null,
      typeof entry.ref_id === 'string' ? entry.ref_id : null,
    ]);
    if (seen.has(key)) {
      throw new CPLRecordError('duplicate_input_ref', `/input_refs/${index}`);
    }
    seen.add(key);
  }
}

function utcNowMillis(): string {
  return new Date().toISOString();
}

/**
 * An immutable CPL v0.2 provenance record (CPL 3).
 *
 * A record wraps one plain JSON object that it deep-copies and deep-freezes:
 * the instance and every nested object and array are frozen. Unknown members
 * at every level are kept exactly (PEL 2.3).
 */
export class CPLRecord {
  /** The wire-format version, always `'0.2'`. */
  readonly cpl_version: string;

  /** The record identifier: `cpl:` plus a version-4 UUID. */
  readonly record_id: string;

  /** The creation time (CPL 3.1). */
  readonly timestamp_utc: string;

  /** The producer block (CPL 3.2). */
  readonly origin: Origin;

  /** The input references (CPL 3.3); the single source of truth for linkage. */
  readonly input_refs: InputRef[];

  /** The transformation block (CPL 3.4). */
  readonly transformation: Transformation;

  /** The optional context block (CPL 3.5); `undefined` when absent. */
  readonly context: Context | undefined;

  /** The optional extensions object (CPL 3.9); `undefined` when absent. */
  readonly extensions: Record<string, unknown> | undefined;

  /** The integrity block (CPL 3.6). */
  readonly integrity: Integrity;

  /** The frozen plain object the record wraps, including unknown members. */
  readonly #data: Record<string, unknown>;

  /**
   * Wrap a validated, plain record object. The object is deep-copied and
   * deep-frozen; this constructor is used by the static methods, which
   * perform the structural parse (CPL 6.1).
   *
   * @param data - the parsed record object (validated before wrapping)
   */
  constructor(data: Record<string, unknown>) {
    const frozen = cloneValue(data);
    deepFreeze(frozen);
    this.#data = frozen as Record<string, unknown>;
    this.cpl_version = this.#data.cpl_version as string;
    this.record_id = this.#data.record_id as string;
    this.timestamp_utc = this.#data.timestamp_utc as string;
    this.origin = this.#data.origin as Origin;
    this.input_refs = this.#data.input_refs as InputRef[];
    this.transformation = this.#data.transformation as Transformation;
    this.context = (hasMember(this.#data, 'context') ? this.#data.context : undefined) as
      Context | undefined;
    this.extensions = (hasMember(this.#data, 'extensions') ? this.#data.extensions : undefined) as
      Record<string, unknown> | undefined;
    this.integrity = this.#data.integrity as Integrity;
    Object.freeze(this);
  }

  /**
   * Parse and structurally validate a record object (CPL 6.1), check for
   * check in the order of `record.py from_dict`.
   *
   * Unknown members are not errors; they are kept (PEL 2.3).
   *
   * @param data - the parsed record value
   * @returns a new frozen `CPLRecord`
   * @throws {CPLRecordError} with a CPL 6.3 code and RFC 6901 pointer when
   *   the value is not a valid v0.2 record
   */
  static fromDict(data: unknown): CPLRecord {
    if (!isPlainObject(data)) {
      throw new CPLRecordError('invalid_field', '', 'expected an object');
    }
    if (data.cpl_version !== CPL_VERSION) {
      throw new CPLRecordError('unsupported_version', '/cpl_version');
    }
    const recordId = requiredStr(data, 'record_id', '/record_id', true);
    if (!RECORD_ID_PATTERN.test(recordId)) {
      throw new CPLRecordError('invalid_field', '/record_id');
    }
    const timestampUtc = requiredStr(data, 'timestamp_utc', '/timestamp_utc', true);
    if (!isValidTimestamp(timestampUtc)) {
      throw new CPLRecordError('invalid_timestamp', '/timestamp_utc');
    }
    if (!hasMember(data, 'origin')) {
      throw new CPLRecordError('missing_field', '/origin');
    }
    parseOrigin(data.origin);
    if (!hasMember(data, 'input_refs')) {
      throw new CPLRecordError('missing_field', '/input_refs');
    }
    const entries = data.input_refs;
    if (!Array.isArray(entries)) {
      throw new CPLRecordError('invalid_field', '/input_refs', 'expected an array');
    }
    for (let index = 0; index < entries.length; index += 1) {
      parseInputRef(entries[index], `/input_refs/${index}`);
    }
    checkDuplicateInputRefs(entries);
    if (!hasMember(data, 'transformation')) {
      throw new CPLRecordError('missing_field', '/transformation');
    }
    parseTransformation(data.transformation);
    if (!hasMember(data, 'integrity')) {
      throw new CPLRecordError('missing_field', '/integrity');
    }
    parseIntegrity(data.integrity);
    if (hasMember(data, 'context')) {
      parseContext(data.context);
    }
    if (hasMember(data, 'extensions')) {
      parseExtensions(data.extensions);
    }
    return new CPLRecord(data);
  }

  /**
   * Parse JSON text strictly (PEL 2.2) and build a record.
   *
   * The text is parsed with validator.parseStrict (PEL 2.2); its PELError
   * becomes a CPLRecordError with the same code and path '', then the
   * `fromDict` errors apply.
   *
   * @param text - the record text
   * @returns a new frozen `CPLRecord`
   * @throws {CPLRecordError} only; never any other error for any input
   */
  static fromJSON(text: string | Uint8Array): CPLRecord {
    let value: unknown;
    try {
      value = parseStrict(text);
    } catch (err) {
      if (err instanceof PELError) {
        throw new CPLRecordError(err.code, '', err.message);
      }
      throw new CPLRecordError('invalid_json', '');
    }
    return CPLRecord.fromDict(value);
  }

  /**
   * Return a fresh, mutable deep copy of the record data (CPL 3).
   *
   * Unknown members are written back unchanged (PEL 2.3); optional members
   * appear exactly when present, and a present empty list or object stays.
   * Every container is fresh, so mutating the result never affects the
   * record.
   *
   * @returns the record as a plain object
   */
  toDict(): Record<string, unknown> {
    return cloneValue(this.#data) as Record<string, unknown>;
  }

  /**
   * The record as a plain object, for `JSON.stringify`.
   *
   * @returns the record as a plain object
   */
  toJSON(): Record<string, unknown> {
    return this.toDict();
  }

  /**
   * The RFC 8785 canonical serialization (PEL 2.1) of the record.
   *
   * @returns the canonical JSON text
   */
  toCanonicalJson(): string {
    return canonicalize(this.toDict()).toString('utf8');
  }

  /**
   * Create a record with computed integrity (CPL 3).
   *
   * `input_refs` is the `cpl_record` reference to each of `parentRecords`
   * followed by `inputRefs`; `content_hash` covers `content` exactly; the
   * `record_hash` covers the record without it (PEL 3.4).
   *
   * With `validate`, the record built is checked against the closed record
   * model ({@link checkRecordModel}) before it is hashed; `CPLEmitter`
   * always sets it. Without it (the default) unknown members, which the
   * model rejects, are kept and hashed.
   *
   * @param opts - the construction options
   * @returns a new frozen `CPLRecord`
   * @throws {CPLRecordError} for an invalid `recordId`, `timestampUtc` or
   *   `extensions`, or for duplicate `(ref_type, ref_id)` pairs; with
   *   `validate`, also with the code and path of the first error of
   *   `checkRecordModel` on the record built (for example `unknown_field` at
   *   `/transformation/parameters/k`)
   */
  static create(opts: {
    origin: Origin;
    transformation: Transformation;
    content: string | Uint8Array;
    inputRefs?: InputRef[];
    context?: Context;
    parentRecords?: CPLRecord[];
    extensions?: Record<string, unknown>;
    recordId?: string;
    timestampUtc?: string;
    validate?: boolean;
  }): CPLRecord {
    let recordId = opts.recordId;
    if (recordId === undefined) {
      recordId = `cpl:${randomUUID()}`;
    }
    if (typeof recordId !== 'string' || !RECORD_ID_PATTERN.test(recordId)) {
      throw new CPLRecordError('invalid_field', '/record_id');
    }
    let timestampUtc = opts.timestampUtc;
    if (timestampUtc === undefined) {
      timestampUtc = utcNowMillis();
    }
    if (typeof timestampUtc !== 'string' || !isValidTimestamp(timestampUtc)) {
      throw new CPLRecordError('invalid_timestamp', '/timestamp_utc');
    }
    if (opts.extensions !== undefined && opts.extensions !== null) {
      parseExtensions(opts.extensions);
    }
    const refs: InputRef[] = [];
    if (opts.parentRecords !== undefined && opts.parentRecords !== null) {
      for (const record of opts.parentRecords) {
        refs.push(buildRecordRef(record));
      }
    }
    if (opts.inputRefs !== undefined && opts.inputRefs !== null) {
      for (const ref of opts.inputRefs) {
        refs.push(cloneInputRef(ref));
      }
    }
    checkDuplicateInputRefs(refs as unknown[]);
    const contentHashValue = contentHash(opts.content);
    const origin: Record<string, unknown> = {
      producer_type: opts.origin.producer_type,
      producer_id: opts.origin.producer_id,
      producer_version: opts.origin.producer_version,
      execution_environment: opts.origin.execution_environment,
    };
    copyUnknown(origin, opts.origin, KNOWN_ORIGIN);
    const transformation: Record<string, unknown> = {
      operation: opts.transformation.operation,
      parameters_hash: opts.transformation.parameters_hash,
    };
    if (opts.transformation.parameters !== undefined) {
      transformation.parameters = cloneValue(opts.transformation.parameters);
    }
    if (opts.transformation.system_prompt_hash !== undefined) {
      transformation.system_prompt_hash = opts.transformation.system_prompt_hash;
    }
    if (opts.transformation.input_hash !== undefined) {
      transformation.input_hash = opts.transformation.input_hash;
    }
    if (opts.transformation.hash_alg !== undefined) {
      transformation.hash_alg = opts.transformation.hash_alg;
    }
    if (opts.transformation.hash_key_id !== undefined) {
      transformation.hash_key_id = opts.transformation.hash_key_id;
    }
    if (opts.transformation.description !== undefined) {
      transformation.description = opts.transformation.description;
    }
    copyUnknown(transformation, opts.transformation, KNOWN_TRANSFORMATION);
    const unsigned: Record<string, unknown> = {
      cpl_version: CPL_VERSION,
      record_id: recordId,
      timestamp_utc: timestampUtc,
      origin,
      input_refs: refs,
      transformation,
      integrity: { content_hash: contentHashValue },
    };
    if (opts.context !== undefined && opts.context !== null) {
      unsigned.context = contextToDict(opts.context);
    }
    if (opts.extensions !== undefined && opts.extensions !== null) {
      unsigned.extensions = cloneValue(opts.extensions);
    }
    if (opts.validate === true) {
      // The closed record model (CPL 3) before anything is hashed; the
      // placeholder record_hash is well formed, and hashes are not compared
      // here. Warnings (unknown_extension) do not fail.
      const provisional = {
        ...unsigned,
        integrity: { content_hash: contentHashValue, record_hash: EMPTY_HASH },
      };
      for (const finding of checkRecordModel(provisional)) {
        if (finding.severity === 'error') {
          throw new CPLRecordError(finding.code, finding.path);
        }
      }
    }
    const recordHashValue = pelRecordHash(unsigned);
    const integrity: Record<string, unknown> = {
      content_hash: contentHashValue,
      record_hash: recordHashValue,
    };
    const stored: Record<string, unknown> = { ...unsigned, integrity };
    return new CPLRecord(stored);
  }

  /**
   * Return a new record with the signature attached (CPL 3.6).
   *
   * The signature is a deep copy of `sig` taken as given (no validation): a
   * block with an extra member and a seconds-only `signed_at`
   * attaches unchanged. The `record_hash` does not change, and the original
   * record is unchanged.
   *
   * @param sig - the signature object
   * @returns a new frozen `CPLRecord`
   */
  withSignature(sig: Record<string, unknown>): CPLRecord {
    const data = cloneValue(this.#data) as Record<string, unknown>;
    const integrity = data.integrity as Record<string, unknown>;
    Object.defineProperty(integrity, 'signature', {
      value: cloneValue(sig),
      enumerable: true,
      writable: true,
      configurable: true,
    });
    return new CPLRecord(data);
  }

  /**
   * The record hash of this record (PEL 3.4).
   *
   * @returns `sha256:` plus 64 lowercase hex digits
   */
  computeRecordHash(): string {
    return pelRecordHash(this.toDict());
  }

  /**
   * Whether `integrity.record_hash` equals the recomputed hash.
   *
   * @returns true when the record hash verifies
   */
  verifyRecordHash(): boolean {
    return this.integrity.record_hash === this.computeRecordHash();
  }

  /**
   * Whether `integrity.content_hash` covers `content` (PEL 3.2).
   *
   * @param content - the output content to check
   * @returns true when the content hash verifies
   */
  verifyIntegrity(content: string | Uint8Array): boolean {
    return this.integrity.content_hash === contentHash(content);
  }

  /**
   * The CPL coordinate (CPL 3.10).
   *
   * @returns `[cpl_version, record_id, integrity.record_hash]`
   */
  getCoordinate(): [string, string, string] {
    return [this.cpl_version, this.record_id, this.integrity.record_hash];
  }
}

/** A `cpl_record` input reference to a record (CPL 3.7). */
function buildRecordRef(record: CPLRecord): InputRef {
  return {
    ref_type: 'cpl_record',
    ref_id: record.record_id,
    hash: record.integrity.record_hash,
  };
}

/** A fresh copy of a caller-supplied input reference. */
function cloneInputRef(ref: InputRef): InputRef {
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(ref)) {
    out[key] = cloneValue(ref[key]);
  }
  return out as InputRef;
}

/**
 * Write the context block of a record being created: the members that are
 * present, each a fresh copy, with unknown members kept (PEL 2.3).
 */
function contextToDict(context: Context): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const key of CONTEXT_STRING_LISTS) {
    const value = context[key];
    if (value !== undefined) {
      out[key] = (value as string[]).slice();
    }
  }
  if (context.provider_refs !== undefined) {
    out.provider_refs = (context.provider_refs as Record<string, unknown>[]).map((ref) => {
      const entry: Record<string, unknown> = {
        provider: ref.provider,
        request_id: ref.request_id,
      };
      copyUnknown(entry, ref, KNOWN_PROVIDER_REF);
      return entry;
    });
  }
  copyUnknown(out, context, KNOWN_CONTEXT);
  return out;
}

/**
 * Copy the members of `source` not in `known` into `target` as fresh values.
 */
function copyUnknown(
  target: Record<string, unknown>,
  source: Record<string, unknown>,
  known: readonly string[],
): void {
  for (const key of Object.keys(source)) {
    if (known.indexOf(key) === -1) {
      Object.defineProperty(target, key, {
        value: cloneValue(source[key]),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
}
