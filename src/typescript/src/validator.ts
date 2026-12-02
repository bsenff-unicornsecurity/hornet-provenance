/**
 * CPL v0.2 record validation and verification (CPL section 6, PEL sections
 * 2.2 and 5).
 *
 * {@link validateRecordBytes} runs the full PEL 5.2 procedure on a received
 * document: step 0 (load the trust store), step 1 (strict parse, PEL 2.2),
 * step 2 (record model, CPL 6), steps 3 to 5 (parameters, record and
 * content hashes) and steps 6 to 13 (signature, delegated to
 * `verifySignature` of ./signing). {@link validateRecord} does the same for
 * an already-parsed value. Both return a {@link ValidationReport} whose
 * `toDict()` is the PEL 5.3 result object, and neither throws on any input.
 *
 * {@link parseStrict} is the strict parser of PEL 2.2; it is also used for
 * bundles (CPL 5.4 step 3) and by `CPLRecord.fromJSON`.
 */

import { CanonicalRecord, PREPARED, type Prepared, preparedFor } from './canonical';
import { hasLoneSurrogate, isUnsafeIntegralNumber } from './jcs';
import * as pel from './pel';
import { PELError, isValidTimestamp, verifySignature } from './signing';
import { PinnedKey, TrustStore, loadKeyFile } from './trust';
import { RECORD_ID_PATTERN } from './types';

/** The PEL 2.5 parse codes in rank order (PEL 2.2). */
export const PARSE_CODES: readonly string[] = Object.freeze([
  'invalid_json',
  'limit_exceeded',
  'duplicate_key',
  'number_not_finite',
  'integer_out_of_range',
  'lone_surrogate',
]);

/** The CPL 6.3 record-model error codes in precedence order. */
export const CODE_ORDER: readonly string[] = Object.freeze([
  'unsupported_version',
  'missing_field',
  'unknown_field',
  'invalid_field',
  'invalid_timestamp',
  'duplicate_input_ref',
]);

/** Extension names registered in CPL 3.9. */
export const REGISTERED_EXTENSIONS: ReadonlySet<string> = new Set([
  'x-hcpl-retroactive',
  'x-hcpl-transition',
  'x-hcpl-relations',
  'x-hcpl-iteration',
  'x-hcpl-profile',
  'x-hcpl-release-source',
]);

/** One JSON Pointer token: a member name or an array index. */
export type PathToken = string | number;

type JsonObject = Record<string, unknown>;

const MAX_SAFE = Number.MAX_SAFE_INTEGER;
const HASH = /^sha256:[0-9a-f]{64}$/;
const HMAC = /^hmac-sha256:[0-9a-f]{64}$/;
const KEY_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const TOKEN = /^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-]{2,3})?$/;
const EXT = /^x-[a-z0-9]+(-[a-z0-9]+)+$/;

const PRODUCER_TYPES = ['local_llm', 'external_llm', 'tool', 'orchestrator', 'agent', 'human'];
const ENVIRONMENTS = ['local', 'remote', 'hybrid'];
const OPERATIONS = [
  'generate',
  'summarize',
  'translate',
  'plan',
  'route',
  'compose',
  'retrieve',
  'edit',
  'review',
  'verify',
  'build',
  'publish',
  'decide',
];
/** Registered relations of a `cpl_record` input (CPL 3.13). */
const RELATIONS = ['derived_from', 'triggered_by', 'supersedes'] as const;

const REF_TYPES = [
  'cpl_record',
  'user_input',
  'memory',
  'document',
  'tool_result',
  'artifact',
  'attestation',
];
const CONTEXT_LISTS = [
  'models_used',
  'datasets',
  'planning_docs',
  'memory_sources',
  'tools_invoked',
];

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

/** One record-model finding (CPL 6.2). */
export interface Finding {
  /** A CPL 6.3 code. */
  readonly code: string;
  /** The RFC 6901 JSON Pointer of the finding. */
  readonly path: string;
  /** `'error'` or `'warning'`. */
  readonly severity: 'error' | 'warning';
}

/** A `{code, path}` warning of the PEL 5.3 result. */
export interface ReportWarning {
  /** The warning code (for example `unknown_extension`). */
  readonly code: string;
  /** Its JSON Pointer. */
  readonly path: string;
}

/**
 * The result of {@link validateRecord} (PEL 5.3), frozen at construction.
 * `toDict()` returns exactly the seven PEL 5.3 members; `findings` holds the
 * record-model findings and is not part of that object.
 */
export class ValidationReport {
  /** True only when every step of PEL 5.2 passed. */
  readonly valid: boolean;
  /** The failing step's code, or null when valid. */
  readonly errorCode: string | null;
  /** The JSON Pointer of the failure; null when valid and for invalid_key_file. */
  readonly errorPath: string | null;
  /** The recomputed record hash, or null when it cannot be computed. */
  readonly recordHash: string | null;
  /** True only when step 12 passed. */
  readonly signed: boolean;
  /** `integrity.signature.key_id` when it is a string, else null. */
  readonly keyId: string | null;
  /** The warnings (reported whenever step 2 ran). */
  readonly warnings: readonly ReportWarning[];
  /** The step 2 findings (errors by precedence, then warnings). */
  readonly findings: readonly Finding[];

  /**
   * Build a frozen report.
   *
   * @param valid - true only when every step passed
   * @param errorCode - the failing code or null
   * @param errorPath - the failing JSON Pointer or null
   * @param recordHash - the recomputed record hash or null
   * @param signed - true only when step 12 passed
   * @param keyId - the signature key_id or null
   * @param warnings - the warnings
   * @param findings - the step 2 findings
   */
  constructor(
    valid: boolean,
    errorCode: string | null,
    errorPath: string | null,
    recordHash: string | null,
    signed: boolean,
    keyId: string | null,
    warnings: readonly ReportWarning[] = [],
    findings: readonly Finding[] = [],
  ) {
    this.valid = valid;
    this.errorCode = errorCode;
    this.errorPath = errorPath;
    this.recordHash = recordHash;
    this.signed = signed;
    this.keyId = keyId;
    this.warnings = Object.freeze(
      warnings.map((w) => Object.freeze({ code: w.code, path: w.path })),
    );
    this.findings = Object.freeze([...findings]);
    Object.freeze(this);
  }

  /** The PEL 5.3 object: exactly the seven members, in PEL order, snake_case. */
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

function fail(
  code: string,
  path: string | null,
  recordHash: string | null = null,
  keyId: string | null = null,
  warnings: readonly ReportWarning[] = [],
  findings: readonly Finding[] = [],
): ValidationReport {
  return new ValidationReport(false, code, path, recordHash, false, keyId, warnings, findings);
}

// ---------------------------------------------------------------------------
// JSON Pointer and document order
// ---------------------------------------------------------------------------

/** The RFC 6901 JSON Pointer of `tokens` (`~` becomes `~0`, `/` becomes `~1`). */
export function pointer(tokens: readonly PathToken[]): string {
  return tokens.map((t) => '/' + String(t).replace(/~/g, '~0').replace(/\//g, '~1')).join('');
}

/**
 * Compare two token paths in document order (CPL 6.2): token by token,
 * array indices numerically and before member names, member names by
 * UTF-16 code units (JCS order), and a path before every path it prefixes.
 * Usable as an Array.prototype.sort comparator.
 */
export function compareDocumentOrder(a: readonly PathToken[], b: readonly PathToken[]): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = a[i];
    const y = b[i];
    if (typeof x === 'number' && typeof y === 'number') {
      if (x !== y) {
        return x < y ? -1 : 1;
      }
    } else if (typeof x === 'number') {
      return -1;
    } else if (typeof y === 'number') {
      return 1;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return a.length - b.length;
}

// ---------------------------------------------------------------------------
// Strict parsing (PEL 2.2)
// ---------------------------------------------------------------------------

function isPlainObject(value: unknown): value is JsonObject {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function has(obj: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function defineMember(target: JsonObject, key: string, value: unknown): void {
  if (key in target) {
    // An existing member, `__proto__` or another name inherited from
    // Object.prototype: define it as an own data member (never assign
    // through the prototype).
    Object.defineProperty(target, key, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  } else {
    // Same own enumerable, writable, configurable data member, faster.
    target[key] = value;
  }
}

function rank(flags: Set<string>): string | null {
  for (const code of PARSE_CODES) {
    if (flags.has(code)) {
      return code;
    }
  }
  return null;
}

class SyntaxFailure extends Error {}

type Frame =
  | { kind: 'array'; value: unknown[] }
  | { kind: 'object'; value: JsonObject; key: string; names: Set<string> };

const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?/y;
const HEX4 = /^[0-9A-Fa-f]{4}$/;
const LITERALS = [
  ['true', true],
  ['false', false],
  ['null', null],
] as const;
const NON_FINITE = ['NaN', 'Infinity', '-Infinity'] as const;
const FRACTION_OR_EXPONENT = /[.eE]/;

/** Iterative RFC 8259 parser; records PEL 2.2 flags instead of failing on them. */
function parseText(text: string, maxDepth: number, flags: Set<string>): unknown {
  let pos = 0;
  const n = text.length;
  const stack: Frame[] = [];

  const skipWs = (): void => {
    while (pos < n) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  };

  const parseString = (): string => {
    pos++;
    let out = '';
    let start = pos;
    for (;;) {
      if (pos >= n) {
        throw new SyntaxFailure('unterminated string');
      }
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        out += text.slice(start, pos);
        pos++;
        break;
      }
      if (c < 0x20) {
        throw new SyntaxFailure('control character in string');
      }
      if (c === 0x5c) {
        out += text.slice(start, pos);
        const e = text[pos + 1];
        if (e === 'u') {
          const hex = text.slice(pos + 2, pos + 6);
          if (!HEX4.test(hex)) {
            throw new SyntaxFailure('invalid unicode escape');
          }
          out += String.fromCharCode(parseInt(hex, 16));
          pos += 6;
        } else {
          const simple = '"\\/bfnrt'.indexOf(e === undefined ? 'x' : e);
          if (simple < 0) {
            throw new SyntaxFailure('invalid escape');
          }
          out += '"\\/\b\f\n\r\t'[simple];
          pos += 2;
        }
        start = pos;
        continue;
      }
      pos++;
    }
    if (hasLoneSurrogate(out)) {
      flags.add('lone_surrogate');
    }
    return out;
  };

  /** Parse a scalar, or open a container (then returns undefined). */
  const parseValue = (): { value: unknown } | undefined => {
    if (pos >= n) {
      throw new SyntaxFailure('unexpected end of input');
    }
    const c = text[pos];
    if (c === '[' || c === '{') {
      pos++;
      if (c === '[') {
        stack.push({ kind: 'array', value: [] });
      } else {
        stack.push({ kind: 'object', value: {}, key: '', names: new Set() });
      }
      if (stack.length > maxDepth) {
        flags.add('limit_exceeded');
      }
      return undefined;
    }
    if (c === '"') {
      return { value: parseString() };
    }
    for (const [word, value] of LITERALS) {
      if (text.startsWith(word, pos)) {
        pos += word.length;
        return { value };
      }
    }
    for (const word of NON_FINITE) {
      if (text.startsWith(word, pos)) {
        pos += word.length;
        flags.add('number_not_finite');
        return { value: null };
      }
    }
    NUMBER.lastIndex = pos;
    const m = NUMBER.exec(text);
    if (m === null) {
      throw new SyntaxFailure('unexpected character');
    }
    const token = m[0];
    pos += token.length;
    const value = Number(token);
    if (FRACTION_OR_EXPONENT.test(token)) {
      if (!Number.isFinite(value)) {
        flags.add('number_not_finite');
        return { value: 0 };
      }
      if (isUnsafeIntegralNumber(value)) {
        flags.add('integer_out_of_range');
        return { value: 0 };
      }
    } else if (token.replace('-', '').length > 16 || !Number.isSafeInteger(value)) {
      flags.add('integer_out_of_range');
      return { value: 0 };
    }
    return { value };
  };

  const readName = (frame: Frame & { kind: 'object' }): void => {
    if (text[pos] !== '"') {
      throw new SyntaxFailure('expected a member name');
    }
    const key = parseString();
    if (frame.names.has(key)) {
      flags.add('duplicate_key');
    }
    frame.names.add(key);
    frame.key = key;
    skipWs();
    if (text[pos] !== ':') {
      throw new SyntaxFailure('expected a colon');
    }
    pos++;
    skipWs();
  };

  skipWs();
  let result = parseValue();
  for (;;) {
    if (result === undefined) {
      const frame = stack[stack.length - 1];
      skipWs();
      if (text[pos] === (frame.kind === 'array' ? ']' : '}')) {
        pos++;
        stack.pop();
        result = { value: frame.value };
      } else {
        if (frame.kind === 'object') {
          readName(frame);
        }
        result = parseValue();
        continue;
      }
    }
    if (stack.length === 0) {
      break;
    }
    const frame = stack[stack.length - 1];
    if (frame.kind === 'array') {
      frame.value.push(result.value);
    } else {
      defineMember(frame.value, frame.key, result.value);
    }
    skipWs();
    const c = text[pos];
    if (c === ',') {
      pos++;
      skipWs();
      if (frame.kind === 'object') {
        readName(frame);
      }
      result = parseValue();
      continue;
    }
    if ((frame.kind === 'array' && c === ']') || (frame.kind === 'object' && c === '}')) {
      pos++;
      stack.pop();
      result = { value: frame.value };
      continue;
    }
    throw new SyntaxFailure('expected a comma or a closing bracket');
  }
  skipWs();
  if (pos !== n) {
    throw new SyntaxFailure('extra data after the JSON text');
  }
  return result.value;
}

/**
 * Throw RangeError unless maxDepth is an integer from 1 to 256 (CPL 4.4: the
 * nesting limit may be lowered, never raised).
 *
 * @param maxDepth - the requested nesting depth limit
 * @throws RangeError for any other value (a caller error, never a PELError)
 */
function requireMaxDepth(maxDepth: unknown): void {
  if (
    typeof maxDepth !== 'number' ||
    !Number.isInteger(maxDepth) ||
    maxDepth < 1 ||
    maxDepth > pel.MAX_NESTING_DEPTH
  ) {
    throw new RangeError(`maxDepth must be an integer from 1 to ${pel.MAX_NESTING_DEPTH}`);
  }
}

/**
 * Parse one JSON document per PEL 2.2 and return its value.
 *
 * @param data - the document: UTF-8 bytes, or text
 * @param maxDepth - the nesting depth limit (CPL 4.4)
 * @returns the parsed value; a member named `__proto__` is an own data member
 * @throws PELError with path `''` and the first applicable code in PEL 2.2
 *   rank order: `invalid_json` (not UTF-8, a string with a lone surrogate
 *   code unit, a leading byte order mark, or not exactly one JSON text),
 *   `limit_exceeded`, `duplicate_key`, `number_not_finite`,
 *   `integer_out_of_range`, `lone_surrogate`. Nothing else is thrown, for
 *   any input size or depth.
 */
export function parseStrict(
  data: Uint8Array | string,
  maxDepth: number = pel.MAX_NESTING_DEPTH,
): unknown {
  requireMaxDepth(maxDepth);
  let text: string;
  if (typeof data === 'string') {
    if (hasLoneSurrogate(data)) {
      throw new PELError('invalid_json', 'text cannot be encoded as UTF-8', '');
    }
    text = data;
  } else if (data instanceof Uint8Array) {
    try {
      text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data);
    } catch {
      throw new PELError('invalid_json', 'not valid UTF-8', '');
    }
  } else {
    throw new PELError('invalid_json', 'expected bytes or text', '');
  }
  if (text.charCodeAt(0) === 0xfeff) {
    throw new PELError('invalid_json', 'byte order mark', '');
  }
  const flags = new Set<string>();
  let value: unknown;
  try {
    value = parseText(text, maxDepth, flags);
  } catch {
    throw new PELError('invalid_json', 'not exactly one JSON text', '');
  }
  const code = rank(flags);
  if (code !== null) {
    throw new PELError(code, code, '');
  }
  return value;
}

/**
 * Apply the PEL 2.2 rules to an already-parsed value; return the first code
 * or null. Any value that is not null, a boolean, a string, a number, an
 * array or a plain object is `invalid_json`; nesting deeper than `maxDepth`
 * is `limit_exceeded` (containers below that depth are not visited, so a
 * cyclic value terminates); then `number_not_finite` (NaN, +-Infinity),
 * `integer_out_of_range` (an integral number outside +-(2^53-1) that
 * JSON.stringify writes as an integer literal, i.e. below 1e21 in
 * magnitude) and `lone_surrogate` (in a string or a member name).
 * Iterative.
 */
export function checkValue(
  value: unknown,
  maxDepth: number = pel.MAX_NESTING_DEPTH,
): string | null {
  requireMaxDepth(maxDepth);
  const flags = new Set<string>();
  let deepest = 0;
  const stack: [unknown, number][] = [[value, 0]];
  while (stack.length > 0) {
    const [item, depth0] = stack.pop() as [unknown, number];
    let depth = depth0;
    if (typeof item === 'string') {
      if (hasLoneSurrogate(item)) {
        flags.add('lone_surrogate');
      }
    } else if (item === null || typeof item === 'boolean') {
      // fine
    } else if (typeof item === 'number') {
      if (!Number.isFinite(item)) {
        flags.add('number_not_finite');
      } else if (isUnsafeIntegralNumber(item)) {
        flags.add('integer_out_of_range');
      }
    } else if (Array.isArray(item) || isPlainObject(item)) {
      depth += 1;
      if (depth > deepest) {
        deepest = depth;
      }
      if (depth > maxDepth) {
        continue;
      }
      if (Array.isArray(item)) {
        for (let i = 0; i < item.length; i++) {
          stack.push([item[i], depth]);
        }
      } else {
        for (const key of Object.keys(item)) {
          stack.push([key, depth]);
          stack.push([item[key], depth]);
        }
      }
    } else {
      flags.add('invalid_json');
    }
  }
  if (deepest > maxDepth) {
    flags.add('limit_exceeded');
  }
  return rank(flags);
}

// ---------------------------------------------------------------------------
// Record model (CPL 3, 6)
// ---------------------------------------------------------------------------

type Raw = [string, PathToken[], 'error' | 'warning'];

function isNumber(v: unknown): v is number {
  return typeof v === 'number';
}

function isInteger(v: unknown): boolean {
  return typeof v === 'number' && Number.isInteger(v) && Math.abs(v) <= MAX_SAFE;
}

function isHash(v: unknown): boolean {
  return typeof v === 'string' && HASH.test(v);
}

function nonEmptyStr(v: unknown): boolean {
  return typeof v === 'string' && v !== '';
}

function vocab(v: unknown, known: readonly string[], extensions: boolean): boolean {
  if (typeof v !== 'string') {
    return false;
  }
  return known.includes(v) || (extensions && EXT.test(v));
}

class Checker {
  readonly found: Raw[] = [];

  add(code: string, path: PathToken[], severity: 'error' | 'warning' = 'error'): void {
    this.found.push([code, path, severity]);
  }

  closed(obj: JsonObject, allowed: readonly string[], path: PathToken[]): void {
    for (const key of Object.keys(obj)) {
      if (!allowed.includes(key)) {
        this.add('unknown_field', [...path, key]);
      }
    }
  }

  member(
    obj: JsonObject,
    key: string,
    path: PathToken[],
    check: (v: unknown) => boolean,
    required = true,
  ): void {
    if (!has(obj, key)) {
      if (required) {
        this.add('missing_field', [...path, key]);
      }
      return;
    }
    if (!check(obj[key])) {
      this.add('invalid_field', [...path, key]);
    }
  }

  timestamp(obj: JsonObject, key: string, path: PathToken[]): void {
    if (!has(obj, key)) {
      this.add('missing_field', [...path, key]);
    } else if (typeof obj[key] !== 'string') {
      this.add('invalid_field', [...path, key]);
    } else if (!isValidTimestamp(obj[key])) {
      this.add('invalid_timestamp', [...path, key]);
    }
  }

  obj(parent: JsonObject, key: string, path: PathToken[], required: boolean): JsonObject | null {
    if (!has(parent, key)) {
      if (required) {
        this.add('missing_field', [...path, key]);
      }
      return null;
    }
    const value = parent[key];
    if (!isPlainObject(value)) {
      this.add('invalid_field', [...path, key]);
      return null;
    }
    return value;
  }

  record(rec: JsonObject): void {
    this.closed(
      rec,
      [
        'cpl_version',
        'record_id',
        'timestamp_utc',
        'origin',
        'input_refs',
        'transformation',
        'integrity',
        'context',
        'extensions',
      ],
      [],
    );
    if (!has(rec, 'cpl_version') || rec.cpl_version !== '0.2') {
      this.add('unsupported_version', ['cpl_version']);
    }
    this.member(rec, 'record_id', [], (v) => typeof v === 'string' && RECORD_ID_PATTERN.test(v));
    this.timestamp(rec, 'timestamp_utc', []);
    const origin = this.obj(rec, 'origin', [], true);
    if (origin !== null) {
      this.origin(origin);
    }
    this.inputRefs(rec);
    const transformation = this.obj(rec, 'transformation', [], true);
    if (transformation !== null) {
      this.transformation(transformation);
    }
    const context = this.obj(rec, 'context', [], false);
    if (context !== null) {
      this.context(context);
    }
    const integrity = this.obj(rec, 'integrity', [], true);
    if (integrity !== null) {
      this.integrity(integrity);
    }
    if (has(rec, 'extensions')) {
      this.extensions(rec.extensions, rec);
    }
  }

  origin(o: JsonObject): void {
    const p: PathToken[] = ['origin'];
    this.closed(
      o,
      ['producer_type', 'producer_id', 'producer_version', 'execution_environment'],
      p,
    );
    this.member(o, 'producer_type', p, (v) => vocab(v, PRODUCER_TYPES, true));
    this.member(o, 'producer_id', p, nonEmptyStr);
    this.member(o, 'producer_version', p, nonEmptyStr);
    this.member(o, 'execution_environment', p, (v) => vocab(v, ENVIRONMENTS, false));
  }

  inputRefs(rec: JsonObject): void {
    if (!has(rec, 'input_refs')) {
      this.add('missing_field', ['input_refs']);
      return;
    }
    const refs = rec.input_refs;
    if (!Array.isArray(refs)) {
      this.add('invalid_field', ['input_refs']);
      return;
    }
    const seen = new Set<string>();
    refs.forEach((entry: unknown, index: number) => {
      const p: PathToken[] = ['input_refs', index];
      if (!isPlainObject(entry)) {
        this.add('invalid_field', p);
        return;
      }
      this.closed(entry, ['ref_type', 'ref_id', 'hash'], p);
      this.member(entry, 'ref_type', p, (v) => vocab(v, REF_TYPES, true));
      this.member(entry, 'ref_id', p, nonEmptyStr);
      this.member(entry, 'hash', p, isHash);
      const refType = has(entry, 'ref_type') ? entry.ref_type : undefined;
      const refId = has(entry, 'ref_id') ? entry.ref_id : undefined;
      if (typeof refType === 'string' && typeof refId === 'string') {
        const pair = JSON.stringify([refType, refId]);
        if (seen.has(pair)) {
          this.add('duplicate_input_ref', p);
        }
        seen.add(pair);
      }
    });
  }

  transformation(t: JsonObject): void {
    const p: PathToken[] = ['transformation'];
    this.closed(
      t,
      [
        'operation',
        'parameters',
        'parameters_hash',
        'system_prompt_hash',
        'input_hash',
        'hash_alg',
        'hash_key_id',
        'description',
      ],
      p,
    );
    this.member(t, 'operation', p, (v) => vocab(v, OPERATIONS, true));
    const params = this.obj(t, 'parameters', p, false);
    if (params !== null) {
      this.parameters(params);
    }
    this.member(t, 'parameters_hash', p, isHash);
    let mode: string | null = 'sha256';
    if (has(t, 'hash_alg')) {
      mode = t.hash_alg === 'sha256' || t.hash_alg === 'hmac-sha256' ? t.hash_alg : null;
      if (mode === null) {
        this.add('invalid_field', [...p, 'hash_alg']);
      }
    }
    const hasKey = has(t, 'hash_key_id');
    if (hasKey && !(typeof t.hash_key_id === 'string' && KEY_ID.test(t.hash_key_id))) {
      this.add('invalid_field', [...p, 'hash_key_id']);
    } else if (mode === 'hmac-sha256' && !hasKey) {
      this.add('invalid_field', [...p, 'hash_key_id']);
    } else if (mode === 'sha256' && hasKey) {
      this.add('invalid_field', [...p, 'hash_key_id']);
    }
    const pattern = mode === 'hmac-sha256' ? HMAC : HASH;
    for (const key of ['system_prompt_hash', 'input_hash']) {
      if (!has(t, key)) {
        continue;
      }
      const value = t[key];
      if (mode !== null) {
        if (typeof value !== 'string' || !pattern.test(value)) {
          this.add('invalid_field', [...p, key]);
        }
      } else if (typeof value !== 'string') {
        this.add('invalid_field', [...p, key]);
      }
    }
    this.member(t, 'description', p, (v) => typeof v === 'string', false);
  }

  parameters(params: JsonObject): void {
    const p: PathToken[] = ['transformation', 'parameters'];
    this.closed(
      params,
      [
        'temperature',
        'top_p',
        'top_k',
        'max_tokens',
        'seed',
        'stop_sequences',
        'provider_specific',
      ],
      p,
    );
    this.member(params, 'temperature', p, (v) => isNumber(v) && v >= 0 && v <= 2, false);
    this.member(params, 'top_p', p, (v) => isNumber(v) && v >= 0 && v <= 1, false);
    this.member(params, 'top_k', p, (v) => isInteger(v) && (v as number) >= 0, false);
    this.member(params, 'max_tokens', p, (v) => isInteger(v) && (v as number) >= 1, false);
    this.member(params, 'seed', p, isInteger, false);
    if (has(params, 'stop_sequences')) {
      const stops = params.stop_sequences;
      if (!Array.isArray(stops)) {
        this.add('invalid_field', [...p, 'stop_sequences']);
      } else {
        stops.forEach((item: unknown, index: number) => {
          if (typeof item !== 'string') {
            this.add('invalid_field', [...p, 'stop_sequences', index]);
          }
        });
      }
    }
    this.member(params, 'provider_specific', p, isPlainObject, false);
  }

  context(c: JsonObject): void {
    const p: PathToken[] = ['context'];
    this.closed(c, [...CONTEXT_LISTS, 'provider_refs'], p);
    for (const key of CONTEXT_LISTS) {
      if (!has(c, key)) {
        continue;
      }
      const value = c[key];
      if (!Array.isArray(value)) {
        this.add('invalid_field', [...p, key]);
        continue;
      }
      value.forEach((item: unknown, index: number) => {
        if (typeof item !== 'string') {
          this.add('invalid_field', [...p, key, index]);
        }
      });
    }
    if (has(c, 'provider_refs')) {
      const refs = c.provider_refs;
      if (!Array.isArray(refs)) {
        this.add('invalid_field', [...p, 'provider_refs']);
        return;
      }
      refs.forEach((entry: unknown, index: number) => {
        const q: PathToken[] = [...p, 'provider_refs', index];
        if (!isPlainObject(entry)) {
          this.add('invalid_field', q);
          return;
        }
        this.closed(entry, ['provider', 'request_id'], q);
        this.member(entry, 'provider', q, nonEmptyStr);
        this.member(entry, 'request_id', q, nonEmptyStr);
      });
    }
  }

  integrity(i: JsonObject): void {
    const p: PathToken[] = ['integrity'];
    this.closed(i, ['content_hash', 'record_hash', 'signature'], p);
    this.member(i, 'content_hash', p, isHash);
    this.member(i, 'record_hash', p, isHash);
    const sig = this.obj(i, 'signature', p, false);
    if (sig === null) {
      return;
    }
    const q: PathToken[] = [...p, 'signature'];
    this.closed(
      sig,
      ['algorithm', 'key_id', 'signer_id', 'signed_at', 'value', 'timestamp_token'],
      q,
    );
    this.member(sig, 'algorithm', q, nonEmptyStr);
    this.member(sig, 'key_id', q, nonEmptyStr);
    this.member(sig, 'signer_id', q, nonEmptyStr);
    this.timestamp(sig, 'signed_at', q);
    this.member(sig, 'value', q, (v) => typeof v === 'string');
    this.member(
      sig,
      'timestamp_token',
      q,
      (v) => typeof v === 'string' && v.length >= 64 && TOKEN.test(v),
      false,
    );
  }

  /** Check an `x-hcpl-retroactive` value (CPL 3.9) at `q`. */
  retroactive(value: JsonObject, q: PathToken[]): void {
    this.closed(value, ['source', 'recorded_at'], q);
    this.member(value, 'source', q, nonEmptyStr);
    this.timestamp(value, 'recorded_at', q);
  }

  /**
   * Check an `x-hcpl-transition` value (CPL 3.12) at `q` against `refs`, the
   * record's `input_refs` (any value; only an array is searched).
   */
  transition(value: JsonObject, q: PathToken[], refs: unknown): void {
    this.closed(value, ['subject_type', 'subject_id', 'from', 'to', 'sequence'], q);
    const state = (v: unknown): boolean => v === null || (typeof v === 'string' && v.length > 0);
    this.member(value, 'subject_type', q, (v) => vocab(v, REF_TYPES, true));
    this.member(value, 'subject_id', q, nonEmptyStr);
    this.member(value, 'from', q, state);
    this.member(value, 'to', q, state);
    this.member(value, 'sequence', q, (v) => isInteger(v) && (v as number) >= 1, false);
    const type = has(value, 'subject_type') ? value.subject_type : undefined;
    const id = has(value, 'subject_id') ? value.subject_id : undefined;
    if (
      typeof type === 'string' &&
      vocab(type, REF_TYPES, true) &&
      typeof id === 'string' &&
      id.length > 0 &&
      Array.isArray(refs) &&
      !refs.some((e) => isPlainObject(e) && e.ref_type === type && e.ref_id === id)
    ) {
      this.add('invalid_field', [...q, 'subject_id']);
    }
  }

  /**
   * Check an `x-hcpl-relations` value (CPL 3.13) at `q` against `refs`, the
   * record's `input_refs`: one finding per offending member.
   */
  relations(value: JsonObject, q: PathToken[], refs: unknown): void {
    const names = Object.keys(value);
    if (names.length === 0) {
      this.add('invalid_field', q);
      return;
    }
    const parents = Array.isArray(refs)
      ? new Set(
          refs
            .filter((e) => isPlainObject(e) && e.ref_type === 'cpl_record')
            .map((e) => (e as JsonObject).ref_id)
            .filter((id) => typeof id === 'string'),
        )
      : null;
    for (const name of names) {
      if ((parents !== null && !parents.has(name)) || !vocab(value[name], RELATIONS, true)) {
        this.add('invalid_field', [...q, name]);
      }
    }
  }

  /** Check an `x-hcpl-iteration` value (CPL 3.13) at `q`. */
  iteration(value: JsonObject, q: PathToken[]): void {
    this.closed(value, ['loop_id', 'iteration'], q);
    this.member(value, 'loop_id', q, nonEmptyStr);
    this.member(value, 'iteration', q, (v) => isInteger(v) && (v as number) >= 1);
  }

  /**
   * Check an `x-hcpl-profile` value (CPL 3.14) at `q`; `integrity` is the
   * record's `integrity` (a chained-only record carries no signature).
   */
  profile(value: JsonObject, q: PathToken[], integrity: unknown): void {
    const names = Object.keys(value);
    if (names.length === 0) {
      this.add('invalid_field', q);
      return;
    }
    this.closed(value, ['signing', 'content', 'content_reason'], q);
    if (has(value, 'signing')) {
      const signing = value.signing;
      if (signing !== 'signed' && signing !== 'chained-only') {
        this.add('invalid_field', [...q, 'signing']);
      } else if (
        signing === 'chained-only' &&
        isPlainObject(integrity) &&
        has(integrity, 'signature')
      ) {
        this.add('invalid_field', [...q, 'signing']);
      }
    }
    if (has(value, 'content') && value.content !== 'full' && value.content !== 'digest-only') {
      this.add('invalid_field', [...q, 'content']);
    }
    if (has(value, 'content_reason')) {
      const reason = value.content_reason;
      if (typeof reason !== 'string' || reason === '' || value.content !== 'digest-only') {
        this.add('invalid_field', [...q, 'content_reason']);
      }
    }
  }

  releaseSource(value: JsonObject, path: PathToken[]): void {
    const fields = ['commit', 'tree', 'manifest_sha256'];
    for (const field of Object.keys(value)) {
      if (!fields.includes(field)) this.add('unknown_field', [...path, field]);
    }
    for (const field of fields) {
      if (!has(value, field)) {
        this.add('missing_field', [...path, field]);
      } else {
        const member = value[field];
        const pattern = field === 'manifest_sha256' ? HASH : /^[0-9a-f]{40}$/;
        if (typeof member !== 'string' || !pattern.test(member)) {
          this.add('invalid_field', [...path, field]);
        }
      }
    }
  }

  extensions(ext: unknown, rec: JsonObject): void {
    const refs = rec.input_refs;
    const p: PathToken[] = ['extensions'];
    if (!isPlainObject(ext) || Object.keys(ext).length === 0) {
      this.add('invalid_field', p);
      return;
    }
    for (const name of Object.keys(ext)) {
      const q: PathToken[] = [...p, name];
      const value = ext[name];
      if (!EXT.test(name)) {
        this.add('invalid_field', q);
      } else if (!REGISTERED_EXTENSIONS.has(name)) {
        this.add('unknown_extension', q, 'warning');
      } else if (!isPlainObject(value)) {
        this.add('invalid_field', q);
      } else if (name === 'x-hcpl-retroactive') {
        this.retroactive(value, q);
      } else if (name === 'x-hcpl-transition') {
        this.transition(value, q, refs);
      } else if (name === 'x-hcpl-relations') {
        this.relations(value, q, refs);
      } else if (name === 'x-hcpl-iteration') {
        this.iteration(value, q);
      } else if (name === 'x-hcpl-profile') {
        this.profile(value, q, rec.integrity);
      } else {
        this.releaseSource(value, q);
      }
    }
  }
}

/**
 * Every CPL 6 finding of a parsed record value: errors first, ordered by
 * CPL 6.2 precedence ({@link CODE_ORDER}, then document order), followed by
 * the warnings in document order. A value that is not a plain object yields
 * the single finding `invalid_field` at `''`.
 */
export function checkRecordModel(value: unknown): Finding[] {
  if (!isPlainObject(value)) {
    return [{ code: 'invalid_field', path: '', severity: 'error' }];
  }
  const checker = new Checker();
  checker.record(value);
  const errors = checker.found.filter((f) => f[2] === 'error');
  const warnings = checker.found.filter((f) => f[2] === 'warning');
  errors.sort(
    (a, b) =>
      CODE_ORDER.indexOf(a[0]) - CODE_ORDER.indexOf(b[0]) || compareDocumentOrder(a[1], b[1]),
  );
  warnings.sort((a, b) => compareDocumentOrder(a[1], b[1]));
  return [...errors, ...warnings].map(([code, path, severity]) => ({
    code,
    path: pointer(path),
    severity,
  }));
}

// ---------------------------------------------------------------------------
// Verification (PEL 5.2)
// ---------------------------------------------------------------------------

/** A trust store: anything with get(keyId) returning a PinnedKey or undefined. */
export interface KeyLookup {
  /** Return the pinned key for `keyId`, or undefined. */
  get(keyId: string): PinnedKey | undefined;
}

/** A key resolver: resolve(keyId) returns a base64url public key or null/undefined. */
export interface KeyResolver {
  /** Return the public key (unpadded base64url) for `keyId`, or null/undefined. */
  resolve(keyId: string): string | null | undefined;
}

/** What the validator accepts as trust (step 0). */
export type TrustInput =
  TrustStore | KeyLookup | KeyResolver | Uint8Array | string | null | undefined;

/**
 * Step 0: return a store usable by verifySignature (or null for no keys).
 * null/undefined give null; a TrustStore or any object with a get function
 * is used as is; an object with only a resolve function is adapted (a
 * string result becomes a PinnedKey, anything else or a throw is an
 * unknown key); bytes or text are loaded with loadKeyFile.
 *
 * @throws PELError `invalid_key_file` for anything else or a bad key file
 */
export function loadTrust(trust: unknown): KeyLookup | null {
  if (trust === null || trust === undefined) {
    return null;
  }
  if (trust instanceof TrustStore) {
    return trust;
  }
  if (typeof trust === 'string' || trust instanceof Uint8Array) {
    return loadKeyFile(trust);
  }
  if (typeof trust === 'object' || typeof trust === 'function') {
    const t = trust as { get?: unknown; resolve?: unknown };
    if (typeof t.get === 'function') {
      return trust as KeyLookup;
    }
    if (typeof t.resolve === 'function') {
      const resolver = trust as KeyResolver;
      return {
        get(keyId: string): PinnedKey | undefined {
          let publicKey: unknown;
          try {
            publicKey = resolver.resolve(keyId);
          } catch {
            return undefined;
          }
          return typeof publicKey === 'string' ? { keyId, publicKey } : undefined;
        },
      };
    }
  }
  throw new PELError('invalid_key_file', 'unsupported trust store type');
}

function signatureKeyId(value: unknown): string | null {
  if (isPlainObject(value) && has(value, 'integrity')) {
    const integrity = value.integrity;
    if (isPlainObject(integrity) && has(integrity, 'signature')) {
      const signature = integrity.signature;
      if (isPlainObject(signature) && has(signature, 'key_id')) {
        return typeof signature.key_id === 'string' ? signature.key_id : null;
      }
    }
  }
  return null;
}

function contentBytes(content: unknown): Uint8Array | null {
  if (content instanceof Uint8Array) {
    return content;
  }
  if (typeof content === 'string' && !hasLoneSurrogate(content)) {
    return Buffer.from(content, 'utf8');
  }
  return null;
}

/** Options of validateRecord / validateRecordBytes. */
export interface ValidateOptions {
  /** The content bytes (a string is UTF-8 encoded); null/undefined skips step 5. */
  content?: Uint8Array | string | null;
  /** Fail unsigned records with signature_missing. */
  requireSignature?: boolean;
}

/** CanonicalRecord.create, or null when it cannot be built (never throws). */
function prepare(value: unknown): CanonicalRecord | null {
  try {
    return CanonicalRecord.create(value);
  } catch {
    return null;
  }
}

function verify(
  value: unknown,
  store: KeyLookup | null,
  options: ValidateOptions,
): ValidationReport {
  const keyId = signatureKeyId(value);
  // The canonical member texts of the record, serialized once and reused
  // for the record hash and the signing input (same bytes): the ones
  // verifyBundle prepared for this record and passed in `options`, or new
  // ones. They go to verifySignature explicitly with the call below.
  const canonical = preparedFor(value, options) ?? prepare(value);
  let computed: string | null = null;
  if (isPlainObject(value)) {
    try {
      computed = canonical?.recordHash() ?? pel.recordHash(value);
    } catch {
      computed = null;
    }
  }
  const findings = checkRecordModel(value);
  const warnings = findings
    .filter((f) => f.severity === 'warning')
    .map((f) => ({ code: f.code, path: f.path }));
  const errors = findings.filter((f) => f.severity === 'error');
  if (errors.length > 0) {
    return fail(errors[0].code, errors[0].path, computed, keyId, warnings, findings);
  }
  const record = value as JsonObject;
  const recordHash = canonical?.recordHash() ?? pel.recordHash(record);
  const transformation = record.transformation as JsonObject;
  const expected = has(transformation, 'parameters')
    ? pel.parametersHash(transformation.parameters as JsonObject)
    : pel.EMPTY_HASH;
  if (transformation.parameters_hash !== expected) {
    return fail(
      'parameters_hash_mismatch',
      '/transformation/parameters_hash',
      recordHash,
      keyId,
      warnings,
      findings,
    );
  }
  const integrity = record.integrity as JsonObject;
  if (integrity.record_hash !== recordHash) {
    return fail(
      'record_hash_mismatch',
      '/integrity/record_hash',
      recordHash,
      keyId,
      warnings,
      findings,
    );
  }
  const content = options.content;
  if (content !== undefined && content !== null) {
    const data = contentBytes(content);
    if (data === null || pel.hashBytes(data) !== integrity.content_hash) {
      return fail(
        'content_hash_mismatch',
        '/integrity/content_hash',
        recordHash,
        keyId,
        warnings,
        findings,
      );
    }
  }
  let result;
  try {
    const signatureOptions: { requireSignature: boolean } & Prepared = {
      requireSignature: options.requireSignature === true,
      [PREPARED]: canonical,
    };
    result = verifySignature(record, store as TrustStore | null, signatureOptions);
  } catch {
    return fail(
      'signature_invalid',
      '/integrity/signature/value',
      recordHash,
      keyId,
      warnings,
      findings,
    );
  }
  return new ValidationReport(
    result.valid,
    result.errorCode,
    result.errorPath,
    recordHash,
    result.signed,
    keyId,
    warnings,
    findings,
  );
}

/**
 * Verify an already-parsed record value (PEL 5.2 steps 0 and 2 to 13, with
 * the step 1 rules applied to the value by {@link checkValue}).
 *
 * Every step reads `value` before the key lookup (step 9), so a lookup or
 * resolver that mutates `value` does not change the report: it is computed
 * from the record as it was when verification started.
 *
 * @param value - the parsed record
 * @param trust - see {@link loadTrust}
 * @param options - content (step 5) and requireSignature
 * @returns the report; never throws
 */
export function validateRecord(
  value: unknown,
  trust: TrustInput | unknown = null,
  options: ValidateOptions = {},
): ValidationReport {
  try {
    let store: KeyLookup | null;
    try {
      store = loadTrust(trust);
    } catch {
      return fail('invalid_key_file', null);
    }
    const code = checkValue(value);
    if (code !== null) {
      return fail(code, '');
    }
    return verify(value, store, options ?? {});
  } catch {
    return fail('invalid_json', '');
  }
}

/**
 * Verify a received record document (PEL 5.2 steps 0 to 13).
 *
 * @param data - the record document (UTF-8 bytes, or text)
 * @param trust - see {@link loadTrust}
 * @param options - content (step 5) and requireSignature
 * @returns the report; never throws
 */
export function validateRecordBytes(
  data: Uint8Array | string,
  trust: TrustInput | unknown = null,
  options: ValidateOptions = {},
): ValidationReport {
  try {
    let store: KeyLookup | null;
    try {
      store = loadTrust(trust);
    } catch {
      return fail('invalid_key_file', null);
    }
    let value: unknown;
    try {
      value = parseStrict(data);
    } catch (err) {
      return fail(err instanceof PELError ? err.code : 'invalid_json', '');
    }
    return verify(value, store, options ?? {});
  } catch {
    return fail('invalid_json', '');
  }
}

/** Convenience wrapper holding a trust store and the requireSignature flag. */
export class CPLValidator {
  /** The trust input (see {@link loadTrust}). */
  readonly trust: unknown;
  /** Fail unsigned records with signature_missing. */
  readonly requireSignature: boolean;

  /**
   * @param trust - see {@link loadTrust}
   * @param requireSignature - fail unsigned records
   */
  constructor(trust: unknown = null, requireSignature = false) {
    this.trust = trust;
    this.requireSignature = requireSignature;
  }

  /**
   * Validate bytes or text with validateRecordBytes, anything else with validateRecord.
   *
   * @param data - the document or the parsed value
   * @param content - the content for step 5, or null
   */
  validate(data: unknown, content: Uint8Array | string | null = null): ValidationReport {
    const options = { content, requireSignature: this.requireSignature };
    if (typeof data === 'string' || data instanceof Uint8Array) {
      return validateRecordBytes(data, this.trust, options);
    }
    return validateRecord(data, this.trust, options);
  }
}
