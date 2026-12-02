/**
 * CPL v0.2 chains and bundles (CPL sections 4 and 5).
 *
 * {@link collect} produces a `hornet-cpl-bundle` for a terminal record from a
 * {@link RecordStore} (CPL 5.3); {@link verifyBundle} verifies a bundle (CPL
 * 5.4, then the chain verification algorithm of CPL 4.5) and returns a
 * {@link ChainReport} whose `toDict()` is the CPL 4.6 report.
 *
 * Everything here is iterative: a chain of `max_records` records never
 * exhausts the call stack, and {@link verifyBundle} never throws on data.
 */

import { asDict, compareCodePoints, deepCopy, has, isPlainObject, own } from './chain-data';
import { CanonicalRecord, PREPARED, type Prepared } from './canonical';
import * as pel from './pel';
import { PELError, declaredSigning } from './signing';
import { loadKeyFile } from './trust';
import { EXT_PATTERN } from './types';
import {
  KeyLookup,
  PathToken,
  ValidateOptions,
  checkValue,
  compareDocumentOrder,
  loadTrust,
  parseStrict,
  pointer,
  validateRecord,
} from './validator';

type JsonObject = Record<string, unknown>;

/** The bundle format version (CPL 5.1). */
export const BUNDLE_VERSION = '0.2';

/** The CPL 4.4 limits, by their CPL 4.6 report names. */
export interface Limits {
  /** Largest accepted bundle document, in bytes. */
  readonly max_bundle_bytes: number;
  /** Largest number of records. */
  readonly max_records: number;
  /** Largest canonical record, in bytes. */
  readonly max_record_bytes: number;
  /** Largest number of input_refs entries per record. */
  readonly max_input_refs: number;
  /** Deepest nesting of the bundle document. */
  readonly max_nesting_depth: number;
}

/** The signing profiles of CPL 3.14 a chain verifier can accept (CPL 4.5). */
export const SIGNING_PROFILES: readonly string[] = ['signed', 'chained-only'];

/** The default limits of CPL 4.4. */
export const DEFAULT_LIMITS: Readonly<Limits> = Object.freeze({
  max_bundle_bytes: 268435456,
  max_records: 100000,
  max_record_bytes: 1048576,
  max_input_refs: 1024,
  max_nesting_depth: 256,
});

const HASH = /^sha256:[0-9a-f]{64}$/;
const RETRO = 'x-hcpl-retroactive';

/** A binary min-heap of strings in code point order. */
class StringHeap {
  private readonly items: string[] = [];

  get size(): number {
    return this.items.length;
  }

  push(item: string): void {
    const h = this.items;
    h.push(item);
    let i = h.length - 1;
    while (i > 0) {
      const p = (i - 1) >> 1;
      if (compareCodePoints(h[i], h[p]) >= 0) {
        break;
      }
      [h[i], h[p]] = [h[p], h[i]];
      i = p;
    }
  }

  pop(): string {
    const h = this.items;
    const top = h[0];
    const last = h.pop() as string;
    if (h.length > 0) {
      h[0] = last;
      let i = 0;
      for (;;) {
        const l = 2 * i + 1;
        const r = l + 1;
        let m = i;
        if (l < h.length && compareCodePoints(h[l], h[m]) < 0) {
          m = l;
        }
        if (r < h.length && compareCodePoints(h[r], h[m]) < 0) {
          m = r;
        }
        if (m === i) {
          break;
        }
        [h[i], h[m]] = [h[m], h[i]];
        i = m;
      }
    }
    return top;
  }
}

// ---------------------------------------------------------------------------
// Record stores
// ---------------------------------------------------------------------------

/** Looks up records by record_id (the producer's record store, CPL 5.3). */
export interface RecordStore {
  /** Return the record (a parsed JSON object) with this record_id, or null/undefined. */
  get(recordId: string): JsonObject | null | undefined;
  /**
   * Optional. Return the records with these record_ids as a plain object (or
   * Map) from each found record_id to its record; absent ids are omitted.
   * {@link collectTo} then fetches a page of records per call instead of one.
   */
  getMany?(
    recordIds: string[],
  ): Record<string, JsonObject | null | undefined> | Map<string, JsonObject | null | undefined>;
}

/** An in-memory {@link RecordStore}. */
export class MemoryRecordStore implements RecordStore {
  readonly #records = new Map<string, JsonObject>();

  /**
   * @param records - initial records (plain objects or CPLRecords)
   */
  constructor(records: Iterable<unknown> = []) {
    for (const record of records) {
      this.put(record);
    }
  }

  /**
   * Add or replace a record by ID. Use putIfAbsentOrIdentical for a write-once application store.
   *
   * @throws TypeError for a value that is neither a plain object nor has toDict()
   * @throws RangeError when record_id is not a string
   */
  put(record: unknown): void {
    const value = asDict(record);
    const recordId = own(value, 'record_id');
    if (typeof recordId !== 'string') {
      throw new RangeError('record_id must be a string');
    }
    this.#records.set(recordId, value);
  }

  /** A deep copy of the record, or null. */
  get(recordId: string): JsonObject | null {
    const value = this.#records.get(recordId);
    return value === undefined ? null : deepCopy(value);
  }
}

// ---------------------------------------------------------------------------
// Producing a bundle (CPL 5.3)
// ---------------------------------------------------------------------------

/** {@link collect} or {@link collectTo} could not build a bundle. */
export class CollectError extends Error {
  /** `missing_ancestor` or `cycle_detected`; also `store_changed` from {@link collectTo}. */
  readonly code: string;
  /** The record id concerned. */
  readonly recordId: string;

  /**
   * @param code - `missing_ancestor` or `cycle_detected`
   * @param recordId - the record id concerned
   * @param message - a human-readable message
   */
  constructor(code: string, recordId: string, message = '') {
    super(message || `${code}: ${recordId}`);
    this.name = 'CollectError';
    this.code = code;
    this.recordId = recordId;
  }
}

function parentIds(record: JsonObject): string[] {
  const refs = own(record, 'input_refs');
  const out: string[] = [];
  if (Array.isArray(refs)) {
    for (const entry of refs) {
      if (isPlainObject(entry) && own(entry, 'ref_type') === 'cpl_record') {
        const refId = own(entry, 'ref_id');
        if (typeof refId === 'string' && !out.includes(refId)) {
          out.push(refId);
        }
      }
    }
  }
  return out;
}

/**
 * Build the bundle of `subject` and its complete ancestry (CPL 5.3).
 *
 * @param subject - the terminal record (plain object or CPLRecord) or its record_id
 * @param store - where ancestors are looked up by record_id
 * @param name - subject.name (the artifact's file name; non-empty)
 * @param keys - optional informational keys entries (PEL 5.1 shape)
 * @returns bundle_version, subject (name and the terminal record's
 *   content_hash, null when absent), records in Kahn order from the roots
 *   with ties broken by ascending record_id (code point order), and keys
 *   when given
 * @throws CollectError missing_ancestor or cycle_detected
 * @throws RangeError for an empty name or a subject without a string record_id
 */
export function collect(
  subject: unknown,
  store: RecordStore,
  name: string,
  keys?: readonly unknown[] | null,
): JsonObject {
  if (typeof name !== 'string' || name === '') {
    throw new RangeError('name must be a non-empty string');
  }
  let terminal: JsonObject;
  if (typeof subject === 'string') {
    const found = store.get(subject);
    if (found === null || found === undefined) {
      throw new CollectError('missing_ancestor', subject);
    }
    terminal = found;
  } else {
    terminal = asDict(subject);
  }
  const terminalId = own(terminal, 'record_id');
  if (typeof terminalId !== 'string') {
    throw new RangeError('the subject record has no string record_id');
  }

  const records = new Map<string, JsonObject>([[terminalId, terminal]]);
  const stack = [terminalId];
  while (stack.length > 0) {
    const current = records.get(stack.pop() as string) as JsonObject;
    for (const parentId of parentIds(current)) {
      if (records.has(parentId)) {
        continue;
      }
      const parent = store.get(parentId);
      if (parent === null || parent === undefined) {
        throw new CollectError('missing_ancestor', parentId);
      }
      records.set(parentId, parent);
      stack.push(parentId);
    }
  }

  const children = new Map<string, string[]>();
  const indegree = new Map<string, number>();
  for (const rid of records.keys()) {
    children.set(rid, []);
  }
  for (const [rid, record] of records) {
    const parents = parentIds(record);
    indegree.set(rid, parents.length);
    for (const parentId of parents) {
      (children.get(parentId) as string[]).push(rid);
    }
  }
  const ready = new StringHeap();
  for (const [rid, n] of indegree) {
    if (n === 0) {
      ready.push(rid);
    }
  }
  const order: string[] = [];
  while (ready.size > 0) {
    const rid = ready.pop();
    order.push(rid);
    for (const child of children.get(rid) as string[]) {
      const n = (indegree.get(child) as number) - 1;
      indegree.set(child, n);
      if (n === 0) {
        ready.push(child);
      }
    }
  }
  if (order.length !== records.size) {
    const stuck = [...indegree].filter(([, n]) => n > 0).map(([rid]) => rid);
    stuck.sort(compareCodePoints);
    throw new CollectError('cycle_detected', stuck[0]);
  }

  const integrity = has(terminal, 'integrity') ? terminal.integrity : {};
  if (!isPlainObject(integrity)) {
    throw new TypeError('the subject record has an integrity member that is not an object');
  }
  const contentHash = own(integrity, 'content_hash');
  const bundle: JsonObject = {
    bundle_version: BUNDLE_VERSION,
    subject: { name, content_hash: contentHash === undefined ? null : contentHash },
    records: order.map((rid) => deepCopy(records.get(rid))),
  };
  if (keys !== undefined && keys !== null) {
    bundle.keys = deepCopy(keys);
  }
  return bundle;
}

/** Records fetched per store call by {@link collectTo} (CPL 5.3, note). */
export const DEFAULT_PAGE_SIZE = 256;

/** The options of {@link collectTo}. */
export interface CollectToOptions {
  /** The optional `keys` member of the bundle. */
  keys?: readonly unknown[] | null;
  /** Records fetched per store call; a positive integer (default {@link DEFAULT_PAGE_SIZE}). */
  pageSize?: number;
}

/** Fetch `recordIds` from `store`: one getMany call when it has one, else one get per id. */
function fetchPage(store: RecordStore, recordIds: string[]): Map<string, JsonObject> {
  const out = new Map<string, JsonObject>();
  if (typeof store.getMany === 'function') {
    const found = store.getMany([...recordIds]);
    for (const rid of recordIds) {
      const record =
        found instanceof Map ? found.get(rid) : has(found, rid) ? found[rid] : undefined;
      if (record !== null && record !== undefined) {
        out.set(rid, record);
      }
    }
    return out;
  }
  for (const rid of recordIds) {
    const record = store.get(rid);
    if (record !== null && record !== undefined) {
      out.set(rid, record);
    }
  }
  return out;
}

/** `integrity.record_hash` of `record`, or undefined. */
function recordHashOf(record: unknown): unknown {
  const integrity = isPlainObject(record) ? own(record, 'integrity') : undefined;
  return isPlainObject(integrity) ? own(integrity, 'record_hash') : undefined;
}

/**
 * Write the bundle {@link collect} would return to `write`, without holding
 * the records in memory (CPL 5.3).
 *
 * Two passes over `store`. The first walks the ancestry a page at a time and
 * keeps, per record, only its `cpl_record` parent ids and its
 * `integrity.record_hash`; the Kahn order is computed from those. The second
 * fetches the records again, a page at a time in that order, and writes each
 * one's JCS bytes as it arrives. The bytes written are exactly
 * `canonicalize(collect(subject, store, name, keys))`.
 *
 * @param subject - the terminal record, a CPLRecord, or its record_id
 * @param store - the record store; `get` is required and `getMany` is used when present
 * @param name - the `subject.name` of the bundle; a non-empty string
 * @param write - receives the bundle bytes in chunks, in order
 * @param options - `keys` and `pageSize`
 * @returns the number of records written
 * @throws CollectError `missing_ancestor` (the smallest missing id of the
 *   first page that misses one), `cycle_detected`, or `store_changed` when a
 *   record read in the second pass is absent or differs, by `record_hash` or
 *   parents, from the first pass (the output then holds a partial bundle)
 * @throws RangeError for an empty name, a bad `pageSize` or a subject
 *   without a string record_id
 */
export function collectTo(
  subject: unknown,
  store: RecordStore,
  name: string,
  write: (chunk: Uint8Array) => void,
  options: CollectToOptions = {},
): number {
  const pageSize = options.pageSize ?? DEFAULT_PAGE_SIZE;
  const keys = options.keys;
  if (typeof name !== 'string' || name === '') {
    throw new RangeError('name must be a non-empty string');
  }
  if (typeof pageSize !== 'number' || !Number.isInteger(pageSize) || pageSize < 1) {
    throw new RangeError('pageSize must be a positive integer');
  }
  let terminal: JsonObject;
  if (typeof subject === 'string') {
    const found = store.get(subject);
    if (found === null || found === undefined) {
      throw new CollectError('missing_ancestor', subject);
    }
    terminal = found;
  } else {
    terminal = asDict(subject);
  }
  const terminalId = own(terminal, 'record_id');
  if (typeof terminalId !== 'string') {
    throw new RangeError('the subject record has no string record_id');
  }

  // Pass 1: parents and record hashes only, a page at a time.
  const parents = new Map<string, string[]>();
  const hashes = new Map<string, unknown>();
  const enqueued = new Set<string>([terminalId]);
  let pending: string[] = [];
  const ingest = (rid: string, record: JsonObject): void => {
    const refs = parentIds(record);
    parents.set(rid, refs);
    hashes.set(rid, recordHashOf(record));
    for (const ref of refs) {
      if (!enqueued.has(ref)) {
        enqueued.add(ref);
        pending.push(ref);
      }
    }
  };
  ingest(terminalId, terminal);
  while (pending.length > 0) {
    const page = pending.slice(0, pageSize);
    pending = pending.slice(pageSize);
    const fetched = fetchPage(store, page);
    const missing = page.filter((rid) => !fetched.has(rid)).sort(compareCodePoints);
    if (missing.length > 0) {
      throw new CollectError('missing_ancestor', missing[0]);
    }
    for (const rid of page) {
      ingest(rid, fetched.get(rid) as JsonObject);
    }
  }

  const children = new Map<string, string[]>();
  const indegree = new Map<string, number>();
  for (const rid of parents.keys()) {
    children.set(rid, []);
  }
  for (const [rid, refs] of parents) {
    indegree.set(rid, refs.length);
    for (const parentId of refs) {
      (children.get(parentId) as string[]).push(rid);
    }
  }
  const ready = new StringHeap();
  for (const [rid, n] of indegree) {
    if (n === 0) {
      ready.push(rid);
    }
  }
  const order: string[] = [];
  while (ready.size > 0) {
    const rid = ready.pop();
    order.push(rid);
    for (const child of children.get(rid) as string[]) {
      const n = (indegree.get(child) as number) - 1;
      indegree.set(child, n);
      if (n === 0) {
        ready.push(child);
      }
    }
  }
  if (order.length !== parents.size) {
    const stuck = [...indegree].filter(([, n]) => n > 0).map(([rid]) => rid);
    stuck.sort(compareCodePoints);
    throw new CollectError('cycle_detected', stuck[0]);
  }

  // Pass 2: the JCS bytes of the bundle, members in JCS order
  // (bundle_version, keys, records, subject), records streamed.
  const text = (s: string): Uint8Array => Buffer.from(s, 'utf8');
  write(Buffer.concat([text('{"bundle_version":'), pel.canonicalize(BUNDLE_VERSION)]));
  if (keys !== undefined && keys !== null) {
    write(Buffer.concat([text(',"keys":'), pel.canonicalize(keys)]));
  }
  write(text(',"records":['));
  for (let start = 0; start < order.length; start += pageSize) {
    const page = order.slice(start, start + pageSize);
    const fetched = fetchPage(
      store,
      page.filter((rid) => rid !== terminalId),
    );
    page.forEach((rid, index) => {
      const record = rid === terminalId ? terminal : fetched.get(rid);
      const refs = parents.get(rid) as string[];
      if (
        !isPlainObject(record) ||
        recordHashOf(record) !== hashes.get(rid) ||
        parentIds(record).length !== refs.length ||
        parentIds(record).some((ref, k) => ref !== refs[k])
      ) {
        throw new CollectError('store_changed', rid);
      }
      write(Buffer.concat([text(start + index > 0 ? ',' : ''), pel.canonicalize(record)]));
    });
  }
  const integrity = has(terminal, 'integrity') ? terminal.integrity : {};
  if (!isPlainObject(integrity)) {
    throw new TypeError('the subject record has an integrity member that is not an object');
  }
  const contentHash = own(integrity, 'content_hash');
  const subjectMember = { name, content_hash: contentHash === undefined ? null : contentHash };
  write(Buffer.concat([text('],"subject":'), pel.canonicalize(subjectMember), text('}')]));
  return order.length;
}

// ---------------------------------------------------------------------------
// Verifying a bundle (CPL 5.4, 4.5, 4.6)
// ---------------------------------------------------------------------------

/** An external input reference whose referenced bytes were not compared. */
export interface UncheckedInput {
  readonly recordId: string;
  readonly inputIndex: number;
  readonly refType: string;
  readonly refId: string;
}

/** Application policy for a string field in a signed extension on every record. */
export interface BundleScopePolicy {
  readonly extension?: string;
  readonly field?: string;
  readonly expectedValue?: string;
  /** When supplied, every record must be signed by this signer ID. */
  readonly signerId?: string;
}

/** Application policy result, outside the normative CPL 4.6 report. */
export interface BundleScopeResult {
  readonly valid: boolean;
  readonly errorCode: 'unsigned_record' | 'extension_mismatch' | 'signer_mismatch' | null;
  readonly errorPath: string | null;
}

/** The CPL 4.6 verification report, frozen; toDict() has exactly its seven members. */
export class ChainReport {
  /** True only when every step passed. */
  readonly valid: boolean;
  /** The failing code, or null. */
  readonly errorCode: string | null;
  /** The JSON Pointer into the bundle, or null. */
  readonly errorPath: string | null;
  /** One entry per record once CPL 4.5 step 2 ran, else empty. */
  readonly records: readonly JsonObject[];
  /** record_ids of retroactive records, in list order. */
  readonly retroactiveRecords: readonly string[];
  /** True when an artifact was given and step 10 was reached. */
  readonly artifactChecked: boolean;
  /** The applied limits. */
  readonly limits: Readonly<Limits>;
  /**
   * External inputs in record and input order after successful verification
   * with coverage requested. Null means coverage was not requested or
   * verification failed. SDK metadata outside the serialized CPL report.
   */
  readonly uncheckedInputs: readonly UncheckedInput[] | null;
  /**
   * The separate scope result, or null when policy was omitted or CPL
   * verification failed. Use verifyScopedBundle for separate chain and policy verdicts.
   */
  readonly scopePolicy: Readonly<BundleScopeResult> | null;

  /**
   * @param valid - true only when every step passed
   * @param errorCode - the failing code or null
   * @param errorPath - the failing pointer or null
   * @param records - the per-record entries
   * @param retroactiveRecords - retroactive record_ids
   * @param artifactChecked - whether step 10 compared an artifact
   * @param limits - the applied limits
   * @param uncheckedInputs - the optional external-input coverage
   * @param scopePolicy - the optional application scope result
   */
  constructor(
    valid: boolean,
    errorCode: string | null,
    errorPath: string | null,
    records: readonly JsonObject[] = [],
    retroactiveRecords: readonly string[] = [],
    artifactChecked = false,
    limits: Readonly<Limits> = DEFAULT_LIMITS,
    uncheckedInputs: readonly UncheckedInput[] | null = null,
    scopePolicy: BundleScopeResult | null = null,
  ) {
    this.valid = valid;
    this.errorCode = errorCode;
    this.errorPath = errorPath;
    this.records = Object.freeze([...records]);
    this.retroactiveRecords = Object.freeze([...retroactiveRecords]);
    this.artifactChecked = artifactChecked;
    this.limits = Object.freeze({ ...limits });
    this.uncheckedInputs =
      uncheckedInputs === null
        ? null
        : Object.freeze(uncheckedInputs.map((input) => Object.freeze({ ...input })));
    this.scopePolicy = scopePolicy === null ? null : Object.freeze({ ...scopePolicy });
    Object.freeze(this);
  }

  /** The CPL 4.6 report object (a fresh copy). */
  toDict(): JsonObject {
    return {
      valid: this.valid,
      error_code: this.errorCode,
      error_path: this.errorPath,
      records: this.records.map((entry) => deepCopy(entry)),
      retroactive_records: [...this.retroactiveRecords],
      artifact_checked: this.artifactChecked,
      limits: { ...this.limits },
    };
  }
}

/** Options of {@link verifyBundle}. */
export interface VerifyBundleOptions {
  /**
   * The artifact bytes, compared exactly as given (CPL 4.5 step 10). Any
   * other non-null value makes verifyBundle throw TypeError.
   */
  artifact?: Uint8Array | null;
  /** Overrides of {@link DEFAULT_LIMITS} (positive integers). */
  limits?: Partial<Limits> | null;
  /**
   * The signing profiles accepted besides `signed` (CPL 3.14, 4.5): null or
   * undefined (none) or an array of names from {@link SIGNING_PROFILES};
   * `['chained-only']` accepts unsigned records that declare that profile,
   * and only those. A non-array or an unknown name makes verifyBundle throw
   * (TypeError, RangeError), before anything else.
   */
  acceptProfiles?: readonly string[] | null;
  /**
   * On success, list each non-cpl_record input in the report. The verifier
   * checks the reference as part of the record but never compares the
   * referenced bytes, including when artifact binding succeeds.
   */
  includeUncheckedInputs?: boolean;
  /** Require the expected scope in each signed record. */
  scopePolicy?: BundleScopePolicy;
}

function parseScopePolicy(input: unknown): BundleScopePolicy | null {
  if (input === undefined) {
    return null;
  }
  if (
    !isPlainObject(input) ||
    Object.keys(input).some(
      (key) => !['extension', 'field', 'expectedValue', 'signerId'].includes(key),
    )
  ) {
    throw new TypeError(
      'scopePolicy must specify extension, field, expectedValue and optionally signerId',
    );
  }
  const extension = own(input, 'extension');
  const field = own(input, 'field');
  const expectedValue = own(input, 'expectedValue');
  const signerId = own(input, 'signerId');
  if (
    extension === undefined &&
    field === undefined &&
    expectedValue === undefined &&
    typeof signerId === 'string' &&
    signerId !== ''
  ) {
    return { signerId };
  }
  if (
    typeof extension !== 'string' ||
    !EXT_PATTERN.test(extension) ||
    typeof field !== 'string' ||
    field === '' ||
    typeof expectedValue !== 'string' ||
    expectedValue === '' ||
    (signerId !== undefined && (typeof signerId !== 'string' || signerId === ''))
  ) {
    throw new TypeError('scopePolicy requires an extension name and non-empty string values');
  }
  return { extension, field, expectedValue, signerId };
}

/** Check the verified copy, never the caller's mutable bundle or options. */
function evaluateScopePolicy(
  records: JsonObject[],
  entries: JsonObject[],
  policy: BundleScopePolicy,
): BundleScopeResult {
  for (let i = 0; i < records.length; i++) {
    if (entries[i].signed !== true) {
      return {
        valid: false,
        errorCode: 'unsigned_record',
        errorPath: `/records/${i}/integrity/signature`,
      };
    }
    if (policy.extension !== undefined && policy.field !== undefined) {
      const extensions = own(records[i], 'extensions');
      const extension = isPlainObject(extensions) ? own(extensions, policy.extension) : undefined;
      if (!isPlainObject(extension) || own(extension, policy.field) !== policy.expectedValue) {
        return {
          valid: false,
          errorCode: 'extension_mismatch',
          errorPath: pointer(['records', i, 'extensions', policy.extension, policy.field]),
        };
      }
    }
    const signature = (records[i].integrity as JsonObject).signature as JsonObject;
    if (policy.signerId !== undefined && signature.signer_id !== policy.signerId) {
      return {
        valid: false,
        errorCode: 'signer_mismatch',
        errorPath: `/records/${i}/integrity/signature/signer_id`,
      };
    }
  }
  return { valid: true, errorCode: null, errorPath: null };
}

function acceptedProfiles(acceptProfiles: unknown): Set<string> {
  const accepted = new Set<string>(['signed']);
  if (acceptProfiles === undefined || acceptProfiles === null) {
    return accepted;
  }
  if (!Array.isArray(acceptProfiles)) {
    throw new TypeError('acceptProfiles must be an array of profile names');
  }
  for (const name of acceptProfiles) {
    if (typeof name !== 'string' || !SIGNING_PROFILES.includes(name)) {
      throw new RangeError(`unknown signing profile ${String(name)}`);
    }
    accepted.add(name);
  }
  return accepted;
}

function applyLimits(limits: Partial<Limits> | null | undefined): Limits {
  const applied: Record<string, number> = { ...DEFAULT_LIMITS };
  for (const [key, value] of Object.entries(limits ?? {})) {
    if (!has(DEFAULT_LIMITS, key)) {
      throw new RangeError(`unknown limit ${key}`);
    }
    if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) {
      throw new RangeError(`limit ${key} must be a positive integer`);
    }
    if (key === 'max_nesting_depth' && value > DEFAULT_LIMITS.max_nesting_depth) {
      throw new RangeError('max_nesting_depth may be lowered but not raised above 256 (CPL 4.4)');
    }
    applied[key] = value;
  }
  return applied as unknown as Limits;
}

function shapeFindings(bundle: JsonObject): PathToken[][] {
  const found: PathToken[][] = [];
  for (const key of Object.keys(bundle)) {
    if (!['bundle_version', 'subject', 'records', 'keys'].includes(key)) {
      found.push([key]);
    }
  }
  const subject = own(bundle, 'subject');
  if (!isPlainObject(subject)) {
    found.push(['subject']);
  } else {
    for (const key of Object.keys(subject)) {
      if (key !== 'name' && key !== 'content_hash') {
        found.push(['subject', key]);
      }
    }
    const name = own(subject, 'name');
    if (typeof name !== 'string' || name === '') {
      found.push(['subject', 'name']);
    }
    const contentHash = own(subject, 'content_hash');
    if (typeof contentHash !== 'string' || !HASH.test(contentHash)) {
      found.push(['subject', 'content_hash']);
    }
  }
  const records = own(bundle, 'records');
  if (!Array.isArray(records) || records.length === 0) {
    found.push(['records']);
  } else {
    records.forEach((r: unknown, i: number) => {
      if (!isPlainObject(r)) {
        found.push(['records', i]);
      }
    });
  }
  if (has(bundle, 'keys')) {
    const keys = bundle.keys;
    if (!Array.isArray(keys)) {
      found.push(['keys']);
    } else {
      const seen = new Set<string>();
      keys.forEach((entry: unknown, i: number) => {
        try {
          loadKeyFile(JSON.stringify([entry]));
        } catch {
          found.push(['keys', i]);
          return;
        }
        const keyId = (entry as JsonObject).key_id as string;
        if (seen.has(keyId)) {
          found.push(['keys', i]);
        }
        seen.add(keyId);
      });
    }
  }
  return found;
}

function isRetroactive(record: unknown): boolean {
  if (!isPlainObject(record)) {
    return false;
  }
  const extensions = own(record, 'extensions');
  return isPlainObject(extensions) && has(extensions, RETRO);
}

function fail(
  code: string,
  path: string | null,
  applied: Limits,
  records: readonly JsonObject[] = [],
  retro: readonly string[] = [],
  artifactChecked = false,
): ChainReport {
  return new ChainReport(false, code, path, records, retro, artifactChecked, applied);
}

/** CPL 4.5 steps 1 to 11. */
function chain(
  records: JsonObject[],
  store: KeyLookup | null,
  subjectHash: string,
  artifact: Uint8Array | null,
  applied: Limits,
  accepted: ReadonlySet<string>,
  includeUncheckedInputs: boolean,
  policy: BundleScopePolicy | null,
): ChainReport {
  // Step 1: limits. The canonical member texts of each record are kept for
  // step 2, which reuses them for the record hash and the signing input
  // instead of canonicalizing the record again (the bytes are identical).
  if (records.length > applied.max_records) {
    return fail('limit_exceeded', '/records', applied);
  }
  const prepared: (CanonicalRecord | null)[] = new Array(records.length);
  for (let i = 0; i < records.length; i++) {
    const refs = own(records[i], 'input_refs');
    if (Array.isArray(refs) && refs.length > applied.max_input_refs) {
      return fail('limit_exceeded', `/records/${i}/input_refs`, applied);
    }
    const canonical = CanonicalRecord.create(records[i]);
    const size = canonical !== null ? canonical.size : pel.canonicalize(records[i]).length;
    if (size > applied.max_record_bytes) {
      return fail('limit_exceeded', `/records/${i}`, applied);
    }
    prepared[i] = canonical;
  }

  // Step 2: per-record verification (all records, so the report is complete).
  const entries: JsonObject[] = [];
  let first: [number, string, string] | null = null;
  for (let i = 0; i < records.length; i++) {
    const record = records[i];
    const options: ValidateOptions & Prepared = {
      // Not set for a record that declares the chained-only profile when the
      // verifier accepts it (CPL 3.14).
      requireSignature: !(
        accepted.has('chained-only') && declaredSigning(record) === 'chained-only'
      ),
      [PREPARED]: prepared[i],
    };
    prepared[i] = null; // used once; let it be collected
    const result = validateRecord(record, store, options).toDict();
    const recordId = own(record, 'record_id');
    entries.push({
      record_id: typeof recordId === 'string' ? recordId : null,
      retroactive: isRetroactive(record),
      ...result,
    });
    if (first === null && result.valid !== true) {
      first = [i, result.error_code as string, (result.error_path as string | null) ?? ''];
    }
  }
  const retro = entries
    .filter((e) => e.retroactive === true && e.record_id !== null)
    .map((e) => e.record_id as string);
  const done = (code: string, p: string, checked = false): ChainReport =>
    fail(code, p, applied, entries, retro, checked);
  if (first !== null) {
    const [i, code, p] = first;
    return done(code, `/records/${i}${p}`);
  }

  // Step 3: unique record ids.
  const index = new Map<string, number>();
  for (let j = 0; j < records.length; j++) {
    const rid = records[j].record_id as string;
    if (index.has(rid)) {
      return done('duplicate_record_id', `/records/${j}/record_id`);
    }
    index.set(rid, j);
  }

  // Step 4: completeness.
  const parents: number[][] = [];
  for (let i = 0; i < records.length; i++) {
    const mine: number[] = [];
    const refs = records[i].input_refs as JsonObject[];
    for (let k = 0; k < refs.length; k++) {
      if (refs[k].ref_type !== 'cpl_record') {
        continue;
      }
      const at = index.get(refs[k].ref_id as string);
      if (at === undefined) {
        return done('missing_ancestor', `/records/${i}/input_refs/${k}/ref_id`);
      }
      mine.push(at);
    }
    parents.push(mine);
  }

  // Step 5: acyclicity (Kahn's algorithm).
  const remaining = parents.map((p) => new Set(p).size);
  const children: number[][] = records.map(() => []);
  parents.forEach((ps, child) => {
    for (const parent of new Set(ps)) {
      children[parent].push(child);
    }
  });
  const ready: number[] = [];
  remaining.forEach((n, i) => {
    if (n === 0) {
      ready.push(i);
    }
  });
  let removed = 0;
  while (ready.length > 0) {
    const node = ready.pop() as number;
    removed++;
    for (const child of children[node]) {
      remaining[child]--;
      if (remaining[child] === 0) {
        ready.push(child);
      }
    }
  }
  if (removed !== records.length) {
    return done('cycle_detected', '/records');
  }

  // Step 6: hash linkage.
  for (let i = 0; i < records.length; i++) {
    const refs = records[i].input_refs as JsonObject[];
    for (let k = 0; k < refs.length; k++) {
      if (refs[k].ref_type === 'cpl_record') {
        const referenced = records[index.get(refs[k].ref_id as string) as number];
        if (refs[k].hash !== (referenced.integrity as JsonObject).record_hash) {
          return done('input_hash_mismatch', `/records/${i}/input_refs/${k}/hash`);
        }
      }
    }
  }

  // Step 7: topological order.
  for (let i = 0; i < parents.length; i++) {
    if (parents[i].some((p) => p >= i)) {
      return done('not_topological', `/records/${i}`);
    }
  }

  // Step 8: orphans (ancestors of the terminal record, iteratively).
  const last = records.length - 1;
  const seen = new Set<number>([last]);
  const stack = [last];
  while (stack.length > 0) {
    for (const parent of parents[stack.pop() as number]) {
      if (!seen.has(parent)) {
        seen.add(parent);
        stack.push(parent);
      }
    }
  }
  for (let i = 0; i < records.length; i++) {
    if (!seen.has(i)) {
      return done('orphan_record', `/records/${i}`);
    }
  }

  // Step 9: subject binding.
  if ((records[last].integrity as JsonObject).content_hash !== subjectHash) {
    return done('subject_mismatch', '/subject/content_hash');
  }

  // Step 10: artifact binding.
  if (artifact !== null && pel.hashBytes(artifact) !== subjectHash) {
    return done('artifact_mismatch', '/subject/content_hash', true);
  }

  // Step 11: retroactive records are reported (never a failure).
  const uncheckedInputs = includeUncheckedInputs
    ? records.flatMap((record) => {
        const refs = record.input_refs as JsonObject[];
        const inputs: UncheckedInput[] = [];
        refs.forEach((ref, inputIndex) => {
          if (ref.ref_type !== 'cpl_record') {
            inputs.push({
              recordId: record.record_id as string,
              inputIndex,
              refType: ref.ref_type as string,
              refId: ref.ref_id as string,
            });
          }
        });
        return inputs;
      })
    : null;
  return new ChainReport(
    true,
    null,
    null,
    entries,
    retro,
    artifact !== null,
    applied,
    uncheckedInputs,
    policy === null ? null : evaluateScopePolicy(records, entries, policy),
  );
}

/**
 * Verify a bundle (CPL 5.4, then the chain algorithm of CPL 4.5).
 *
 * @param bundle - the bundle document (UTF-8 bytes or text) or an
 *   already-parsed value (the byte-size step then does not apply)
 * @param trust - the verifier's key file (bytes or text), a TrustStore, a
 *   lookup or resolver (see validator.loadTrust), or null (no trusted keys);
 *   bundle.keys never confers trust
 * @param options - artifact, limits, signing profiles, and optional SDK policy or coverage
 * @returns the report; never throws on data
 * @throws TypeError when `options.artifact` is neither a Uint8Array (a
 *   Buffer is one) nor null/undefined: a caller error, thrown before
 *   anything else (Python's verify_bundle raises TypeError likewise), or
 *   when a supplied scope policy has invalid configuration
 * @throws RangeError for an unknown limit name or a limit that is not a
 *   positive integer (a caller error, thrown before any verification step)
 *
 * A bundle given as a parsed value is copied before verification, so a key
 * lookup or resolver that mutates it cannot change the report: the report
 * is computed from the bundle as it was when verification started.
 */
export function verifyBundle(
  bundle: unknown,
  trust: unknown,
  options: VerifyBundleOptions = {},
): ChainReport {
  const report = verifyBundleChain(bundle, trust, options);
  const scope = report.scopePolicy;
  if (scope === null || scope.valid) return report;
  return new ChainReport(
    false,
    scope.errorCode,
    scope.errorPath,
    report.records,
    report.retroactiveRecords,
    report.artifactChecked,
    report.limits,
    report.uncheckedInputs,
    scope,
  );
}

function verifyBundleChain(
  bundle: unknown,
  trust: unknown,
  options: VerifyBundleOptions,
): ChainReport {
  // A non-bytes artifact and malformed limits are caller errors and throw
  // (as in Python, CPL 4.4); everything below fails closed into a report.
  const artifact = options?.artifact;
  if (artifact !== undefined && artifact !== null && !(artifact instanceof Uint8Array)) {
    throw new TypeError(
      `artifact must be a Uint8Array, null or undefined, not ${artifact === null ? 'null' : typeof artifact}`,
    );
  }
  const applied = applyLimits(options?.limits);
  const accepted = acceptedProfiles(options?.acceptProfiles);
  const policy = parseScopePolicy(options?.scopePolicy);
  try {
    let store: KeyLookup | null;
    try {
      store = loadTrust(trust);
    } catch {
      return fail('invalid_key_file', null, applied);
    }
    let value: unknown;
    if (typeof bundle === 'string' || bundle instanceof Uint8Array) {
      const size = typeof bundle === 'string' ? Buffer.byteLength(bundle, 'utf8') : bundle.length;
      if (size > applied.max_bundle_bytes) {
        return fail('limit_exceeded', '', applied);
      }
      try {
        value = parseStrict(bundle, applied.max_nesting_depth);
      } catch (err) {
        return fail(err instanceof PELError ? err.code : 'invalid_json', '', applied);
      }
    } else {
      const code = checkValue(bundle, applied.max_nesting_depth);
      if (code !== null) {
        return fail(code, '', applied);
      }
      // A private copy (checkValue has bounded the depth and admitted only
      // JSON values): a key lookup or resolver that mutates the caller's
      // bundle during verification cannot change the report, which is
      // computed from the bundle as it was when verification started.
      value = deepCopy(bundle);
    }
    if (!isPlainObject(value)) {
      return fail('invalid_bundle', '', applied);
    }
    if (own(value, 'bundle_version') !== BUNDLE_VERSION) {
      return fail('unsupported_bundle_version', '/bundle_version', applied);
    }
    const shape = shapeFindings(value);
    if (shape.length > 0) {
      shape.sort(compareDocumentOrder);
      return fail('invalid_bundle', pointer(shape[0]), applied);
    }
    return chain(
      value.records as JsonObject[],
      store,
      (value.subject as JsonObject).content_hash as string,
      artifact ?? null,
      applied,
      accepted,
      options?.includeUncheckedInputs === true,
      policy,
    );
  } catch {
    return fail('invalid_bundle', '', applied);
  }
}

/** Verify the CPL chain and require an application scope policy to pass. */
export function verifyScopedBundle(
  bundle: unknown,
  trust: unknown,
  options: VerifyBundleOptions & { scopePolicy: BundleScopePolicy },
): {
  readonly valid: boolean;
  readonly chain: ChainReport;
  readonly scopePolicy: BundleScopeResult | null;
} {
  const chain = verifyBundleChain(bundle, trust, options);
  return Object.freeze({
    valid: chain.valid && chain.scopePolicy?.valid === true,
    chain,
    scopePolicy: chain.scopePolicy,
  });
}
