/**
 * Registered extensions and extension values of CPL v0.2 (docs/specs/CPL.md
 * sections 3.9 and 3.11 to 3.14).
 *
 * The record model is closed except for `extensions`, so v0.2 states what it
 * has no member for through names and values with the reserved vendor segment
 * `hcpl`. Registering them is not a wire change (CPL 3.10): every v0.2
 * validator accepts the values, and one that predates a registered name
 * reports only the warning `unknown_extension`.
 *
 * This module holds the registered vocabulary and small builders and
 * accessors for it. The rules a validator applies to registered names are in
 * ./validator; this module validates nothing a record would not be checked
 * for anyway when it is emitted.
 */

import { canonicalize } from './pel';
import { InputRef } from './types';
import type { Operation, RefType } from './types';

/** The retroactive marker (CPL 3.9, 4.3). */
export const RETROACTIVE = 'x-hcpl-retroactive';

/** The state-transition extension (CPL 3.12). */
export const TRANSITION = 'x-hcpl-transition';

/** The input-relations extension (CPL 3.13). */
export const RELATIONS = 'x-hcpl-relations';

/** The loop-iteration extension (CPL 3.13). */
export const ITERATION = 'x-hcpl-iteration';

/** The profile declaration (CPL 3.14). */
export const PROFILE = 'x-hcpl-profile';

/** Registered lifecycle values of `transformation.operation` (CPL 3.11). */
export enum LifecycleOperation {
  CREATE = 'x-hcpl-create',
  PROVISION = 'x-hcpl-provision',
  ADVERTISE = 'x-hcpl-advertise',
  GRANT = 'x-hcpl-grant',
  DENY = 'x-hcpl-deny',
  RENEW = 'x-hcpl-renew',
  ATTACH = 'x-hcpl-attach',
  UPDATE = 'x-hcpl-update',
  RETAIN = 'x-hcpl-retain',
  RELEASE = 'x-hcpl-release',
  EXPIRE = 'x-hcpl-expire',
  REVOKE = 'x-hcpl-revoke',
  EVICT = 'x-hcpl-evict',
  DELETE = 'x-hcpl-delete',
  TRANSITION = 'x-hcpl-transition',
}

/** Registered resource values of `input_refs[].ref_type` (CPL 3.11). */
export enum ResourceRefType {
  LEASE = 'x-hcpl-lease',
  CAPABILITY = 'x-hcpl-capability',
  LANE = 'x-hcpl-lane',
  STORAGE_OBJECT = 'x-hcpl-storage-object',
  UNRESOLVED_RECORD = 'x-hcpl-unresolved-record',
}

/** Registered relations of a `cpl_record` input (CPL 3.13). */
export enum Relation {
  DERIVED_FROM = 'derived_from',
  TRIGGERED_BY = 'triggered_by',
  SUPERSEDES = 'supersedes',
}

/** Signing profiles (CPL 3.14). */
export enum SigningProfile {
  SIGNED = 'signed',
  CHAINED_ONLY = 'chained-only',
}

/** Content profiles (CPL 3.14). */
export enum ContentProfile {
  FULL = 'full',
  DIGEST_ONLY = 'digest-only',
}

/** An `x-hcpl-transition` extension value (CPL 3.12). */
export interface TransitionValue {
  subject_type: string;
  subject_id: string;
  from: string | null;
  to: string | null;
  sequence?: number;
}

/**
 * Return an identity-binding reference to a subject (CPL 3.11).
 *
 * `hash` is the content hash of the UTF-8 bytes of `subjectId`: it binds the
 * subject's name and nothing about its state.
 *
 * @param subjectType - the reference type of the subject
 * @param subjectId - the subject identifier (used as `ref_id`)
 * @returns a frozen reference object
 */
export function subjectRef(
  subjectType: ResourceRefType | RefType,
  subjectId: string,
): Readonly<InputRef> {
  return InputRef.forContent(subjectType as RefType, subjectId, subjectId);
}

/**
 * Return an `x-hcpl-unresolved-record` reference to `recordId` (CPL 3.11).
 *
 * Use it only when the record's `record_hash` is not available; it is not an
 * edge, so chain verification ignores it.
 *
 * @param recordId - the referenced record's `record_id`
 * @returns a frozen reference object
 */
export function unresolvedRecordRef(recordId: string): Readonly<InputRef> {
  return subjectRef(ResourceRefType.UNRESOLVED_RECORD, recordId);
}

/**
 * Return an `x-hcpl-transition` value (CPL 3.12).
 *
 * The record must also list the subject reference in its `input_refs` (for
 * example {@link subjectRef}); emitting validates that.
 *
 * @param subjectType - the `ref_type` of the subject reference
 * @param subjectId - the `ref_id` of the subject reference
 * @param fromState - the state before, or null when the subject did not exist
 * @param toState - the state after, or null when the subject no longer exists
 * @param sequence - the position in the subject's history (at least 1); omitted when undefined
 * @returns the extension value
 */
export function transition(
  subjectType: ResourceRefType | RefType,
  subjectId: string,
  fromState: string | null,
  toState: string | null,
  sequence?: number,
): TransitionValue {
  const value: TransitionValue = {
    subject_type: subjectType,
    subject_id: subjectId,
    from: fromState,
    to: toState,
  };
  if (sequence !== undefined) {
    value.sequence = sequence;
  }
  return value;
}

/**
 * Return the transition document of CPL 3.12.
 *
 * The document holds `operation` and the `subject_type`, `subject_id`, `from`
 * and `to` members of the transition `value`, plus any further `members`
 * (which must not carry personal data or secrets).
 *
 * @param operation - the lifecycle operation (or other operation value)
 * @param value - the transition value
 * @param members - further members of the document
 * @returns the document as a plain object
 * @throws Error if a further member would replace one of the five
 */
export function transitionDocument(
  operation: LifecycleOperation | Operation,
  value: Pick<TransitionValue, 'subject_type' | 'subject_id' | 'from' | 'to'>,
  members: Record<string, unknown> = {},
): Record<string, unknown> {
  const document: Record<string, unknown> = {
    operation,
    subject_type: value.subject_type,
    subject_id: value.subject_id,
    from: value.from,
    to: value.to,
  };
  for (const [name, member] of Object.entries(members)) {
    if (Object.prototype.hasOwnProperty.call(document, name)) {
      throw new Error(`member '${name}' is set by the transition`);
    }
    document[name] = member;
  }
  return document;
}

/**
 * Return the JCS bytes of {@link transitionDocument} (the record content).
 *
 * @param operation - the lifecycle operation (or other operation value)
 * @param value - the transition value
 * @param members - further members of the document
 * @returns the canonical bytes
 */
export function transitionContent(
  operation: LifecycleOperation | Operation,
  value: Pick<TransitionValue, 'subject_type' | 'subject_id' | 'from' | 'to'>,
  members: Record<string, unknown> = {},
): Uint8Array {
  return canonicalize(transitionDocument(operation, value, members));
}

/** Return `record` as a plain object (calling `toDict()` when it has one), or null. */
function dataOf(record: unknown): Record<string, unknown> | null {
  const maybe = record as { toDict?: unknown } | null;
  const data =
    maybe !== null && typeof maybe === 'object' && typeof maybe.toDict === 'function'
      ? (maybe.toDict as () => unknown).call(record)
      : record;
  return data !== null && typeof data === 'object' && !Array.isArray(data)
    ? (data as Record<string, unknown>)
    : null;
}

/** Return `extensions[name]` of the record `data` when it is an object, else null. */
function extensionOf(data: Record<string, unknown>, name: string): Record<string, unknown> | null {
  const extensions = data.extensions;
  if (extensions === null || typeof extensions !== 'object' || Array.isArray(extensions)) {
    return null;
  }
  const value = (extensions as Record<string, unknown>)[name];
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

/**
 * Return the `x-hcpl-transition` value of `record`, or null.
 *
 * `record` is a record object or an object with `toDict()` (a `CPLRecord`).
 * The value is returned as stored; validate the record to know it is
 * well-formed.
 *
 * @param record - a record object or a CPLRecord
 * @returns the stored value, or null when absent or not an object
 */
export function transitionOf(record: unknown): Record<string, unknown> | null {
  const data = dataOf(record);
  return data === null ? null : extensionOf(data, TRANSITION);
}

/**
 * Return an `x-hcpl-relations` value (CPL 3.13).
 *
 * The record must reference every parent as a `cpl_record` input (for example
 * through `parentRecords`); emitting validates that.
 *
 * @param mapping - a parent's `record_id` to its relation (a {@link Relation} or an extension value)
 * @returns the extension value
 * @throws Error if `mapping` is empty
 */
export function relations(mapping: Record<string, Relation | string>): Record<string, string> {
  const value: Record<string, string> = {};
  for (const [recordId, relation] of Object.entries(mapping)) {
    value[recordId] = relation;
  }
  if (Object.keys(value).length === 0) {
    throw new Error('x-hcpl-relations needs at least one member');
  }
  return value;
}

/**
 * Return an `x-hcpl-iteration` value (CPL 3.13).
 *
 * @param loopId - the loop identifier
 * @param n - the pass number (1 for the first)
 * @returns the extension value
 */
export function iteration(loopId: string, n: number): { loop_id: string; iteration: number } {
  return { loop_id: loopId, iteration: n };
}

/**
 * Return `[refId, relation]` for every `cpl_record` input of `record`, in
 * `input_refs` order (CPL 3.13).
 *
 * A parent without a member in `x-hcpl-relations` is `derived_from`; a
 * non-string explicit relation maps to the empty string. For chain
 * verification every one of them is an edge.
 *
 * @param record - a record object or a CPLRecord
 * @returns the parents with their relations
 */
export function parents(record: unknown): [string, string][] {
  const data = dataOf(record);
  const refs = data === null ? null : data.input_refs;
  if (data === null || !Array.isArray(refs)) {
    return [];
  }
  const explicit = extensionOf(data, RELATIONS) ?? {};
  const out: [string, string][] = [];
  for (const entry of refs) {
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      continue;
    }
    const { ref_type: refType, ref_id: refId } = entry as Record<string, unknown>;
    if (refType !== 'cpl_record' || typeof refId !== 'string') {
      continue;
    }
    const relation = Object.prototype.hasOwnProperty.call(explicit, refId)
      ? explicit[refId]
      : Relation.DERIVED_FROM;
    out.push([refId, typeof relation === 'string' ? relation : '']);
  }
  return out;
}

/**
 * Return the `x-hcpl-iteration` value of `record`, or null.
 *
 * @param record - a record object or a CPLRecord
 * @returns the stored value, or null when absent or not an object
 */
export function iterationOf(record: unknown): Record<string, unknown> | null {
  const data = dataOf(record);
  return data === null ? null : extensionOf(data, ITERATION);
}

/**
 * Return an `x-hcpl-profile` value (CPL 3.14) with the given members.
 *
 * A `chained-only` record must be emitted without a signer, and
 * `contentReason` goes only with `digest-only` content; emitting validates
 * both.
 *
 * @param signing - the signing profile, or undefined to omit it
 * @param content - the content profile, or undefined to omit it
 * @param contentReason - why content is withheld, or undefined to omit it
 * @returns the extension value
 * @throws Error if no member is given
 */
export function profile(
  signing?: SigningProfile | string,
  content?: ContentProfile | string,
  contentReason?: string,
): Record<string, string> {
  const value: Record<string, string> = {};
  if (signing !== undefined) {
    value.signing = signing;
  }
  if (content !== undefined) {
    value.content = content;
  }
  if (contentReason !== undefined) {
    value.content_reason = contentReason;
  }
  if (Object.keys(value).length === 0) {
    throw new Error('x-hcpl-profile needs at least one member');
  }
  return value;
}

/**
 * Return the `x-hcpl-profile` value of `record`, or null when it declares no
 * profile (the default signed profile with full content).
 *
 * @param record - a record object or a CPLRecord
 * @returns the stored value, or null when absent or not an object
 */
export function profileOf(record: unknown): Record<string, unknown> | null {
  const data = dataOf(record);
  return data === null ? null : extensionOf(data, PROFILE);
}

/**
 * Return true when `record` declares `digest-only` content (CPL 3.14).
 *
 * Withheld content will not be supplied to a verifier, by design; a record
 * without the declaration whose content is not supplied is merely absent
 * from that verification.
 *
 * @param record - a record object or a CPLRecord
 * @returns whether the record declares digest-only content
 */
export function contentWithheld(record: unknown): boolean {
  return profileOf(record)?.content === ContentProfile.DIGEST_ONLY;
}
