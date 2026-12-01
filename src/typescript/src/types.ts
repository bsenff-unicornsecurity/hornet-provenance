/**
 * CPL v0.2 record model types (docs/specs/CPL.md section 3).
 *
 * Wire-format constants, the CPL 3.2 / 3.3 / 3.4 vocabulary, the structural
 * error type, and the plain JSON shapes of the five record blocks. Every hash
 * value comes from the PEL module (PEL section 3).
 *
 * The interfaces are readonly views of the JSON on the wire: member names are
 * exactly the snake_case wire names, optional members are optional, and
 * members the model does not know are kept by the record (PEL 2.3) rather
 * than named here.
 */

import { contentHash } from './pel';
import type { CPLRecord } from './record';

/** Wire-format version of the record model (CPL 3.1, 3.10). */
export const CPL_VERSION = '0.2';

/** Record id pattern: `cpl:` followed by a version-4 UUID (CPL 3.1). */
export const RECORD_ID_PATTERN =
  /^cpl:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/** Extension value / name pattern, CPL 3.9: `x-<vendor>-<name>`. */
export const EXT_PATTERN = /^x-[a-z0-9]+(-[a-z0-9]+)+$/;

/** A value (or member name) in extension form, matching EXT_PATTERN. */
export type ExtensionValue = `x-${string}`;

/**
 * A structural error in a CPL record document (CPL 6.2).
 *
 * The `code` is the CPL/PEL error code (for example `invalid_field` or
 * `missing_field`) and `path` is the RFC 6901 JSON pointer into the checked
 * document; `''` names the whole document, and for a missing member it is the
 * pointer to where the member would be.
 */
export class CPLRecordError extends Error {
  /** The CPL/PEL error code. */
  readonly code: string;

  /** RFC 6901 JSON pointer; `''` for the whole document. */
  readonly path: string;

  /** Optional human-readable detail. */
  readonly detail: string;

  constructor(code: string, path: string, detail = '') {
    super(detail ? `${code} at ${path || '/'} (${detail})` : `${code} at ${path || '/'}`);
    this.name = 'CPLRecordError';
    this.code = code;
    this.path = path;
    this.detail = detail;
  }
}

/** Producer types, CPL 3.2, in specification order. */
export const PRODUCER_TYPES = [
  'local_llm',
  'external_llm',
  'tool',
  'orchestrator',
  'agent',
  'human',
] as const;

/** Execution environments, CPL 3.2, in specification order (no extensions). */
export const EXECUTION_ENVIRONMENTS = ['local', 'remote', 'hybrid'] as const;

/** Operations, CPL 3.4, in specification order. */
export const OPERATIONS = [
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
] as const;

/** Input reference types, CPL 3.3, in specification order. */
export const REF_TYPES = [
  'cpl_record',
  'user_input',
  'memory',
  'document',
  'tool_result',
  'artifact',
  'attestation',
] as const;

/** A known producer type or an extension value (CPL 3.2). */
export type ProducerType = (typeof PRODUCER_TYPES)[number] | ExtensionValue;

/** A known execution environment (CPL 3.2); no extension values. */
export type ExecutionEnvironment = (typeof EXECUTION_ENVIRONMENTS)[number];

/** A known operation or an extension value (CPL 3.4). */
export type Operation = (typeof OPERATIONS)[number] | ExtensionValue;

/** A known input reference type or an extension value (CPL 3.3). */
export type RefType = (typeof REF_TYPES)[number] | ExtensionValue;

/**
 * A reference to an input that contributed to the output (CPL 3.3).
 *
 * `hash` binds the input: the referenced record's `record_hash` for
 * `cpl_record`, the content hash of the exact input bytes otherwise.
 */
export interface InputRef {
  readonly ref_type: RefType;
  readonly ref_id: string;
  readonly hash: string;
  readonly [key: string]: unknown;
}

/** A provider-log correlation reference (CPL 3.5). */
export interface ProviderRef {
  readonly provider: string;
  readonly request_id: string;
  readonly [key: string]: unknown;
}

/** Who or what produced the output (CPL 3.2); every member is required. */
export interface Origin {
  readonly producer_type: ProducerType;
  readonly producer_id: string;
  readonly producer_version: string;
  readonly execution_environment: ExecutionEnvironment;
  readonly [key: string]: unknown;
}

/**
 * Explicit model parameters (CPL 3.4); a helper shape, not a record member.
 * A record stores its parameters exactly as hashed (PEL 3.3).
 */
export interface Parameters {
  readonly temperature?: number;
  readonly top_p?: number;
  readonly top_k?: number;
  readonly max_tokens?: number;
  readonly seed?: number;
  readonly stop_sequences?: string[];
  readonly provider_specific?: Record<string, unknown>;
  readonly [key: string]: unknown;
}

/** The operation performed (CPL 3.4). */
export interface Transformation {
  readonly operation: Operation;
  readonly parameters_hash: string;
  readonly parameters?: Record<string, unknown>;
  readonly system_prompt_hash?: string;
  readonly input_hash?: string;
  readonly hash_alg?: string;
  readonly hash_key_id?: string;
  readonly description?: string;
  readonly [key: string]: unknown;
}

/** Optional additional metadata (CPL 3.5). */
export interface Context {
  readonly models_used?: string[];
  readonly datasets?: string[];
  readonly planning_docs?: string[];
  readonly memory_sources?: string[];
  readonly tools_invoked?: string[];
  readonly provider_refs?: ProviderRef[];
  readonly [key: string]: unknown;
}

/** The signature object (CPL 3.6, PEL 4). */
export interface Signature {
  readonly algorithm: string;
  readonly key_id: string;
  readonly signer_id: string;
  readonly signed_at: string;
  readonly value: string;
  readonly timestamp_token?: string;
  readonly [key: string]: unknown;
}

/** Cryptographic integrity data (CPL 3.6). */
export interface Integrity {
  readonly content_hash: string;
  readonly record_hash: string;
  readonly signature?: Signature;
  readonly [key: string]: unknown;
}

/** The JSON shape of one CPL v0.2 record (CPL 3). */
export interface CPLRecordData {
  readonly cpl_version: string;
  readonly record_id: string;
  readonly timestamp_utc: string;
  readonly origin: Origin;
  readonly input_refs: InputRef[];
  readonly transformation: Transformation;
  readonly integrity: Integrity;
  readonly context?: Context;
  readonly extensions?: Record<string, unknown>;
  readonly [key: string]: unknown;
}

/**
 * Helpers to build input references (CPL 3.3).
 *
 * A type and a value may share a name: `InputRef` is both the reference
 * shape (above) and this const of factory methods.
 */
export const InputRef = {
  /**
   * Build a reference to `data` with `hash = contentHash(data)`.
   *
   * @param refType - the reference type (known value or extension value)
   * @param refId - the reference identifier
   * @param data - the exact input bytes (string as UTF-8, or a byte array)
   * @returns a frozen reference object
   */
  forContent(refType: RefType, refId: string, data: string | Uint8Array): Readonly<InputRef> {
    return Object.freeze({ ref_type: refType, ref_id: refId, hash: contentHash(data) });
  },

  /**
   * Build a `cpl_record` reference to `record` (CPL 3.7): `ref_id` is the
   * record's `record_id` and `hash` its `integrity.record_hash`.
   *
   * @param record - the referenced record
   * @returns a frozen reference object
   */
  forRecord(record: CPLRecord): Readonly<InputRef> {
    return Object.freeze({
      ref_type: 'cpl_record' as const,
      ref_id: record.record_id,
      hash: record.integrity.record_hash,
    });
  },
};
