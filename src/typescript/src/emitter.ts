/**
 * CPLEmitter: builds CPL v0.2 provenance records (docs/specs/CPL.md section 3).
 *
 * The emitter coerces its vocabulary arguments against the CPL 3.2 / 3.4
 * vocabulary (accepting extension values where the spec allows them), computes
 * every hash via the PEL module, and delegates construction to
 * `CPLRecord.create`, which computes the content and record hashes.
 */

import { EMPTY_HASH as PEL_EMPTY_HASH, parametersHash, promptHash } from './pel';
import { CPLRecord } from './record';
import { isValidTimestamp } from './signing';
import {
  CPLRecordError,
  EXT_PATTERN,
  EXECUTION_ENVIRONMENTS,
  OPERATIONS,
  PRODUCER_TYPES,
} from './types';
import type {
  Context,
  ExecutionEnvironment,
  InputRef,
  Operation,
  Origin,
  Parameters,
  ProducerType,
  ProviderRef,
  Transformation,
} from './types';

/** H of the empty byte string (PEL 3.1), re-exported for convenience. */
export const EMPTY_HASH = PEL_EMPTY_HASH;

/** A signer: returns the signature object to attach to an unsigned record. */
export interface SignerLike {
  /**
   * The signature block for an unsigned record whose `integrity.record_hash`
   * already matches the recomputed hash (PEL 4.3).
   *
   * @param record - the unsigned record as a plain object
   * @param signedAt - the caller-supplied signing time, when present
   * @returns the signature object to attach
   */
  signatureFor(record: Record<string, unknown>, signedAt?: string): Record<string, unknown>;
}

/** The options of {@link CPLEmitter.emit} (camelCase emit keywords). */
export interface EmitOptions {
  /** The type of producer (known value or extension value). */
  producerType: ProducerType;
  /** The identifier of the producer. */
  producerId: string;
  /** The transformation (known value or extension value). */
  operation: Operation;
  /** The output content, hashed and not stored. */
  content: string | Uint8Array;
  /** The version of the producer (default `'unknown'`). */
  producerVersion?: string | null;
  /** Where execution occurred (defaults to the emitter default). */
  executionEnvironment?: ExecutionEnvironment | null;
  /** The model parameters, stored exactly as given and hashed. */
  parameters?: Record<string, unknown> | Parameters | null;
  /** Human-readable description of the transformation. */
  description?: string | null;
  /** References to inputs, following the parent references. */
  inputRefs?: InputRef[] | null;
  /** Parent records, each referenced as `cpl_record`. */
  parentRecords?: CPLRecord[] | null;
  /** Models that contributed. */
  modelsUsed?: string[] | null;
  /** Tools that were called. */
  toolsInvoked?: string[] | null;
  /** Memory systems accessed. */
  memorySources?: string[] | null;
  /** Datasets that were used. */
  datasets?: string[] | null;
  /** Planning documents that were used. */
  planningDocs?: string[] | null;
  /** The system prompt (only its hash is stored). */
  systemPrompt?: string | null;
  /** The user input prompt (only its hash is stored). */
  inputPrompt?: string | null;
  /** The HMAC key for the prompt hashes (PEL 3.6); with `hashKeyId`. */
  promptHashKey?: Uint8Array | null;
  /** The identifier of `promptHashKey`; with it. */
  hashKeyId?: string | null;
  /** External provider references for log correlation. */
  providerRefs?: ProviderRef[] | null;
  /** The extension object (CPL 3.9). */
  extensions?: Record<string, unknown> | null;
  /** A fixed record id (defaults to a fresh v4 UUID). */
  recordId?: string | null;
  /** A fixed creation time (defaults to now). */
  timestampUtc?: string | null;
  /** The optional signer; its signature block is attached to the record. */
  signer?: SignerLike | null;
  /** A fixed signing time for the synchronous signer, as a CPL timestamp. */
  signedAt?: string;
}

/**
 * Coerce a vocabulary value like `coerce_enum`: a known value, or an
 * extension value when `allowExtensions` is true. Throws `invalid_field` at
 * `path` otherwise.
 */
function coerceVocabulary(
  value: unknown,
  vocabulary: readonly string[],
  allowExtensions: boolean,
  path: string,
): string {
  if (typeof value === 'string') {
    if (vocabulary.indexOf(value) !== -1) {
      return value;
    }
    if (allowExtensions && EXT_PATTERN.test(value)) {
      return value;
    }
  }
  throw new CPLRecordError('invalid_field', path);
}

/**
 * A deep copy of a value, for the parameters object stored in the record.
 */
function deepCopy(value: unknown): unknown {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => deepCopy(item));
  }
  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    out[key] = deepCopy(item);
  }
  return out;
}

/** Emits CPL v0.2 provenance records with sensible defaults. */
export class CPLEmitter {
  /** The execution environment used when `emit` is called without one. */
  readonly defaultEnvironment: ExecutionEnvironment;

  #records: CPLRecord[];

  /**
   * Initialize the emitter.
   *
   * @param defaultEnvironment - the default execution environment
   */
  constructor(defaultEnvironment: ExecutionEnvironment = 'local') {
    this.defaultEnvironment = defaultEnvironment;
    this.#records = [];
  }

  /**
   * Emit a new CPL record.
   *
   * `undefined` (or `null`) options are absent. The emitted record is frozen;
   * every caller-owned array or object is copied, so mutating them later never
   * changes the record.
   *
   * @param options - the emit options
   * @returns the new `CPLRecord`
   * @throws {CPLRecordError} for a bad vocabulary value, `recordId`,
   *   `timestampUtc` or `extensions`, for duplicate `(ref_type, ref_id)`
   *   pairs, or for any other violation of the record model (the first error
   *   finding of `checkRecordModel`, for example a `parameters` member
   *   outside CPL 3.4); thrown before the record is hashed or signed, so
   *   nothing invalid is emitted
   * @throws {RangeError} when `promptHashKey` and `hashKeyId` are not given
   *   together
   */
  emit(options: EmitOptions): CPLRecord {
    const producerType = coerceVocabulary(
      options.producerType,
      PRODUCER_TYPES,
      true,
      '/origin/producer_type',
    );
    const operation = coerceVocabulary(
      options.operation,
      OPERATIONS,
      true,
      '/transformation/operation',
    );
    const executionEnvironment =
      options.executionEnvironment === undefined || options.executionEnvironment === null
        ? this.defaultEnvironment
        : coerceVocabulary(
            options.executionEnvironment,
            EXECUTION_ENVIRONMENTS,
            false,
            '/origin/execution_environment',
          );

    let parametersDict: Record<string, unknown> | undefined;
    let parametersHashValue: string;
    if (options.parameters === undefined || options.parameters === null) {
      parametersDict = undefined;
      parametersHashValue = EMPTY_HASH;
    } else {
      parametersDict = deepCopy(options.parameters) as Record<string, unknown>;
      parametersHashValue = parametersHash(parametersDict);
    }

    let hashAlg: string | undefined;
    if (
      (options.promptHashKey !== undefined && options.promptHashKey !== null) ||
      (options.hashKeyId !== undefined && options.hashKeyId !== null)
    ) {
      if (
        options.promptHashKey === undefined ||
        options.promptHashKey === null ||
        options.hashKeyId === undefined ||
        options.hashKeyId === null
      ) {
        throw new RangeError('promptHashKey and hashKeyId must be given together');
      }
      hashAlg = 'hmac-sha256';
    }

    let systemPromptHash: string | undefined;
    if (options.systemPrompt !== undefined && options.systemPrompt !== null) {
      systemPromptHash = promptHash(options.systemPrompt, options.promptHashKey ?? undefined);
    }
    let inputHash: string | undefined;
    if (options.inputPrompt !== undefined && options.inputPrompt !== null) {
      inputHash = promptHash(options.inputPrompt, options.promptHashKey ?? undefined);
    }

    const contextOptions = [
      options.modelsUsed,
      options.datasets,
      options.planningDocs,
      options.memorySources,
      options.toolsInvoked,
      options.providerRefs,
    ];
    let context: Context | undefined;
    if (contextOptions.some((value) => value !== undefined && value !== null)) {
      const providerRefsValue =
        options.providerRefs === undefined || options.providerRefs === null
          ? undefined
          : options.providerRefs.map((ref) => {
              const entry: Record<string, unknown> = {
                provider: ref.provider,
                request_id: ref.request_id,
              };
              for (const key of Object.keys(ref)) {
                if (key !== 'provider' && key !== 'request_id') {
                  entry[key] = deepCopy((ref as Record<string, unknown>)[key]);
                }
              }
              return entry as ProviderRef;
            });
      context = {
        ...(options.modelsUsed !== undefined && options.modelsUsed !== null
          ? { models_used: options.modelsUsed.slice() }
          : {}),
        ...(options.datasets !== undefined && options.datasets !== null
          ? { datasets: options.datasets.slice() }
          : {}),
        ...(options.planningDocs !== undefined && options.planningDocs !== null
          ? { planning_docs: options.planningDocs.slice() }
          : {}),
        ...(options.memorySources !== undefined && options.memorySources !== null
          ? { memory_sources: options.memorySources.slice() }
          : {}),
        ...(options.toolsInvoked !== undefined && options.toolsInvoked !== null
          ? { tools_invoked: options.toolsInvoked.slice() }
          : {}),
        ...(providerRefsValue !== undefined ? { provider_refs: providerRefsValue } : {}),
      };
    }

    const origin: Origin = {
      producer_type: producerType as ProducerType,
      producer_id: options.producerId,
      producer_version:
        options.producerVersion === undefined || options.producerVersion === null
          ? 'unknown'
          : options.producerVersion,
      execution_environment: executionEnvironment as ExecutionEnvironment,
    };

    const transformation: Transformation = {
      operation: operation as Operation,
      parameters_hash: parametersHashValue,
      ...(parametersDict !== undefined ? { parameters: parametersDict } : {}),
      ...(systemPromptHash !== undefined ? { system_prompt_hash: systemPromptHash } : {}),
      ...(inputHash !== undefined ? { input_hash: inputHash } : {}),
      ...(hashAlg !== undefined ? { hash_alg: hashAlg } : {}),
      ...(options.hashKeyId !== undefined && options.hashKeyId !== null
        ? { hash_key_id: options.hashKeyId }
        : {}),
      ...(options.description !== undefined && options.description !== null
        ? { description: options.description }
        : {}),
    };

    let record = CPLRecord.create({
      origin,
      transformation,
      content: options.content,
      inputRefs: options.inputRefs ?? undefined,
      context,
      parentRecords: options.parentRecords ?? undefined,
      extensions: options.extensions ?? undefined,
      recordId: options.recordId ?? undefined,
      timestampUtc: options.timestampUtc ?? undefined,
      validate: true,
    });

    if (
      options.signedAt !== undefined &&
      (options.signer == null || !isValidTimestamp(options.signedAt))
    ) {
      throw new CPLRecordError(
        'invalid_field',
        '/integrity/signature/signed_at',
        'signedAt requires a signer and a valid CPL timestamp',
      );
    }

    if (options.signer !== undefined && options.signer !== null) {
      const profile = options.extensions?.['x-hcpl-profile'];
      if (
        typeof profile === 'object' &&
        profile !== null &&
        (profile as Record<string, unknown>).signing === 'chained-only'
      ) {
        // CPL 3.14: a chained-only record carries no signature.
        throw new CPLRecordError(
          'invalid_field',
          '/extensions/x-hcpl-profile/signing',
          'a chained-only record must not be signed',
        );
      }
      const signature =
        options.signedAt === undefined
          ? options.signer.signatureFor(record.toDict())
          : options.signer.signatureFor(record.toDict(), options.signedAt);
      if (options.signedAt !== undefined && signature.signed_at !== options.signedAt) {
        throw new CPLRecordError(
          'invalid_field',
          '/integrity/signature/signed_at',
          'the signer did not use the requested signing time',
        );
      }
      record = record.withSignature(signature);
    }

    this.#records.push(record);
    return record;
  }

  /**
   * Return a copy of all emitted records.
   *
   * @returns the emitted records
   */
  getRecords(): CPLRecord[] {
    return this.#records.slice();
  }

  /** Forget all emitted records. */
  clear(): void {
    this.#records = [];
  }
}
