import { DEFAULT_LIMITS } from './chain';
import { EMPTY_HASH, parametersHash, recordHash } from './pel';
import { b64urlDecode, b64urlEncode, keyIdFor, signingInput } from './signing';
import { CPLRecordError, type CPLRecordData } from './types';
import { CPLRecord } from './record';
import { checkRecordModel, parseStrict } from './validator';

type JsonObject = Record<string, unknown>;

/** Signing identity selected by the service from its own key configuration. */
export interface SigningServiceIdentity {
  readonly publicKey: string;
  readonly signerId: string;
}

export interface SigningRequestTimePolicy {
  /** Service-controlled Unix time in milliseconds. */
  readonly now: number;
  /** Maximum distance from the service clock, in milliseconds. */
  readonly maxSkew: number;
}

/** Validated metadata for the service's application authorization decision. */
export interface PreparedSigningRequest {
  readonly recordId: string;
  readonly origin: CPLRecordData['origin'];
  readonly operation: CPLRecordData['transformation']['operation'];
  readonly extensions: CPLRecordData['extensions'];
  readonly signedAt: string;
  readonly keyId: string;
  readonly inputRefs: CPLRecordData['input_refs'];
  /** Return a fresh copy of the checked bytes to sign after authorization. */
  bytesToSign(): Uint8Array;
}

function object(value: unknown, path: string): JsonObject {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new CPLRecordError('invalid_field', path);
  }
  return value as JsonObject;
}

/**
 * Validate canonical PEL 4.3 signing input against the configured Ed25519 identity.
 * The calling service authorizes the authenticated client, scope, producer and
 * operation separately before submitting these bytes to its private key.
 */
export function prepareSigningRequest(
  input: Uint8Array,
  identity: SigningServiceIdentity | readonly SigningServiceIdentity[],
  timePolicy?: SigningRequestTimePolicy,
): PreparedSigningRequest {
  if (!(input instanceof Uint8Array)) throw new TypeError('signing input must be bytes');
  if (input.byteLength > DEFAULT_LIMITS.max_record_bytes) {
    throw new CPLRecordError('limit_exceeded', '');
  }
  const bytes = Buffer.from(input);
  const value = object(parseStrict(bytes), '');
  const integrity = object(value.integrity, '/integrity');
  const signature = object(integrity.signature, '/integrity/signature');
  if (
    Object.hasOwn(signature, 'value') ||
    Object.hasOwn(signature, 'timestamp_token') ||
    !bytes.equals(signingInput(value))
  ) {
    throw new CPLRecordError('invalid_signing_input', '');
  }
  // The record model expects a signature value. A synthetic encoding lets it
  // check all metadata and signing profile rules before signing takes place.
  const candidate = {
    ...value,
    integrity: {
      ...integrity,
      signature: { ...signature, value: b64urlEncode(new Uint8Array(64)) },
    },
  };
  const finding = checkRecordModel(candidate).find((item) => item.severity === 'error');
  if (finding) throw new CPLRecordError(finding.code, finding.path);

  const record = candidate as unknown as CPLRecordData;
  if (signature.algorithm !== 'ed25519') {
    throw new CPLRecordError('unsupported_algorithm', '/integrity/signature/algorithm');
  }
  const identities: readonly SigningServiceIdentity[] = Array.isArray(identity)
    ? identity
    : [identity as SigningServiceIdentity];
  const signers = identities.filter((item) => item.signerId === signature.signer_id);
  if (signers.length === 0) {
    throw new CPLRecordError('signer_mismatch', '/integrity/signature/signer_id');
  }
  const keyId = signature.key_id as string;
  if (!signers.some((item) => keyIdFor(item.publicKey) === keyId)) {
    throw new CPLRecordError('key_mismatch', '/integrity/signature/key_id');
  }
  const signedAt = signature.signed_at as string;
  if (timePolicy !== undefined) {
    const { now, maxSkew } = timePolicy;
    if (!Number.isSafeInteger(now) || !Number.isSafeInteger(maxSkew) || maxSkew < 0) {
      throw new TypeError('now and maxSkew must be integer milliseconds and maxSkew nonnegative');
    }
    const distance = Math.abs(Date.parse(signedAt) - now);
    if (!Number.isFinite(distance) || distance > maxSkew) {
      throw new CPLRecordError('signed_at_outside_skew', '/integrity/signature/signed_at');
    }
  }
  const parameters = record.transformation.parameters;
  if (
    record.transformation.parameters_hash !== (parameters ? parametersHash(parameters) : EMPTY_HASH)
  ) {
    throw new CPLRecordError('parameters_hash_mismatch', '/transformation/parameters_hash');
  }
  if (record.integrity.record_hash !== recordHash(candidate)) {
    throw new CPLRecordError('record_hash_mismatch', '/integrity/record_hash');
  }
  const frozen = new CPLRecord(candidate);
  return Object.freeze({
    recordId: frozen.record_id,
    origin: frozen.origin,
    operation: frozen.transformation.operation,
    extensions: frozen.extensions,
    signedAt,
    keyId,
    inputRefs: frozen.input_refs,
    bytesToSign: () => Buffer.from(bytes),
  });
}

/** Validate the version 1 JSON transport envelope and its canonical PEL input. */
export function prepareSigningEnvelope(
  input: Uint8Array,
  identity: SigningServiceIdentity | readonly SigningServiceIdentity[],
  timePolicy: SigningRequestTimePolicy,
): PreparedSigningRequest {
  if (!(input instanceof Uint8Array)) throw new TypeError('signing envelope must be bytes');
  if (timePolicy == null) throw new TypeError('signing envelope requires a clock policy');
  const maxEnvelopeBytes = Math.ceil((DEFAULT_LIMITS.max_record_bytes * 4) / 3) + 256;
  if (input.byteLength > maxEnvelopeBytes) throw new CPLRecordError('limit_exceeded', '');
  const envelope = object(parseStrict(input), '');
  if (envelope.version !== 1) {
    throw new CPLRecordError('unsupported_signing_request_version', '/version');
  }
  if (Object.keys(envelope).length !== 2 || typeof envelope.signing_input !== 'string') {
    throw new CPLRecordError('invalid_signing_envelope', '');
  }
  let decoded: Uint8Array;
  try {
    decoded = b64urlDecode(envelope.signing_input);
  } catch {
    throw new CPLRecordError('invalid_signing_envelope', '/signing_input');
  }
  return prepareSigningRequest(decoded, identity, timePolicy);
}
