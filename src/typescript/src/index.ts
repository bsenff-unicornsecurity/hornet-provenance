/**
 * HORNET CPL Framework - TypeScript SDK
 *
 * Coordinate Provenance Layer for model-agnostic, verifiable output attribution.
 */

export { CPLRecord, CPL_VERSION } from './record';
export { CPLEmitter, EmitOptions } from './emitter';
export {
  CPLValidator,
  ValidationReport,
  checkRecordModel,
  checkValue,
  parseStrict,
  validateRecord,
  validateRecordBytes,
} from './validator';
export type { Finding, ValidateOptions } from './validator';
export * as validator from './validator';
export {
  BUNDLE_VERSION,
  ChainReport,
  CollectError,
  DEFAULT_LIMITS,
  DEFAULT_PAGE_SIZE,
  DirectoryRecordStore,
  MemoryRecordStore,
  collect,
  collectTo,
  verifyBundle,
} from './chain-node';
export { buildInfo } from './build';
export type { BuildInfo } from './build';
export type { CollectToOptions, Limits, RecordStore, VerifyBundleOptions } from './chain-node';
export * as chain from './chain-node';
export * as extensions from './extensions';
export * as pel from './pel';
export * as signing from './signing-node';
export * as trust from './trust';
export * as cli from './cli';
export {
  InvalidKeyFileError,
  PELError,
  Signer,
  VerificationResult,
  b64urlDecode,
  b64urlEncode,
  derivePublicKey,
  generateKeypair,
  isCanonicalPoint,
  isSmallOrder,
  isValidTimestamp,
  keyIdFor,
  legacyKeyId,
  loadPrivateKey,
  signEd25519,
  signRecord,
  signingInput,
  verifyEd25519,
  verifySignature,
  ED25519_L,
  SMALL_ORDER_ENCODINGS,
} from './signing-node';
export { loadKeyFile, TrustStore } from './trust';
export type { PinnedKey } from './trust';
export type { VerificationWarning } from './signing-node';
export { EMPTY_HASH } from './emitter';
export { CPLRecordError } from './types';

// Export all types explicitly for clarity
export {
  ProducerType,
  ExecutionEnvironment,
  Operation,
  RefType,
  InputRef,
  Origin,
  ProviderRef,
  Parameters,
  Transformation,
  Context,
  Signature,
  Integrity,
  CPLRecordData,
} from './types';
