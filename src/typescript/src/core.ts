/**
 * HORNET CPL Framework - TypeScript core for Node-compatible runtimes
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
  MemoryRecordStore,
  collect,
  collectTo,
  verifyBundle,
} from './chain';
export type { CollectToOptions, Limits, RecordStore, VerifyBundleOptions } from './chain';
export * as chain from './chain';
export * as extensions from './extensions';
export * as pel from './pel';
export * as signing from './signing';
export * as trust from './trust';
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
  signEd25519,
  signRecord,
  signingInput,
  verifyEd25519,
  verifySignature,
  ED25519_L,
  SMALL_ORDER_ENCODINGS,
} from './signing';
export { loadKeyFile, TrustStore } from './trust';
export type { PinnedKey } from './trust';
export type { VerificationWarning } from './signing';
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

export {
  prepareSigningEnvelope,
  prepareSigningRequest,
  type SigningRequestTimePolicy,
} from './signing-request';
export type { PreparedSigningRequest, SigningServiceIdentity } from './signing-request';
export { putIfAbsentOrIdentical, requireStoredParents } from './record-write';
export { EXPORT_INVENTORY, buildExportInventory, verifyExportInventory } from './export-inventory';
export type { InventoryEntry } from './export-inventory';
