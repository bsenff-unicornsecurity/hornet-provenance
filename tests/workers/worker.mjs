import { Buffer } from 'node:buffer';
import {
  CPLEmitter,
  InputRef,
  MemoryRecordStore,
  PELError,
  b64urlEncode,
  chain,
  collect,
  keyIdFor,
  parseStrict,
  pel,
  prepareSigningRequest,
  signingInput,
  validateRecordBytes,
  verifyBundle,
} from '../../src/typescript/src/core.ts';

function bytes(value) {
  if (value === null) return null;
  return typeof value.utf8 === 'string'
    ? Buffer.from(value.utf8, 'utf8')
    : Buffer.from(value.base64, 'base64');
}

function evaluate(kind, vector) {
  if (kind === 'pel') {
    try {
      const canonical = pel.canonicalize(parseStrict(bytes(vector.input)));
      return { canonical_hex: canonical.toString('hex'), error_code: null };
    } catch (error) {
      if (!(error instanceof PELError)) throw error;
      return { canonical_hex: null, error_code: error.code };
    }
  }
  if (kind === 'record') {
    return validateRecordBytes(bytes(vector.input), bytes(vector.keys), {
      content: bytes(vector.content),
      requireSignature: vector.require_signature,
    }).toDict();
  }
  if (kind === 'chain') {
    return verifyBundle(bytes(vector.bundle), bytes(vector.keys), {
      artifact: bytes(vector.artifact),
      limits: vector.limits,
      acceptProfiles: vector.accept_profiles,
    }).toDict();
  }
  throw new Error('Unknown vector kind');
}

async function externalSigning() {
  const keyPair = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  if (keyPair.privateKey.extractable) throw new Error('The private key must be non-extractable');
  const publicKey = b64urlEncode(
    new Uint8Array(await crypto.subtle.exportKey('raw', keyPair.publicKey)),
  );
  const signerId = 'local-test-signer';
  const signatureMetadata = {
    algorithm: 'ed25519',
    key_id: keyIdFor(publicKey),
    signer_id: signerId,
    signed_at: '2026-11-01T00:00:00.000Z',
  };
  const keys = pel.canonicalize([
    {
      algorithm: 'ed25519',
      key_id: signatureMetadata.key_id,
      public_key: publicKey,
      signer_id: signerId,
    },
  ]);

  const emitter = new CPLEmitter();
  const store = new MemoryRecordStore();
  async function emitSigned(options) {
    const unsigned = emitter.emit(options);
    const bytesToSign = signingInput(unsigned.withSignature(signatureMetadata).toDict());
    const prepared = prepareSigningRequest(bytesToSign, { publicKey, signerId });
    const value = await crypto.subtle.sign('Ed25519', keyPair.privateKey, prepared.bytesToSign());
    const signed = unsigned.withSignature({
      ...signatureMetadata,
      value: b64urlEncode(new Uint8Array(value)),
    });
    store.put(signed);
    return signed;
  }

  const scopePolicy = {
    extension: 'x-example-case-context',
    field: 'tenant',
    expectedValue: 'test-tenant',
    signerId,
  };
  const scope = { [scopePolicy.extension]: { tenant: scopePolicy.expectedValue } };
  const intake = await emitSigned({
    producerType: 'tool',
    producerId: 'local-test-intake',
    operation: 'retrieve',
    content: 'synthetic-event',
    inputRefs: [InputRef.forContent('document', 'redacted-alert', 'accepted-input')],
    extensions: scope,
    timestampUtc: signatureMetadata.signed_at,
  });
  const artifact = Buffer.from('{"finding":"synthetic-event"}');
  const terminal = await emitSigned({
    producerType: 'tool',
    producerId: 'local-test-export',
    operation: 'compose',
    content: artifact,
    parentRecords: [intake],
    extensions: scope,
    timestampUtc: signatureMetadata.signed_at,
  });
  const bundle = pel.canonicalize(collect(terminal, store, 'case.json'));
  const scoped = chain.verifyScopedBundle(bundle, keys, {
    artifact,
    scopePolicy,
    includeUncheckedInputs: true,
  });
  const wrongScope = chain.verifyScopedBundle(bundle, keys, {
    artifact,
    scopePolicy: { ...scopePolicy, expectedValue: 'other-tenant' },
  });
  const verified = scoped.chain.toDict();
  const changed = verifyBundle(bundle, keys, {
    artifact: Buffer.from('changed'),
  }).toDict();
  return {
    valid: scoped.valid,
    rejectedOtherTenant: !wrongScope.valid && wrongScope.chain.valid,
    uncheckedInputs: scoped.chain.uncheckedInputs.map(({ refType, refId }) => [refType, refId]),
    artifactChecked: verified.artifact_checked,
    signed: verified.records.map((record) => record.signed),
    changedArtifactError: changed.error_code,
  };
}

export default {
  async fetch(request) {
    const route = new URL(request.url).pathname;
    if (route === '/external-signing') return Response.json(await externalSigning());
    if (route === '/vectors') {
      const vectors = await request.json();
      return Response.json(vectors.map(({ kind, vector }) => evaluate(kind, vector)));
    }
    return new Response(null, { status: 404 });
  },
};
