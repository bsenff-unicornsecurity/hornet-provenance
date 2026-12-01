import { CPLEmitter, type EmitOptions } from '../src/emitter';
import { b64urlEncode, generateKeypair, signEd25519, Signer, signingInput } from '../src/signing';
import { TrustStore } from '../src/trust';
import { validateRecord } from '../src/validator';

const options: EmitOptions = {
  recordId: 'cpl:550e8400-e29b-41d4-a716-446655440000',
  timestampUtc: '2026-12-01T12:00:00.000Z',
  producerType: 'tool',
  producerId: 'case-export',
  operation: 'compose',
  content: 'case report',
};

const signedAt = '2026-12-01T12:00:01.000Z';

it('reproduces external Ed25519 signing and retried synchronous emission byte for byte', async () => {
  const { privateKey, publicKey } = generateKeypair();
  const signer = new Signer(privateKey, 'receipt-service');
  const emitter = new CPLEmitter();
  const unsigned = emitter.emit(options);
  const metadata = {
    algorithm: 'ed25519',
    key_id: signer.keyId,
    signer_id: signer.signerId,
    signed_at: signedAt,
  };
  const message = signingInput(unsigned.withSignature(metadata).toDict());
  const remoteSign = async (bytes: Uint8Array) => signEd25519(privateKey, bytes);
  const external = unsigned.withSignature({
    ...metadata,
    value: b64urlEncode(await remoteSign(message)),
  });
  const trust = new TrustStore();
  trust.add({ keyId: signer.keyId, publicKey, signerId: signer.signerId });
  expect(validateRecord(external.toDict(), trust, { requireSignature: true }).valid).toBe(true);
  const wrongTime = external.withSignature({
    ...external.integrity.signature,
    signed_at: options.timestampUtc,
  });
  expect(validateRecord(wrongTime.toDict(), trust, { requireSignature: true }).errorCode).toBe(
    'signature_invalid',
  );

  const local = emitter.emit({ ...options, signer, signedAt });
  const retry = emitter.emit({ ...options, signer, signedAt });
  expect(local.toCanonicalJson()).toBe(external.toCanonicalJson());
  expect(retry.toCanonicalJson()).toBe(local.toCanonicalJson());
});

it('rejects a pinned signing time that cannot be honored', () => {
  const emitter = new CPLEmitter();
  const signer = { signatureFor: () => ({ signed_at: '2026-12-01T12:00:02.000Z' }) };
  expect(() => emitter.emit({ ...options, signedAt })).toThrow('signedAt requires a signer');
  expect(() => emitter.emit({ ...options, signer, signedAt })).toThrow(
    'the signer did not use the requested signing time',
  );
  expect(emitter.getRecords()).toEqual([]);
});
