import {
  CPLEmitter,
  Signer,
  generateKeypair,
  keyIdFor,
  pel,
  prepareSigningEnvelope,
  prepareSigningRequest,
  signingInput,
} from '../src/core';

const key = generateKeypair();
const identity = { publicKey: key.publicKey, signerId: 'case-signer' };
const signedAt = '2026-12-01T12:00:01.000Z';
const record = new CPLEmitter().emit({
  producerType: 'tool',
  producerId: 'exporter',
  operation: 'compose',
  content: 'report',
  extensions: { 'x-example-scope': { tenant: 'test-tenant' } },
});
const metadata = {
  algorithm: 'ed25519',
  key_id: keyIdFor(key.publicKey),
  signer_id: identity.signerId,
  signed_at: signedAt,
};

it('returns checked bytes and metadata for an application authorization decision', () => {
  const bytes = signingInput(record.withSignature(metadata).toDict());
  const prepared = prepareSigningRequest(bytes, identity);
  expect(prepared).toMatchObject({
    operation: 'compose',
    origin: { producer_id: 'exporter' },
    extensions: { 'x-example-scope': { tenant: 'test-tenant' } },
    signedAt,
  });
  const signed = record.withSignature(
    new Signer(key.privateKey, identity.signerId).signatureFor(record.toDict(), signedAt),
  );
  expect(prepared.bytesToSign()).toEqual(signingInput(signed.toDict()));
  expect(Object.isFrozen(prepared)).toBe(true);
  expect(Object.isFrozen(prepared.origin)).toBe(true);
  expect(Object.isFrozen(prepared.extensions?.['x-example-scope'])).toBe(true);
  bytes.fill(0);
  prepared.bytesToSign().fill(0);
  expect(prepared.bytesToSign()).toEqual(signingInput(signed.toDict()));
});

it('rejects non-PEL input, changed hashes and requests for other signer identities', () => {
  expect(() => prepareSigningRequest(Buffer.from('not a record'), identity)).toThrow();
  const bytes = signingInput(record.withSignature(metadata).toDict());
  expect(() => prepareSigningRequest(Buffer.concat([bytes, Buffer.from('\n')]), identity)).toThrow(
    'invalid_signing_input',
  );
  for (const [patch, error] of [
    [{ signer_id: 'other' }, 'signer_mismatch'],
    [{ key_id: keyIdFor(generateKeypair().publicKey) }, 'key_mismatch'],
  ] as const) {
    expect(() =>
      prepareSigningRequest(
        signingInput(record.withSignature({ ...metadata, ...patch }).toDict()),
        identity,
      ),
    ).toThrow(error);
  }
  const changed = record.withSignature(metadata).toDict();
  (changed.origin as Record<string, unknown>).producer_id = 'changed';
  expect(() => prepareSigningRequest(signingInput(changed), identity)).toThrow(
    'record_hash_mismatch',
  );
  expect(() =>
    prepareSigningRequest(
      pel.canonicalize(record.withSignature({ ...metadata, value: 'not-an-input' }).toDict()),
      identity,
    ),
  ).toThrow('invalid_signing_input');
});

it('uses the service clock and accepts any configured key version for the signer', () => {
  const alternate = generateKeypair();
  const keyId = keyIdFor(alternate.publicKey);
  const bytes = signingInput(record.withSignature({ ...metadata, key_id: keyId }).toDict());
  const identities = [identity, { ...identity, publicKey: alternate.publicKey }];
  const now = Date.parse(signedAt);
  expect(prepareSigningRequest(bytes, identities, { now, maxSkew: 0 })).toMatchObject({
    keyId,
    inputRefs: [],
  });
  for (const offset of [-1001, 1001]) {
    expect(() =>
      prepareSigningRequest(bytes, identities, { now: now + offset, maxSkew: 1000 }),
    ).toThrow('signed_at_outside_skew');
  }
});

it('enforces version 1 before decoding signing bytes', () => {
  const signing_input = signingInput(record.withSignature(metadata).toDict()).toString('base64url');
  const policy = { now: Date.parse(signedAt), maxSkew: 0 };
  expect(
    prepareSigningEnvelope(
      Buffer.from(JSON.stringify({ version: 1, signing_input })),
      identity,
      policy,
    ).keyId,
  ).toBe(metadata.key_id);
  expect(() =>
    prepareSigningEnvelope(
      Buffer.from(JSON.stringify({ version: 2, signing_input })),
      identity,
      policy,
    ),
  ).toThrow('unsupported_signing_request_version');
});

it('fails closed when a JavaScript client omits the envelope clock policy', () => {
  const signing_input = signingInput(record.withSignature(metadata).toDict()).toString('base64url');
  const envelope = Buffer.from(JSON.stringify({ version: 1, signing_input }));
  expect(() => Reflect.apply(prepareSigningEnvelope, undefined, [envelope, identity])).toThrow(
    'signing envelope requires a clock policy',
  );
});
