/**
 * Tests for the internal fast paths (src/jcs.ts, src/canonical.ts and the
 * signing caches): each must give exactly what the reference code path
 * gives, and fall back to it (same result or same error) otherwise.
 */

import { CanonicalRecord, PREPARED, preparedFor } from '../src/canonical';
import { CPLEmitter } from '../src/emitter';
import { hasLoneSurrogate, serializeFast } from '../src/jcs';
import { canonicalize, recordHash } from '../src/pel';
import {
  isCanonicalPoint,
  signEd25519,
  signingInput,
  signRecord,
  Signer,
  verifyEd25519,
  verifySignature,
  SMALL_ORDER_ENCODINGS,
} from '../src/signing';
import { TrustStore } from '../src/trust';
import { validateRecord } from '../src/validator';

const SEED = Buffer.alloc(32, 7).toString('base64url');
const SIGNED_AT = '2026-01-02T03:04:05.678Z';

/** A signed record as a plain object. */
function signedRecord(extra: Record<string, unknown> = {}): Record<string, unknown> {
  const signer = new Signer(SEED, 'test-signer');
  const record = new CPLEmitter().emit({
    producerType: 'local_llm',
    producerId: 'model',
    operation: 'generate',
    content: 'hello \u00e9 \ud83d\ude00',
    parameters: { temperature: 0.5, stop_sequences: ['\n', '"'] },
    description: 'tab\there \u2028',
    modelsUsed: ['m'],
    extensions: { 'x-acme-note': { '\u00e9': 1, e: 2, E: [0, -0, 1e21, 1e-7] } },
    recordId: 'cpl:12345678-1234-4123-8123-123456789abc',
    timestampUtc: '2026-01-02T03:04:05.000Z',
    signer: { signatureFor: (r) => signer.signatureFor(r, SIGNED_AT) },
  });
  return { ...record.toDict(), ...extra };
}

/** The reference Ed25519 point check (RFC 8032 section 5.1.3 decoding). */
function referenceIsCanonicalPoint(encoding: Uint8Array): boolean {
  const p = 2n ** 255n - 19n;
  const pow = (b: bigint, e: bigint): bigint => {
    let r = 1n;
    b %= p;
    while (e > 0n) {
      if (e & 1n) r = (r * b) % p;
      b = (b * b) % p;
      e >>= 1n;
    }
    return r;
  };
  const d = (((-121665n * pow(121666n, p - 2n)) % p) + p) % p;
  const sqrtM1 = pow(2n, (p - 1n) / 4n);
  const bytes = Buffer.from(encoding);
  const sign = bytes[31] >> 7;
  bytes[31] &= 0x7f;
  const y = BigInt('0x' + Buffer.from(bytes).reverse().toString('hex'));
  if (y >= p) return false;
  const y2 = (y * y) % p;
  const x2 = (((y2 - 1n + p) % p) * pow((d * y2 + 1n) % p, p - 2n)) % p;
  if (x2 === 0n) return sign === 0;
  let x = pow(x2, (p + 3n) / 8n);
  if ((x * x) % p === x2) return true;
  x = (x * sqrtM1) % p;
  return (x * x) % p === x2;
}

/** Deterministic pseudo-random bytes. */
function bytesFrom(seed: number, n: number): Buffer {
  const out = Buffer.alloc(n);
  let s = seed >>> 0;
  for (let i = 0; i < n; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    out[i] = s >>> 24;
  }
  return out;
}

describe('jcs fast serializer', () => {
  it('matches canonicalize and JSON escaping', () => {
    const value = {
      b: [1, 2.5, -0, 1e21, 1e-7, true, false, null, 3n],
      a: { '\ud83d\ude00': 'x', '\uffff': 'y', '': '\u0000\u001f"\\\u007f\u2028' },
      A: [],
      c: {},
    };
    const text = serializeFast(value, 1);
    expect(text).toBe(canonicalize(value).toString('utf8'));
    expect(text).toBe(
      '{"A":[],"a":{"":"\\u0000\\u001f\\"\\\\\u007f\u2028","\ud83d\ude00":"x","\uffff":"y"},' +
        '"b":[1,2.5,0,1e+21,1e-7,true,false,null,3],"c":{}}',
    );
  });

  it('returns null for every value canonicalize rejects', () => {
    let deep: unknown = 0;
    for (let i = 0; i < 257; i++) deep = [deep];
    const cycle: unknown[] = [];
    cycle.push(cycle);
    const rejected: unknown[] = [
      undefined,
      NaN,
      Infinity,
      2n ** 53n,
      -(2n ** 53n),
      '\ud800',
      'a\udc00',
      { '\ud800': 1 },
      [1, , 2],
      new Date(0),
      Symbol('s'),
      () => 1,
      deep,
      cycle,
    ];
    for (const value of rejected) {
      expect(serializeFast(value, 1)).toBeNull();
      expect(() => canonicalize(value)).toThrow();
    }
    let ok: unknown = 0;
    for (let i = 0; i < 256; i++) ok = [ok];
    expect(serializeFast(ok, 1)).toBe(canonicalize(ok).toString('utf8'));
    const nullProto = Object.create(null) as Record<string, unknown>;
    nullProto.b = 1;
    nullProto.a = 2;
    expect(serializeFast(nullProto, 1)).toBe('{"a":2,"b":1}');
  });

  it('detects lone surrogates', () => {
    expect(hasLoneSurrogate('plain')).toBe(false);
    expect(hasLoneSurrogate('\ud83d\ude00')).toBe(false);
    expect(hasLoneSurrogate('\ud83d')).toBe(true);
    expect(hasLoneSurrogate('\ude00')).toBe(true);
    expect(hasLoneSurrogate('\ud83d\ud83d\ude00')).toBe(true);
    expect(hasLoneSurrogate('\ud83d\ude00\ude00')).toBe(true);
  });
});

describe('CanonicalRecord', () => {
  it('gives the canonical bytes, the record hash and the signing input', () => {
    const record = signedRecord();
    const canonical = CanonicalRecord.create(record) as CanonicalRecord;
    expect(canonical).not.toBeNull();
    expect(canonical.text()).toBe(canonicalize(record).toString('utf8'));
    expect(canonical.size).toBe(canonicalize(record).length);
    expect(canonical.recordHash()).toBe(recordHash(record));
    expect(canonical.recordHash()).toBe(recordHash(record)); // cached
    const integrity = { ...(record.integrity as Record<string, unknown>), extra: [1, 'x'] };
    expect(canonical.replacing('integrity', integrity)).toEqual(
      canonicalize({ ...record, integrity }),
    );
  });

  it('computes the record hash of a record without integrity', () => {
    const record: Record<string, unknown> = { a: 1, b: 'x' };
    expect(CanonicalRecord.create(record)?.recordHash()).toBe(recordHash(record));
  });

  it('declines where the reference path must decide', () => {
    expect(CanonicalRecord.create([])).toBeNull();
    expect(CanonicalRecord.create({ a: NaN })).toBeNull();
    const record = signedRecord();
    const canonical = CanonicalRecord.create(record) as CanonicalRecord;
    expect(canonical.replacing('missing', 1)).toBeNull();
    expect(canonical.replacing('integrity', { x: undefined })).toBeNull();
    // integrity that is not an object: the reference path throws
    const bad = CanonicalRecord.create({ integrity: 5 }) as CanonicalRecord;
    expect(bad.recordHash()).toBeNull();
    expect(() => recordHash({ integrity: 5 })).toThrow(TypeError);
    // integrity members that cannot be serialized
    const surrogate = CanonicalRecord.create({ integrity: { '\ud800': 1 } });
    expect(surrogate).toBeNull();
  });

  it('is handed over only explicitly, for the same object', () => {
    const record = signedRecord();
    const canonical = CanonicalRecord.create(record);
    expect(preparedFor(record, { [PREPARED]: canonical })).toBe(canonical);
    expect(preparedFor({ ...record }, { [PREPARED]: canonical })).toBeNull();
    expect(preparedFor(record, {})).toBeNull();
    expect(preparedFor(record, null)).toBeNull();
    expect(preparedFor(record, { [PREPARED]: { record } })).toBeNull();
  });

  it('gives the same verification results with and without it', () => {
    const signer = new Signer(SEED, 'test-signer');
    const store = new TrustStore();
    store.add({ keyId: signer.keyId, publicKey: signer.publicKeyB64url });
    const record = signedRecord();
    const tampered = signedRecord({ description: 'x' });
    for (const value of [record, tampered]) {
      const prepared = { requireSignature: false, [PREPARED]: CanonicalRecord.create(value) };
      const plain = verifySignature(value, store).toDict();
      expect(verifySignature(value, store, prepared).toDict()).toEqual(plain);
      expect(validateRecord(value, store, prepared).toDict()).toEqual(
        validateRecord(value, store).toDict(),
      );
    }
    expect(verifySignature(record, store).valid).toBe(true);
  });

  it('is not affected by a resolver that mutates the record, and keeps no state', () => {
    // The result is computed from the record as it was when verification
    // started: everything it depends on is read before the key lookup.
    const signer = new Signer(SEED, 'test-signer');
    const trusted = { resolve: (): string => signer.publicKeyB64url };
    const expected = {
      verify: verifySignature(signedRecord(), trusted).toDict(),
      validate: validateRecord(signedRecord(), trusted).toDict(),
    };
    expect([expected.verify.valid, expected.validate.valid]).toEqual([true, true]);
    const mutations: ((r: Record<string, unknown>) => void)[] = [
      (r) => {
        (r.transformation as Record<string, unknown>).description = 'changed';
      },
      (r) => {
        const signature = (r.integrity as Record<string, Record<string, unknown>>).signature;
        signature.signer_id = 'someone-else';
        signature.signed_at = 'not a timestamp';
        signature.value = 'x';
      },
      (r) => {
        r.integrity = 5;
        r.extra = 'x';
      },
      (r) => {
        for (const key of Object.keys(r)) {
          delete r[key];
        }
      },
    ];
    const verify = (record: unknown, trust: unknown, options: object = {}): unknown =>
      verifySignature(record, trust as typeof trusted, options).toDict();
    const validate = (record: unknown, trust: unknown, options: object = {}): unknown =>
      validateRecord(record, trust, options).toDict();
    for (const mutate of mutations) {
      for (const prepare of [false, true]) {
        for (const [fn, want] of [
          [verify, expected.verify],
          [validate, expected.validate],
        ] as const) {
          const record = signedRecord();
          let calls = 0;
          const resolver = {
            resolve: (): string => {
              calls += 1;
              mutate(record);
              return signer.publicKeyB64url;
            },
          };
          const options = prepare ? { [PREPARED]: CanonicalRecord.create(record) } : {};
          expect(fn(record, resolver, options)).toEqual(want);
          expect(calls).toBe(1);
          // The next call sees the mutated record, with nothing carried over.
          const after = fn(record, trusted) as { valid: boolean };
          expect(after).toEqual(fn(JSON.parse(JSON.stringify(record)), trusted));
          expect(after.valid).toBe(false);
        }
      }
    }
  });
});

describe('signing fast paths', () => {
  it('Signer signs exactly like signRecord and signEd25519', () => {
    const signer = new Signer(SEED, 'test-signer');
    const record = signedRecord();
    const viaSigner = signer.signRecord(record, SIGNED_AT);
    const viaFunction = signRecord(record, SEED, 'test-signer', SIGNED_AT);
    expect(viaSigner).toEqual(viaFunction);
    const integrity = viaSigner.integrity as Record<string, any>;
    const message = signingInput(viaSigner);
    expect(integrity.signature.value).toBe(signEd25519(SEED, message).toString('base64url'));
  });

  it('isCanonicalPoint agrees with the RFC 8032 decoding', () => {
    const p = 2n ** 255n - 19n;
    const encode = (y: bigint, sign: number): Buffer => {
      const out = Buffer.from(y.toString(16).padStart(64, '0'), 'hex').reverse();
      out[31] |= sign << 7;
      return out;
    };
    const cases: Buffer[] = [];
    for (const y of [0n, 1n, 2n, 3n, p - 2n, p - 1n, p, p + 1n, 2n ** 255n - 1n]) {
      cases.push(encode(y, 0), encode(y, 1));
    }
    for (const entry of SMALL_ORDER_ENCODINGS) {
      cases.push(
        Buffer.from(entry),
        encode(BigInt('0x' + Buffer.from(entry).reverse().toString('hex')), 1),
      );
    }
    for (let i = 0; i < 400; i++) {
      cases.push(bytesFrom(i + 1, 32));
    }
    let valid = 0;
    for (const encoding of cases) {
      const expected = referenceIsCanonicalPoint(encoding);
      expect(isCanonicalPoint(encoding)).toBe(expected);
      valid += expected ? 1 : 0;
    }
    expect(valid).toBeGreaterThan(100);
    expect(valid).toBeLessThan(cases.length - 100);
  });

  it('verifyEd25519 is unchanged by its public key cache', () => {
    const signer = new Signer(SEED, 'test-signer');
    const publicKey = Buffer.from(signer.publicKeyB64url, 'base64url');
    const message = Buffer.from('message');
    const signature = signEd25519(SEED, message);
    // Fill the cache past its size with other (mostly invalid) keys.
    for (let i = 0; i < 1100; i++) {
      expect(verifyEd25519(bytesFrom(i + 1000, 32), signature, message)).toBe(false);
    }
    for (let round = 0; round < 3; round++) {
      expect(verifyEd25519(publicKey, signature, message)).toBe(true);
      expect(verifyEd25519(publicKey, signature, Buffer.from('other'))).toBe(false);
      // a view into a larger buffer works as its 32 bytes
      const view = new Uint8Array(Buffer.concat([Buffer.alloc(5), publicKey])).subarray(5);
      expect(verifyEd25519(view, signature, message)).toBe(true);
    }
    for (const entry of SMALL_ORDER_ENCODINGS) {
      expect(verifyEd25519(entry, signature, message)).toBe(false);
    }
  });
});
