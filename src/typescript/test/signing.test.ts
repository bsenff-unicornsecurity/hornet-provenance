/**
 * Tests for the Ed25519 signing module (src/typescript/src/signing.ts).
 *
 * The spec values are read at run time from docs/specs/CPL.md (section 3.8
 * Examples A and B) and docs/specs/PEL.md (sections 4.5, 4.6 and 5.1), the
 * same way test/pel.test.ts does. The RFC 8032 section 7.1 test vectors, the
 * small-order and mixed-order forgery vectors and the S >= L wrap-around
 * vector are embedded below.
 */

import * as fs from 'fs';
import * as path from 'path';
import { createHash, createPublicKey, type KeyObject, verify as cryptoVerify } from 'node:crypto';

import {
  ED25519_L,
  SMALL_ORDER_ENCODINGS,
  InvalidKeyFileError,
  PELError,
  Signer,
  b64urlDecode,
  b64urlEncode,
  derivePublicKey,
  generateKeypair,
  isCanonicalPoint,
  isSmallOrder,
  isValidTimestamp,
  keyIdFor,
  signEd25519,
  signRecord,
  signingInput,
  verifyEd25519,
  verifySignature,
} from '../src/signing';
import { TrustStore, loadKeyFile } from '../src/trust';
import { canonicalize, keyId as pelKeyId } from '../src/pel';

const SPECS_DIR = path.join(__dirname, '..', '..', '..', 'docs', 'specs');

/** Extract the json fenced blocks from the text between two headings. */
function jsonBlocks(text: string, startHeading: string, endHeading: string): string[] {
  const section = text.split(startHeading)[1].split(endHeading)[0];
  const blocks: string[] = [];
  const re = /```json\n([\s\S]*?)```/g;
  for (const m of section.matchAll(re)) {
    blocks.push(m[1]);
  }
  return blocks;
}

const CPL_TEXT = fs.readFileSync(path.join(SPECS_DIR, 'CPL.md'), 'utf8');
const PEL_TEXT = fs.readFileSync(path.join(SPECS_DIR, 'PEL.md'), 'utf8');

const EXAMPLES = jsonBlocks(CPL_TEXT, '### 3.8', '### 3.9').map(
  (x) => JSON.parse(x) as Record<string, unknown>,
);
const A = EXAMPLES[0];
const B = EXAMPLES[1];
const A_SIG = A['integrity'] as Record<string, unknown>;
const A_SIGNATURE = A_SIG['signature'] as Record<string, unknown>;
const A_VALUE = A_SIGNATURE['value'] as string;
const A_KEY_ID = A_SIGNATURE['key_id'] as string;
const A_TS = A_SIGNATURE['signed_at'] as string;
const B_TS = (B['integrity'] as Record<string, unknown>)['signature'] as Record<string, unknown>;
const B_TS_AT = B_TS['signed_at'] as string;

// The example key file of PEL 5.1 (the RFC 8032 TEST 1 key).
const KEY_FILE_TEXT = jsonBlocks(PEL_TEXT, '### 5.1', '### 5.2')[0];
const KEY_ENTRY = JSON.parse(KEY_FILE_TEXT)[0] as Record<string, unknown>;
const STORE = loadKeyFile(KEY_FILE_TEXT);

// RFC 8032 TEST 1 seed (section 7.1), unpadded base64url.
const SEED = Buffer.from(
  '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
  'hex',
).toString('base64url');

const b64 = (b: Buffer | Uint8Array): string => Buffer.from(b).toString('base64url');
const hex = (h: string): Buffer => Buffer.from(h, 'hex');
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
const SP = '/integrity/signature';
const SI = 'signature_invalid';

/** The unsigned form of Example A (signature dropped, nothing else). */
function unsignedA(): Record<string, unknown> {
  const u = clone(A);
  delete (u['integrity'] as Record<string, unknown>)['signature'];
  return u;
}

/** Example A with its signature members replaced by `kv`. */
function withSignature(kv: Record<string, unknown>): Record<string, unknown> {
  const r = clone(A);
  Object.assign(r['integrity'] as Record<string, unknown>, {
    signature: Object.assign(clone(A_SIGNATURE), kv),
  });
  return r;
}

function expectInvalidKeyFile(fn: () => unknown): void {
  try {
    fn();
  } catch (err) {
    if (
      err instanceof InvalidKeyFileError &&
      err instanceof PELError &&
      err.code === 'invalid_key_file'
    ) {
      return;
    }
    throw new Error(`expected InvalidKeyFileError, got ${err}`);
  }
  throw new Error('expected InvalidKeyFileError, nothing was thrown');
}

/** Little-endian integer of `b` (as BigInt). */
function toLE(b: Uint8Array): bigint {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) {
    n = n * 256n + BigInt(b[i]);
  }
  return n;
}

/** 32-byte little-endian encoding of `n`. */
function toLE32(n: bigint): Buffer {
  const o = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    o[i] = Number(n % 256n);
    n = n / 256n;
  }
  return o;
}

function spki(pk: Buffer): KeyObject {
  return createPublicKey({
    key: Buffer.concat([hex('302a300506032b6570032100'), pk]),
    format: 'der',
    type: 'spki',
  });
}

// The RFC 8032 section 7.1 test vectors: [seed, public key, message, sig].
const RFC8032: [string, string, string, string][] = [
  [
    '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
    'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
    '',
    'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
  ],
  [
    '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
    '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
    '72',
    '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00',
  ],
  [
    'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
    'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
    'af82',
    '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a',
  ],
];

// The small-order (order-8) point of PEL 4.6 used by the forgeries.
const Q8 = hex('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05');

// The mixed-order public key of the brief (canonical, not small-order):
// the vector below signs Example A with R = the order-8 point, and raw
// node:crypto accepts it.
const MIXED_KEY = hex('3e5106c5c3d133e32f6ec8667de152a5ec4b45ca12067491ada76ddc2534dda8');
const MIXED_VALUE =
  'JuiVj8KyJ7BFw_SJ8u-Y8NXfrAXTxjM5sTgCiG1T_AXSZS-bvaBK-YBjHDL8FyuPr9qZNIJAQ0uF5vxkoO17Aw';

describe('CPL 3.8 Examples A and B (signed with the RFC 8032 TEST 1 seed)', () => {
  it('signRecord reproduces Example A byte-exactly and does not mutate the argument', () => {
    const u = unsignedA();
    const before = JSON.stringify(u);
    const signed = signRecord(u, SEED, 'example-signer', A_TS);
    expect(JSON.stringify(signed)).toBe(JSON.stringify(A));
    expect(canonicalize(signed).equals(canonicalize(A))).toBe(true);
    expect(JSON.stringify(u)).toBe(before);
  });

  it('signRecord reproduces Example B byte-exactly', () => {
    const u = clone(B);
    delete (u['integrity'] as Record<string, unknown>)['signature'];
    expect(JSON.stringify(signRecord(u, SEED, 'example-signer', B_TS_AT))).toBe(JSON.stringify(B));
  });

  it('drops any existing signature and stale record_hash before re-signing', () => {
    const w = clone(unsignedA());
    (w['integrity'] as Record<string, unknown>)['record_hash'] = 'sha256:' + '0'.repeat(64);
    expect(JSON.stringify(signRecord(w, SEED, 'example-signer', A_TS))).toBe(JSON.stringify(A));
    const t = withSignature({ timestamp_token: 'A'.repeat(64) });
    expect(JSON.stringify(signRecord(t, SEED, 'example-signer', A_TS))).toBe(JSON.stringify(A));
  });

  it('rejects a bad signed_at and an empty signer_id with RangeError', () => {
    const u = unsignedA();
    expect(() => signRecord(u, SEED, 'x', '2026-01-19T10:30:00Z')).toThrow(RangeError);
    expect(() => signRecord(u, SEED, '')).toThrow(RangeError);
  });
});

describe('Signer', () => {
  it('exposes keyId, publicKeyB64url and signerId for the TEST 1 seed', () => {
    const s = new Signer(SEED, 'example-signer');
    expect(s.keyId).toBe(KEY_ENTRY['key_id']);
    expect(s.publicKeyB64url).toBe(KEY_ENTRY['public_key']);
    expect(s.signerId).toBe('example-signer');
  });

  it('signatureFor and signRecord reproduce Example A', () => {
    const s = new Signer(SEED, 'example-signer');
    const u = unsignedA();
    expect(JSON.stringify(s.signatureFor(u, A_TS))).toBe(JSON.stringify(A_SIGNATURE));
    expect(JSON.stringify(s.signRecord(u, A_TS))).toBe(JSON.stringify(A));
  });

  it('signatureFor enforces its preconditions with RangeError', () => {
    const s = new Signer(SEED, 'example-signer');
    const w = clone(unsignedA());
    (w['integrity'] as Record<string, unknown>)['record_hash'] = 'sha256:' + '0'.repeat(64);
    expect(() => s.signatureFor(w, A_TS)).toThrow(RangeError);
    expect(() => s.signatureFor(clone(A), A_TS)).toThrow(RangeError);
  });
});

describe('verifySignature on the examples', () => {
  it('returns the PEL 5.3 result, frozen, with the seven members in order', () => {
    const members = ['valid', 'error_code', 'error_path', 'record_hash', 'signed', 'key_id'];
    for (const r of [A, B]) {
      const v = verifySignature(r, STORE);
      expect(Object.isFrozen(v)).toBe(true);
      const d = v.toDict();
      expect(JSON.stringify(Object.keys(d))).toBe(JSON.stringify([...members, 'warnings']));
      expect(d).toEqual({
        valid: true,
        error_code: null,
        error_path: null,
        record_hash: (r['integrity'] as Record<string, unknown>)['record_hash'],
        signed: true,
        key_id: KEY_ENTRY['key_id'],
        warnings: [],
      });
    }
  });

  it('keyIdFor and derivePublicKey agree with the key file', () => {
    expect(keyIdFor(KEY_ENTRY['public_key'] as string)).toBe(KEY_ENTRY['key_id']);
    expect(KEY_ENTRY['key_id']).toBe('ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk');
    expect(derivePublicKey(SEED)).toBe(KEY_ENTRY['public_key']);
  });

  it('generateKeypair yields a 32-byte seed whose public key derives back', () => {
    const gk = generateKeypair();
    expect(b64urlDecode(gk.privateKey, 32).length).toBe(32);
    expect(derivePublicKey(gk.privateKey)).toBe(gk.publicKey);
  });
});

describe('verifySignature never throws and reports the PEL 5.4 codes', () => {
  const v3 = (r: unknown, store: TrustStore | null): [boolean, string | null, string | null] => {
    const d = verifySignature(r, store).toDict() as Record<string, unknown>;
    return [
      d['valid'] as boolean,
      d['error_code'] as string | null,
      d['error_path'] as string | null,
    ];
  };

  it('reports the structural failure codes and paths', () => {
    expect([
      v3('x', STORE),
      v3({}, STORE),
      v3(Object.assign(clone(A), { integrity: null }), STORE),
      v3(
        Object.assign(clone(A), {
          integrity: Object.assign(clone(A_SIG), { signature: 'x' }),
        }),
        STORE,
      ),
      v3(A, null),
      v3(withSignature({ value: A_VALUE + '=' }), null),
    ]).toEqual([
      [false, 'invalid_field', ''],
      [false, 'missing_field', '/integrity'],
      [false, 'invalid_field', '/integrity'],
      [false, 'invalid_field', SP],
      [false, 'unknown_key', `${SP}/key_id`],
      [false, 'malformed_signature', `${SP}/value`],
    ]);
  });

  it('keeps the signed record_hash and the string key_id on failure', () => {
    const v = verifySignature(A, null);
    expect(v.keyId).toBe(A_KEY_ID);
    expect(v.recordHash).toBe(A_SIG['record_hash']);
    expect(verifySignature(withSignature({ key_id: 5 }), STORE).keyId).toBeNull();
  });

  it('fails a record deeper than PEL 2.2 with signature_invalid and a null record_hash', () => {
    let deep: unknown = [];
    for (let i = 0; i < 5000; i++) {
      deep = [deep];
    }
    const r = Object.assign(clone(A), { extensions: { 'x-test-d': deep } });
    const v = verifySignature(r, STORE);
    expect(v.valid).toBe(false);
    expect(v.errorCode).toBe(SI);
    expect(v.recordHash).toBeNull();
  });

  it('never throws on malformed input', () => {
    for (const r of [
      null,
      undefined,
      5,
      [],
      { integrity: [] },
      { integrity: { signature: [] } },
      {
        integrity: {
          signature: { algorithm: 'ed25519', value: A_VALUE, key_id: A_KEY_ID },
        },
      },
    ]) {
      expect(verifySignature(r, STORE).valid).toBe(false);
    }
  });

  it('the signing input excludes value and timestamp_token', () => {
    expect(signingInput(withSignature({ timestamp_token: 'Q'.repeat(64) }))).toEqual(
      signingInput(A),
    );
    expect(signingInput(withSignature({ value: 'z' }))).toEqual(signingInput(A));
  });

  it('the PEL 4.5 worked example M matches the signing input of Example A', () => {
    const section = PEL_TEXT.split('### 4.5')[1].split('### 4.6')[0];
    const m = section.match(/```\n([\s\S]*?)\n```/);
    if (m === null) {
      throw new Error('no worked example M block found in PEL 4.5');
    }
    expect(signingInput(A).toString('utf8')).toBe(m[1]);
    expect(section).toContain(A_VALUE);
  });
});

describe('RFC 8032 section 7.1 test vectors', () => {
  it.each(RFC8032.map(([seed, pk, msg, sig]) => [seed, pk, msg, sig] as const))(
    'derives the public key and signs/verifies vector with seed %s',
    (seed, pk, msg, sig) => {
      const pkB = hex(pk);
      const msgB = hex(msg);
      const sigB = hex(sig);
      const seedB64 = b64(hex(seed));
      expect(derivePublicKey(seedB64)).toBe(b64(pkB));
      expect(signEd25519(seedB64, msgB)).toEqual(sigB);
      expect(keyIdFor(b64(pkB))).toBe(pelKeyId(pkB));
      expect(verifyEd25519(pkB, sigB, msgB)).toBe(true);
      expect(verifyEd25519(pkB, sigB, Buffer.concat([msgB, Buffer.alloc(1)]))).toBe(false);
      const tampered = Buffer.from(sigB);
      tampered[5] ^= 1;
      expect(verifyEd25519(pkB, tampered, msgB)).toBe(false);
      expect(b64urlEncode(sigB)).toBe(b64(sigB));
    },
  );

  it('PEL 4.4 shows the TEST 1 signature as the value', () => {
    const section = PEL_TEXT.split('### 4.4')[1].split('### 4.5')[0];
    expect(section).toContain(b64(hex(RFC8032[0][3])));
  });
});

describe('b64urlDecode strictness (PEL 4.4)', () => {
  it('rejects every strict-decoding failure with RangeError', () => {
    const v0 = b64(hex(RFC8032[0][3]));
    const AL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const bad = [
      v0 + '=',
      v0.slice(0, -1),
      v0 + 'A',
      v0.slice(0, -1) + AL[AL.indexOf(v0.slice(-1)) | 1],
      '+' + v0.slice(1),
      v0.slice(0, 40) + String.fromCharCode(10) + v0.slice(41),
      ' ' + v0.slice(1),
      v0.slice(0, 85) + '/',
    ];
    for (const x of bad) {
      expect(() => b64urlDecode(x, 64)).toThrow(RangeError);
    }
    expect(() => b64urlDecode(Buffer.from(v0) as unknown as string, 64)).toThrow(TypeError);
  });
});

describe('PEL 4.6 point and small-order checks', () => {
  it('the group order L is the PEL 4.6 constant', () => {
    expect(ED25519_L).toBe(2n ** 252n + 27742317777372353535851937790883648493n);
  });

  it('SMALL_ORDER_ENCODINGS is the 7-row PEL 4.6 table, in order', () => {
    const section = PEL_TEXT.split('### 4.6')[1].split('### 5.')[0];
    const rows = [...section.matchAll(/^\| `([0-9a-f]{64})` \| ([1248]) \| (yes|no)/gm)];
    expect(rows.length).toBe(7);
    expect(SMALL_ORDER_ENCODINGS.map((b) => Buffer.from(b).toString('hex'))).toEqual(
      rows.map((x) => x[1]),
    );
    // The sign-bit-set form of the order-1 `01...` entry is not canonical.
    expect(isCanonicalPoint(hex('01' + '00'.repeat(30) + '80'))).toBe(false);
    for (const row of rows) {
      const x = hex(row[1]);
      const y = Buffer.from(x);
      y[31] |= 128;
      expect(isSmallOrder(x)).toBe(true);
      expect(isSmallOrder(y)).toBe(true);
      expect(isCanonicalPoint(x)).toBe(row[3] === 'yes');
      for (const k of [x, y]) {
        expect(() =>
          loadKeyFile(
            JSON.stringify([{ key_id: pelKeyId(k), algorithm: 'ed25519', public_key: b64(k) }]),
          ),
        ).toThrow(InvalidKeyFileError);
        expect(
          verifyEd25519(
            hex(RFC8032[0][1]),
            Buffer.concat([k, hex(RFC8032[0][3]).subarray(32)]),
            Buffer.alloc(0),
          ),
        ).toBe(false);
        expect(verifyEd25519(k, hex(RFC8032[0][3]), Buffer.alloc(0))).toBe(false);
      }
    }
  });

  it('raw node:crypto accepts the small-order forgery; verifyEd25519 rejects it', () => {
    // Find the first 'forge-N' message whose k = SHA-512(R || A || M) mod L
    // is 7 mod 8 (R = A = the order-8 point, S = 0).
    let m: Buffer | null = null;
    for (let i = 0; i < 100000 && m === null; i++) {
      const x = Buffer.from(`forge-${i}`);
      const k =
        toLE(
          createHash('sha512')
            .update(Buffer.concat([Q8, Q8, x]))
            .digest(),
        ) % ED25519_L;
      if (k % 8n === 7n) {
        m = x;
      }
    }
    expect(m).not.toBeNull();
    const message = m as Buffer;
    const forgery = Buffer.concat([Q8, Buffer.alloc(32)]);
    expect(cryptoVerify(null, message, spki(Q8), forgery)).toBe(true);
    expect(verifyEd25519(Q8, forgery, message)).toBe(false);
    expectInvalidKeyFile(() =>
      loadKeyFile(
        JSON.stringify([{ key_id: pelKeyId(Q8), algorithm: 'ed25519', public_key: b64(Q8) }]),
      ),
    );
    expect(() => new TrustStore().add({ keyId: pelKeyId(Q8), publicKey: b64(Q8) })).toThrow(
      RangeError,
    );
  });

  it('raw node:crypto accepts the mixed-order vector; verifySignature rejects it', () => {
    expect(isCanonicalPoint(MIXED_KEY)).toBe(true);
    expect(isSmallOrder(MIXED_KEY)).toBe(false);
    const r = clone(A);
    (r['integrity'] as Record<string, unknown>)['signature'] = {
      algorithm: 'ed25519',
      key_id: pelKeyId(MIXED_KEY),
      signer_id: 'mixed-10',
      signed_at: A_TS,
      value: MIXED_VALUE,
    };
    const xs = b64urlDecode(MIXED_VALUE, 64);
    expect(xs.subarray(0, 32)).toEqual(Q8);
    expect(cryptoVerify(null, signingInput(r), spki(MIXED_KEY), xs)).toBe(true);
    expect(verifyEd25519(MIXED_KEY, xs, signingInput(r))).toBe(false);
    const d = verifySignature(
      r,
      loadKeyFile(
        JSON.stringify([
          {
            key_id: pelKeyId(MIXED_KEY),
            algorithm: 'ed25519',
            public_key: b64(MIXED_KEY),
          },
        ]),
      ),
    ).toDict();
    expect(d['error_code']).toBe(SI);
    expect(d['valid']).toBe(false);
  });

  it('S >= L (the S + L wrap-around) is rejected', () => {
    const pk1 = hex(RFC8032[0][1]);
    const s0 = b64urlDecode(A_VALUE, 64);
    const m0 = signingInput(A);
    const hi = Buffer.concat([s0.subarray(0, 32), toLE32(toLE(s0.subarray(32)) + ED25519_L)]);
    expect(verifyEd25519(pk1, hi, m0)).toBe(false);
    const d = verifySignature(withSignature({ value: b64(hi) }), STORE).toDict();
    expect(d['error_code']).toBe(SI);
  });

  it('non-canonical R and non-canonical keys are rejected', () => {
    const pk1 = hex(RFC8032[0][1]);
    const s0 = b64urlDecode(A_VALUE, 64);
    const m0 = signingInput(A);
    // 32 bytes: 0xf0, then 30 bytes of 0xff, then 0x7f (y is above the field).
    const nc = Buffer.concat([Buffer.from([0xf0]), Buffer.alloc(30, 0xff), Buffer.from([0x7f])]);
    const z2 = Buffer.concat([Buffer.from([2]), Buffer.alloc(31)]);
    expect(isCanonicalPoint(nc)).toBe(false);
    expect(isSmallOrder(nc)).toBe(false);
    expect(isCanonicalPoint(z2)).toBe(false);
    expectInvalidKeyFile(() =>
      loadKeyFile(
        JSON.stringify([{ key_id: pelKeyId(nc), algorithm: 'ed25519', public_key: b64(nc) }]),
      ),
    );
    expectInvalidKeyFile(() =>
      loadKeyFile(
        JSON.stringify([{ key_id: pelKeyId(z2), algorithm: 'ed25519', public_key: b64(z2) }]),
      ),
    );
    expect(verifyEd25519(pk1, Buffer.concat([nc, s0.subarray(32)]), m0)).toBe(false);
    const d = verifySignature(
      withSignature({ value: b64(Buffer.concat([nc, s0.subarray(32)])) }),
      STORE,
    ).toDict();
    expect(d['error_code']).toBe(SI);
  });

  it('verifyEd25519 never throws on malformed input', () => {
    const pk1 = hex(RFC8032[0][1]);
    const s0 = b64urlDecode(A_VALUE, 64);
    const m0 = signingInput(A);
    const forgery = Buffer.concat([Q8, Buffer.alloc(32)]);
    for (const args of [
      ['x', forgery, m0],
      [pk1, 'x', m0],
      [pk1, s0, 'x'],
      [pk1, s0.subarray(1), m0],
      [pk1.subarray(1), s0, m0],
    ] as [unknown, unknown, unknown][]) {
      expect(
        verifyEd25519(args[0] as Uint8Array, args[1] as Uint8Array, args[2] as Uint8Array),
      ).toBe(false);
    }
  });
});

describe('TrustStore basics', () => {
  it('loadKeyFile("[]") trusts nothing; get returns the entry shape', () => {
    expect(loadKeyFile('[]').size).toBe(0);
    const entry = STORE.get(A_KEY_ID);
    expect(entry?.publicKey).toBe(KEY_ENTRY['public_key']);
    expect(entry?.signerId).toBe('example-signer');
    expect(STORE.get('ed25519:none')).toBeUndefined();
  });
});

describe('isValidTimestamp (CPL 3.1)', () => {
  it('accepts the example timestamps and rejects shape or calendar failures', () => {
    expect(isValidTimestamp(A_TS)).toBe(true);
    expect(isValidTimestamp(B_TS_AT)).toBe(true);
    for (const bad of [
      '2026-01-19T10:30:00Z',
      '2026-01-19T10:30:00.12Z',
      '2026-01-19T10:30:00.1234Z',
      '2026-02-30T00:00:00.000Z',
      '2026-13-01T00:00:00.000Z',
      '2026-01-00T00:00:00.000Z',
      '2026-01-19T24:00:00.000Z',
      '2026-01-19T10:60:00.000Z',
      '2026-01-19T10:30:60.000Z',
      '0000-01-01T00:00:00.000Z',
      '2026-01-19T10:30:00.000+00:00',
      '2026-01-19t10:30:00.000Z',
      '',
      null,
      5,
    ]) {
      expect(isValidTimestamp(bad)).toBe(false);
    }
    // Leap years.
    expect(isValidTimestamp('2024-02-29T00:00:00.000Z')).toBe(true);
    expect(isValidTimestamp('2026-02-29T00:00:00.000Z')).toBe(false);
    expect(isValidTimestamp('1900-02-29T00:00:00.000Z')).toBe(false);
    expect(isValidTimestamp('2000-02-29T00:00:00.000Z')).toBe(true);
  });
});
