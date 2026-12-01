/**
 * Tests for the pinned-key trust module (src/typescript/src/trust.ts).
 *
 * The example key file of PEL 5.1 (the RFC 8032 TEST 1 key) is read at run
 * time from docs/specs/PEL.md, the same way test/pel.test.ts reads its spec
 * values. Non-ASCII test data (the byte order mark, lone surrogates) is
 * built with String.fromCharCode.
 */

import * as fs from 'fs';
import * as path from 'path';

import { keyId as pelKeyId } from '../src/pel';
import { InvalidKeyFileError, b64urlEncode, signRecord, verifySignature } from '../src/signing';
import { KeyResolver, PinnedKey, TrustStore, loadKeyFile } from '../src/trust';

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

const KEY_FILE_TEXT = jsonBlocks(
  fs.readFileSync(path.join(SPECS_DIR, 'PEL.md'), 'utf8'),
  '### 5.1',
  '### 5.2',
)[0];
const KEY_ENTRY = JSON.parse(KEY_FILE_TEXT)[0] as Record<string, unknown>;

// The RFC 8032 TEST 1 seed and public key (PEL 5.1 key file).
const PK1 = Buffer.from('11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo', 'base64url');
// The RFC 8032 TEST 2 public key (a second, distinct valid key).
const PK2 = Buffer.from('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c', 'hex');
// The order-8 point of PEL 4.6 (small-order).
const Q8 = Buffer.from('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', 'hex');
// A non-canonical 32-byte string (y = p + ...; does not decode).
const NC = Buffer.from('f0ffffffffffffffffffffffffffffffffffffffffffffffffffff7f', 'hex');

const b64 = (b: Buffer): string => b64urlEncode(b);

/** A valid key file entry for `pk`, with optional extra members. */
function entry(pk: Buffer = PK1, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    key_id: pelKeyId(pk),
    algorithm: 'ed25519',
    public_key: b64(pk),
    ...extra,
  };
}

/** Expect `fn` to throw exactly an InvalidKeyFileError (code invalid_key_file). */
function expectInvalidKeyFile(fn: () => unknown): void {
  try {
    fn();
  } catch (err) {
    if (err instanceof InvalidKeyFileError && err.code === 'invalid_key_file') {
      return;
    }
    throw new Error(`expected InvalidKeyFileError, got ${err}`);
  }
  throw new Error('expected InvalidKeyFileError, nothing was thrown');
}

describe('loadKeyFile: accepted key files', () => {
  it('loads the PEL 5.1 example key file (the RFC 8032 TEST 1 key)', () => {
    const store = loadKeyFile(KEY_FILE_TEXT);
    expect(store.size).toBe(1);
    expect(store.has(KEY_ENTRY['key_id'] as string)).toBe(true);
    const pinned = store.get(KEY_ENTRY['key_id'] as string);
    expect(pinned?.publicKey).toBe(KEY_ENTRY['public_key']);
    expect(pinned?.signerId).toBe(KEY_ENTRY['signer_id']);
    expect(pinned?.notBefore).toBeUndefined();
    expect(pinned?.notAfter).toBeUndefined();
  });

  it('accepts an empty array and whitespace around the document', () => {
    expect(loadKeyFile('[]').size).toBe(0);
    expect(loadKeyFile('  \n\t[]  \n').size).toBe(0);
  });

  it('accepts the file as bytes and as text', () => {
    const text = JSON.stringify([entry()]);
    expect(loadKeyFile(new TextEncoder().encode(text)).size).toBe(1);
    expect(loadKeyFile(text).size).toBe(1);
  });

  it('accepts all optional members, and an entry without signer_id (not pinned)', () => {
    const text = JSON.stringify([
      entry(PK1, {
        signer_id: 's-1',
        not_before: '2026-01-01T00:00:00.000Z',
        not_after: '2026-12-31T23:59:59.999Z',
      }),
      entry(PK2),
    ]);
    const store = loadKeyFile(text);
    expect(store.size).toBe(2);
    const a = store.get(pelKeyId(PK1));
    expect(a?.signerId).toBe('s-1');
    expect(a?.notBefore).toBe('2026-01-01T00:00:00.000Z');
    expect(a?.notAfter).toBe('2026-12-31T23:59:59.999Z');
    const b = store.get(pelKeyId(PK2));
    expect(b?.signerId).toBeUndefined();
  });
});

describe('loadKeyFile: rejected key files (PEL 5.1 / 2.2)', () => {
  it('rejects invalid UTF-8 and a byte order mark', () => {
    const bad = new Uint8Array([0xff, 0xfe, 0x5d]);
    expectInvalidKeyFile(() => loadKeyFile(bad));
    expectInvalidKeyFile(() =>
      loadKeyFile(String.fromCharCode(0xfeff) + JSON.stringify([entry()])),
    );
  });

  it('rejects text that is not exactly one JSON document', () => {
    expectInvalidKeyFile(() => loadKeyFile('[] []'));
    expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([entry()]) + 'x'));
    // Only space, tab, LF and CR are JSON whitespace (PEL 2.2 rule 1).
    expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([entry()]) + '\u00a0'));
    expectInvalidKeyFile(() => loadKeyFile('\u2028' + JSON.stringify([entry()])));
    expectInvalidKeyFile(() => loadKeyFile('\f' + JSON.stringify([entry()])));
    expect(loadKeyFile(' \t\r\n' + JSON.stringify([entry()]) + '\n').size).toBe(1);
    expectInvalidKeyFile(() => loadKeyFile(''));
  });

  it('rejects nesting deeper than PEL 2.2 without recursion overflow', () => {
    const deep = '['.repeat(300) + ']'.repeat(300);
    expectInvalidKeyFile(() => loadKeyFile(deep));
  });

  it('rejects duplicate member names', () => {
    // Duplicate object member names cannot be written in a JS literal, so
    // splice the second "key_id" into the serialized entry.
    const one = JSON.stringify(entry());
    const text = '[' + one.replace(/^{"key_id":("[^"]*")/, '{"key_id":$1,"key_id":$1') + ']';
    expect(text).toContain(
      '"key_id":"ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk","key_id"',
    );
    expectInvalidKeyFile(() => loadKeyFile(text));
  });

  it('rejects non-finite numbers and out-of-range integer literals', () => {
    expectInvalidKeyFile(() => loadKeyFile('[NaN]'));
    expectInvalidKeyFile(() => loadKeyFile('[Infinity]'));
    expectInvalidKeyFile(() => loadKeyFile('[1e400]'));
    expectInvalidKeyFile(() => loadKeyFile('[9007199254740993]'));
    expectInvalidKeyFile(() => loadKeyFile('[-9007199254740993]'));
    // The boundary values are accepted by the parser (document-level checks
    // then fail, but the parse itself must not reject them).
    expectInvalidKeyFile(() => loadKeyFile('[9007199254740991]'));
    expectInvalidKeyFile(() => loadKeyFile('[-9007199254740991]'));
  });

  it('rejects lone surrogates, raw and escaped', () => {
    expectInvalidKeyFile(() =>
      loadKeyFile(JSON.stringify([entry()]).replace('"ed25519"', String.fromCharCode(0xd800))),
    );
    expectInvalidKeyFile(() => loadKeyFile('[\\ud800]'));
    expectInvalidKeyFile(() => loadKeyFile('[\\udc00]'));
  });

  it('rejects a document that is not an array', () => {
    for (const doc of ['{}', '"x"', '5', 'null', 'true']) {
      expectInvalidKeyFile(() => loadKeyFile(doc));
    }
  });

  it('rejects entries that are not objects', () => {
    for (const list of ['[5]', '[null]', '[[]]', '["x"]']) {
      expectInvalidKeyFile(() => loadKeyFile(list));
    }
  });

  it('rejects missing, null, empty or wrongly typed members', () => {
    const e = entry();
    expectInvalidKeyFile(() =>
      loadKeyFile(JSON.stringify([{ algorithm: 'ed25519', public_key: b64(PK1) }])),
    );
    for (const bad of [null, '']) {
      expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([{ ...e, key_id: bad }])));
      expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([{ ...e, public_key: bad }])));
    }
    expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([{ ...e, public_key: 5 }])));
    expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([{ ...e, signer_id: 5 }])));
    expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([{ ...e, signer_id: '' }])));
    expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([{ ...e, not_before: 5 }])));
    // A present `null` member is a rejected value, not "absent".
    expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([{ ...e, signer_id: null }])));
    expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([{ ...e, not_before: null }])));
    expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([{ ...e, not_after: null }])));
    expectInvalidKeyFile(() =>
      loadKeyFile(JSON.stringify([{ ...e, not_after: '2026-02-30T00:00:00.000Z' }])),
    );
  });

  it('rejects unknown members and a non-ed25519 algorithm', () => {
    expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([{ ...entry(), extra: 1 }])));
    expectInvalidKeyFile(() =>
      loadKeyFile(JSON.stringify([{ ...entry(), algorithm: 'ecdsa-p256' }])),
    );
  });

  it('rejects bounds where not_before is later than not_after', () => {
    expectInvalidKeyFile(() =>
      loadKeyFile(
        JSON.stringify([
          entry(PK1, {
            not_before: '2026-06-01T00:00:00.000Z',
            not_after: '2026-01-01T00:00:00.000Z',
          }),
        ]),
      ),
    );
  });

  it('rejects a public_key that fails strict decoding or the point rules', () => {
    expectInvalidKeyFile(() =>
      loadKeyFile(JSON.stringify([{ ...entry(), public_key: b64(PK1) + '=' }])),
    );
    expectInvalidKeyFile(() =>
      loadKeyFile(JSON.stringify([{ ...entry(), public_key: b64(PK1).slice(0, 40) }])),
    );
    expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([{ ...entry(), public_key: b64(NC) }])));
    expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([{ ...entry(), public_key: b64(Q8) }])));
  });

  it('rejects a key_id that does not match the derived one, and duplicates', () => {
    expectInvalidKeyFile(() =>
      loadKeyFile(JSON.stringify([{ ...entry(), key_id: 'ed25519:none' }])),
    );
    expectInvalidKeyFile(() => loadKeyFile(JSON.stringify([entry(), entry()])));
  });
});

describe('TrustStore.add', () => {
  const key = (pk: Buffer = PK1): PinnedKey => ({
    keyId: pelKeyId(pk),
    publicKey: b64(pk),
  });

  it('pins a key and reports it through get/has/size', () => {
    const store = new TrustStore();
    const k = key();
    store.add(k);
    expect(store.size).toBe(1);
    expect(store.has(k.keyId)).toBe(true);
    expect(store.get(k.keyId)?.publicKey).toBe(k.publicKey);
    expect(store.get('ed25519:none')).toBeUndefined();
  });

  it('keeps the validity window and the pinned signer_id', () => {
    const store = new TrustStore();
    const k: PinnedKey = {
      ...key(),
      signerId: 's-1',
      notBefore: '2026-01-01T00:00:00.000Z',
      notAfter: '2026-12-31T23:59:59.999Z',
    };
    store.add(k);
    expect(store.get(k.keyId)).toEqual(k);
  });

  it('rejects small-order, non-canonical and length-bad keys with RangeError', () => {
    const store = new TrustStore();
    expect(() => store.add(key(Q8))).toThrow(RangeError);
    expect(() => store.add(key(NC))).toThrow(RangeError);
    expect(() => store.add(key(Buffer.alloc(31)))).toThrow(RangeError);
  });

  it('rejects a key_id that does not match the derived one', () => {
    const store = new TrustStore();
    expect(() => store.add({ ...key(), keyId: 'ed25519:none' })).toThrow(RangeError);
  });

  it('rejects invalid bounds and a window opening after it closes', () => {
    const store = new TrustStore();
    expect(() => store.add({ ...key(), notBefore: '2026-01-19T10:30:00Z' })).toThrow(RangeError);
    expect(() => store.add({ ...key(), notAfter: '2026-02-30T00:00:00.000Z' })).toThrow(RangeError);
    expect(() =>
      store.add({
        ...key(),
        notBefore: '2026-06-01T00:00:00.000Z',
        notAfter: '2026-01-01T00:00:00.000Z',
      }),
    ).toThrow(RangeError);
  });

  it('rejects a key that is already pinned', () => {
    const store = new TrustStore();
    store.add(key());
    expect(() => store.add(key())).toThrow(RangeError);
  });

  it('rejects a non-object key with TypeError', () => {
    const store = new TrustStore();
    expect(() => store.add(null as unknown as PinnedKey)).toThrow(TypeError);
  });
});

describe('TrustStore.resolve (parity with Python TrustStore.resolve)', () => {
  const NB = '2026-01-01T00:00:00.000Z';
  const NA = '2026-12-31T23:59:59.999Z';
  const windowed = (extra: Partial<PinnedKey> = {}): PinnedKey => ({
    keyId: pelKeyId(PK1),
    publicKey: b64(PK1),
    notBefore: NB,
    notAfter: NA,
    ...extra,
  });
  const storeOf = (...keys: PinnedKey[]): TrustStore => {
    const store = new TrustStore();
    keys.forEach((k) => store.add(k));
    return store;
  };

  it('returns null for an unknown key_id, with or without a reference time', () => {
    const store = storeOf(windowed());
    expect(store.resolve('ed25519:unknown')).toBeNull();
    expect(store.resolve('ed25519:unknown', NB)).toBeNull();
    expect(new TrustStore().resolve(pelKeyId(PK1))).toBeNull();
  });

  it('ignores the validity window when no reference time is given', () => {
    const store = storeOf(windowed());
    expect(store.resolve(pelKeyId(PK1))).toBe(b64(PK1));
    expect(store.resolve(pelKeyId(PK1), null)).toBe(b64(PK1));
    expect(store.resolve(pelKeyId(PK1), undefined)).toBe(b64(PK1));
  });

  it('honours both bounds inclusively (string and Date reference times)', () => {
    const store = storeOf(windowed());
    const kid = pelKeyId(PK1);
    const cases: [string, string | null][] = [
      ['2025-12-31T23:59:59.999Z', null],
      [NB, b64(PK1)],
      ['2026-06-15T12:00:00.000Z', b64(PK1)],
      [NA, b64(PK1)],
      ['2027-01-01T00:00:00.000Z', null],
    ];
    for (const [at, expected] of cases) {
      expect(store.resolve(kid, at)).toBe(expected);
      expect(store.resolve(kid, new Date(at))).toBe(expected);
    }
  });

  it('treats a missing bound as unbounded', () => {
    const kid = pelKeyId(PK1);
    const openStart = storeOf(windowed({ notBefore: undefined }));
    expect(openStart.resolve(kid, '0001-01-01T00:00:00.000Z')).toBe(b64(PK1));
    expect(openStart.resolve(kid, '2027-01-01T00:00:00.000Z')).toBeNull();
    const openEnd = storeOf(windowed({ notAfter: undefined }));
    expect(openEnd.resolve(kid, '9999-12-31T23:59:59.999Z')).toBe(b64(PK1));
    expect(openEnd.resolve(kid, '2025-12-31T23:59:59.999Z')).toBeNull();
  });

  it('compares years 0001 to 0099 as the real years (not 1900 to 1999)', () => {
    const kid = pelKeyId(PK1);
    const store = storeOf(
      windowed({ notBefore: '0050-01-01T00:00:00.000Z', notAfter: '0060-01-01T00:00:00.000Z' }),
    );
    expect(store.resolve(kid, '0055-06-01T00:00:00.000Z')).toBe(b64(PK1));
    expect(store.resolve(kid, '1955-06-01T00:00:00.000Z')).toBeNull();
    const d = new Date(0);
    d.setUTCFullYear(55, 5, 1);
    expect(store.resolve(kid, d)).toBe(b64(PK1));
  });

  it('rejects a malformed reference time before the lookup', () => {
    const store = storeOf(windowed());
    for (const bad of ['2026-06-15T12:00:00Z', '2026-02-30T00:00:00.000Z', 'now', '']) {
      expect(() => store.resolve(pelKeyId(PK1), bad)).toThrow(RangeError);
      expect(() => store.resolve('ed25519:unknown', bad)).toThrow(RangeError);
    }
    expect(() => store.resolve(pelKeyId(PK1), new Date(Number.NaN))).toThrow(RangeError);
    expect(() => store.resolve(pelKeyId(PK1), 0 as unknown as string)).toThrow(TypeError);
  });

  it('is a KeyResolver', () => {
    const resolver: KeyResolver = storeOf(windowed());
    expect(resolver.resolve(pelKeyId(PK1), NB)).toBe(b64(PK1));
  });
});

describe('verifySignature with a KeyResolver (parity with Python load_trust)', () => {
  const EXAMPLE_A = jsonBlocks(
    fs.readFileSync(path.join(SPECS_DIR, 'CPL.md'), 'utf8'),
    '### 3.8',
    '### 3.9',
  ).map((b) => JSON.parse(b) as Record<string, unknown>)[0];
  // RFC 8032 TEST 1 seed (the PEL 5.1 key file key).
  const SEED = Buffer.from(
    '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
    'hex',
  ).toString('base64url');
  const KID = pelKeyId(PK1);

  const signedAt = (at: string): Record<string, unknown> => {
    const unsigned = JSON.parse(JSON.stringify(EXAMPLE_A)) as Record<string, unknown>;
    delete (unsigned['integrity'] as Record<string, unknown>)['signature'];
    return signRecord(unsigned, SEED, 'example-signer', at);
  };
  const codeOf = (record: unknown, trust: Parameters<typeof verifySignature>[1]): unknown => {
    const r = verifySignature(record, trust).toDict();
    return [r.valid, r.error_code, r.error_path, r.signed, r.key_id];
  };
  const VALID = [true, null, null, true, KID];
  const UNKNOWN = [false, 'unknown_key', '/integrity/signature/key_id', false, KID];
  const OUTSIDE = [false, 'key_outside_validity', '/integrity/signature/signed_at', false, KID];

  it('accepts a resolve-only object and verifies with the resolved key', () => {
    const resolver: KeyResolver = {
      resolve: (keyId) => (keyId === KID ? b64(PK1) : null),
    };
    expect(codeOf(signedAt('2026-06-15T12:00:00.000Z'), resolver)).toEqual(VALID);
  });

  it('calls resolve(keyId) without a reference time, as Python does', () => {
    const calls: unknown[][] = [];
    const resolver: KeyResolver = {
      resolve: (...args) => {
        calls.push(args);
        return b64(PK1);
      },
    };
    verifySignature(signedAt('2026-06-15T12:00:00.000Z'), resolver);
    expect(calls).toEqual([[KID]]);
  });

  it('maps a null or non-string resolution to unknown_key', () => {
    const record = signedAt('2026-06-15T12:00:00.000Z');
    expect(codeOf(record, { resolve: () => null })).toEqual(UNKNOWN);
    for (const odd of [undefined, 42, {}, Buffer.from(PK1)]) {
      expect(codeOf(record, { resolve: () => odd as unknown as string })).toEqual(UNKNOWN);
    }
  });

  it('a windowing resolver yields unknown_key, a windowed TrustStore key_outside_validity', () => {
    const store = new TrustStore();
    store.add({
      keyId: KID,
      publicKey: b64(PK1),
      notBefore: '2026-01-01T00:00:00.000Z',
      notAfter: '2026-12-31T23:59:59.999Z',
    });
    const late = signedAt('2027-01-01T00:00:00.000Z');
    const early = signedAt('2025-12-31T23:59:59.999Z');
    const edge = signedAt('2026-12-31T23:59:59.999Z');
    // The store is used through get (its window applies, step 11).
    expect(codeOf(late, store)).toEqual(OUTSIDE);
    expect(codeOf(early, store)).toEqual(OUTSIDE);
    expect(codeOf(edge, store)).toEqual(VALID);
    // A resolve-only wrapper is asked without a time, so the window is not
    // applied; one that applies its own window yields unknown_key.
    const plain: KeyResolver = { resolve: (k, at) => store.resolve(k, at) };
    expect(codeOf(late, plain)).toEqual(VALID);
    const pinnedClock: KeyResolver = {
      resolve: (k) => store.resolve(k, '2027-06-01T00:00:00.000Z'),
    };
    expect(codeOf(edge, pinnedClock)).toEqual(UNKNOWN);
  });

  it('uses an object with get(keyId) as is (signer pin and window apply)', () => {
    const entry: PinnedKey = {
      keyId: KID,
      publicKey: b64(PK1),
      signerId: 'someone-else',
    };
    const lookup = { get: (k: string) => (k === KID ? entry : null) };
    expect(verifySignature(signedAt('2026-06-15T12:00:00.000Z'), lookup).errorCode).toBe(
      'signer_mismatch',
    );
    const map = new Map<string, PinnedKey>([
      [KID, { keyId: KID, publicKey: b64(PK1), notAfter: '2026-01-01T00:00:00.000Z' }],
    ]);
    expect(codeOf(signedAt('2026-06-15T12:00:00.000Z'), map)).toEqual(OUTSIDE);
    expect(codeOf(signedAt('2026-06-15T12:00:00.000Z'), { get: () => null })).toEqual(UNKNOWN);
  });

  it('keeps the no-trust and unsupported-argument behaviour', () => {
    expect(codeOf(signedAt('2026-06-15T12:00:00.000Z'), null)).toEqual(UNKNOWN);
    expect(() =>
      verifySignature(signedAt('2026-06-15T12:00:00.000Z'), {} as unknown as KeyResolver),
    ).toThrow(TypeError);
    expect(() =>
      verifySignature(signedAt('2026-06-15T12:00:00.000Z'), 'x' as unknown as KeyResolver),
    ).toThrow(TypeError);
  });

  it('propagates an error thrown by the resolver, as Python does', () => {
    const resolver: KeyResolver = {
      resolve: () => {
        throw new Error('backend down');
      },
    };
    expect(() => verifySignature(signedAt('2026-06-15T12:00:00.000Z'), resolver)).toThrow(
      'backend down',
    );
  });
});
