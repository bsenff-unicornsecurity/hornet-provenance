/**
 * Tests for the PEL module (src/typescript/src/pel.ts).
 *
 * Ports every test of tests/python/test_pel_jcs.py with the same expected
 * strings, then adds the PEL 2.4 worked examples E1 to E6, the nesting
 * depth limits, the record hashes of CPL Examples A and B (read at run time
 * from docs/specs/CPL.md section 3.8) and the hashing helpers. Pure ASCII;
 * non-ASCII test data is written with \u escapes.
 */

import * as fs from 'fs';
import * as path from 'path';
import { createHmac } from 'node:crypto';
import {
  MAX_NESTING_DEPTH,
  EMPTY_HASH,
  canonicalize,
  hashBytes,
  contentHash,
  parametersHash,
  recordHash,
  promptHash,
  keyId,
} from '../src/pel';

function c(value: unknown): string {
  return canonicalize(value).toString('utf8');
}

function deepArray(levels: number): unknown {
  let v: unknown = 0;
  for (let i = 0; i < levels; i++) {
    v = [v];
  }
  return v;
}

function deepObject(levels: number): unknown {
  let v: unknown = 0;
  for (let i = 0; i < levels; i++) {
    v = { k: v };
  }
  return v;
}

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

describe('canonicalize (ported from tests/python/test_pel_jcs.py)', () => {
  it('test_numbers', () => {
    expect(
      c([1.0, 1e21, 1e15, 1e-7, 0.000001, -0.0, 5e-324, 0.1 + 0.2, 123.456, 2e-3, 4.5, -1.5e300]),
    ).toBe(
      '[1,1e+21,1000000000000000,1e-7,0.000001,0,5e-324,0.30000000000000004,123.456,0.002,4.5,-1.5e+300]',
    );
  });

  it('test_key_order_utf16', () => {
    const v: Record<string, unknown> = {
      '\u20ac': 1,
      '\r': 2,
      '\u00f6': 3,
      '\ud83d\ude00': 4,
      '\ufb33': 5,
      a: { z: null, b: [true, false] },
    };
    expect(c(v)).toBe(
      '{"\\r":2,"a":{"b":[true,false],"z":null},"\u00f6":3,"\u20ac":1,"\ud83d\ude00":4,"\ufb33":5}',
    );
  });

  it('test_string_escapes', () => {
    expect(c('\u000f\n\t"\\\u2028/')).toBe('"\\u000f\\n\\t\\"\\\\\u2028/"');
  });

  it('test_bool_not_int', () => {
    expect(c({ a: true, b: 1 })).toBe('{"a":true,"b":1}');
  });

  it('test_rejects_bad_numbers', () => {
    const bad: unknown[] = [NaN, Infinity, -Infinity, 2n ** 53n, -(2n ** 53n)];
    for (const value of bad) {
      expect(() => c({ x: value })).toThrow(RangeError);
    }
  });

  it('test_rejects_lone_surrogate', () => {
    expect(() => c({ x: '\ud800' })).toThrow(RangeError);
  });

  it('test_rejects_non_str_key', () => {
    expect(() => c(new Map())).toThrow(TypeError);
  });

  it('test_returns_bytes_utf8', () => {
    expect(canonicalize({ k: '\u00e9' })).toEqual(Buffer.from('{"k":"\u00e9"}', 'utf8'));
  });
});

describe('canonicalize (number rules)', () => {
  it('accepts 2 ** 53 - 1 and 1e21 as numbers', () => {
    expect(c([2 ** 53 - 1, 1e21])).toBe('[9007199254740991,1e+21]');
  });

  it('rejects numbers JCS would write as an integer literal above 2 ** 53 - 1', () => {
    for (const value of [2 ** 53, -1e20, 9.999999999999999e20]) {
      expect(() => c([value])).toThrow(RangeError);
    }
  });

  it('serializes bigints in the safe range as plain integers', () => {
    expect(c([9007199254740991n, -5n])).toBe('[9007199254740991,-5]');
  });

  it('serializes -0 as 0', () => {
    expect(c([-0.0, -0])).toBe('[0,0]');
  });
});

describe('canonicalize (rejected values)', () => {
  it('undefined throws TypeError, including as array element and member value', () => {
    expect(() => c(undefined)).toThrow(TypeError);
    expect(() => c([undefined])).toThrow(TypeError);
    expect(() => c({ u: undefined })).toThrow(TypeError);
  });

  it('Date, functions, symbols, Maps, Sets and Buffers throw TypeError', () => {
    expect(() => c(new Date(0))).toThrow(TypeError);
    expect(() => c(() => 1)).toThrow(TypeError);
    expect(() => c(Symbol('s'))).toThrow(TypeError);
    expect(() => c(new Map())).toThrow(TypeError);
    expect(() => c(new Set())).toThrow(TypeError);
    expect(() => c(Buffer.from('a'))).toThrow(TypeError);
    expect(() => c(new Int8Array(1))).toThrow(TypeError);
  });

  it('class instances throw TypeError', () => {
    class Point {
      x: number;
      constructor(x: number) {
        this.x = x;
      }
    }
    expect(() => c(new Point(1))).toThrow(TypeError);
  });

  it('an object created with a null prototype is a plain object', () => {
    const v = Object.create(null);
    v['a'] = 1;
    expect(c(v)).toBe('{"a":1}');
  });
});

describe('canonicalize (PEL 2.4 worked examples)', () => {
  it('E1 numbers', () => {
    const input = JSON.parse(
      '[1.0,1e21,1e15,1e-7,0.000001,-0.0,5e-324,0.30000000000000004,123.456,2e-3,4.5,-1.5e300]',
    );
    expect(c(input)).toBe(
      '[1,1e+21,1000000000000000,1e-7,0.000001,0,5e-324,0.30000000000000004,123.456,0.002,4.5,-1.5e+300]',
    );
  });

  it('E2 member order by UTF-16 code units', () => {
    const input = JSON.parse(
      '{"\\u20ac":1,"\\r":2,"\\u00f6":3,"\\ud83d\\ude00":4,"\\ufb33":5,"a":{"z":null,"b":[true,false]}}',
    );
    expect(c(input)).toBe(
      '{"\\r":2,"a":{"b":[true,false],"z":null},"\u00f6":3,"\u20ac":1,"\ud83d\ude00":4,"\ufb33":5}',
    );
    expect(canonicalize(input).toString('hex')).toBe(
      '7b225c72223a322c2261223a7b2262223a5b747275652c66616c73655d2c227a223a6e756c6c7d2c22c3b6223a332c22e282ac223a312c22f09f9880223a342c22efacb3223a357d',
    );
  });

  it('E3 string escapes', () => {
    const input = JSON.parse('"' + '\\u000f\\n\\t\\"\\\\\\u2028/' + '"');
    expect(canonicalize(input).toString('hex')).toBe('225c75303030665c6e5c745c225c5ce280a82f22');
  });

  it('E4 booleans are not numbers', () => {
    expect(c(JSON.parse('{"a":true,"b":1}'))).toBe('{"a":true,"b":1}');
  });

  it('E5 UTF-8 output', () => {
    expect(canonicalize(JSON.parse('{"k":"\\u00e9"}')).toString('hex')).toBe(
      '7b226b223a22c3a9227d',
    );
  });

  it('E6 largest accepted integer', () => {
    expect(c(JSON.parse('{"x":9007199254740991}'))).toBe('{"x":9007199254740991}');
  });
});

describe('canonicalize (nesting depth)', () => {
  it('depth 256 is accepted for arrays and objects', () => {
    expect(canonicalize(deepArray(MAX_NESTING_DEPTH)).toString('utf8')).toBe(
      '['.repeat(MAX_NESTING_DEPTH) + '0' + ']'.repeat(MAX_NESTING_DEPTH),
    );
    expect(canonicalize(deepObject(MAX_NESTING_DEPTH)).toString('utf8')).toBe(
      '{"k":'.repeat(MAX_NESTING_DEPTH) + '0' + '}'.repeat(MAX_NESTING_DEPTH),
    );
  });

  it('depth 257 is rejected for arrays and objects', () => {
    expect(() => c(deepArray(257))).toThrow(RangeError);
    expect(() => c(deepArray(257))).toThrow(/nesting depth/);
    expect(() => c(deepObject(257))).toThrow(RangeError);
    expect(() => c(deepObject(257))).toThrow(/nesting depth/);
  });

  it('100000 levels are rejected with a nesting depth error, not a stack overflow', () => {
    expect(() => c(deepArray(100000))).toThrow(/nesting depth/);
    expect(() => c(deepObject(100000))).toThrow(/nesting depth/);
  });

  it('a self-referencing array is rejected with a nesting depth error', () => {
    const x: unknown[] = [];
    x.push(x);
    expect(() => c(x)).toThrow(RangeError);
    expect(() => c(x)).toThrow(/nesting depth/);
  });
});

describe('recordHash (CPL 3.8 Examples A and B)', () => {
  const specDir = path.join(__dirname, '..', '..', '..', 'docs', 'specs');
  const cpl = fs.readFileSync(path.join(specDir, 'CPL.md'), 'utf8');
  const examples = jsonBlocks(cpl, '### 3.8', '### 3.9');

  const exampleA = JSON.parse(examples[0]) as Record<string, unknown>;
  const exampleB = JSON.parse(examples[1]) as Record<string, unknown>;
  const hashA = 'sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b';
  const hashB = 'sha256:2cc6fcffb3e210324ecd972e31fa416c8c2ae8b98549cd43aaec2fcb83289832';

  it('computes Example A and B record hashes from the spec text', () => {
    expect(recordHash(exampleA)).toBe(hashA);
    expect(recordHash(exampleA)).toBe((exampleA.integrity as Record<string, unknown>).record_hash);
    expect(recordHash(exampleB)).toBe(hashB);
    expect(recordHash(exampleB)).toBe((exampleB.integrity as Record<string, unknown>).record_hash);
  });

  it('is unaffected by signature changes', () => {
    const clone = JSON.parse(JSON.stringify(exampleA)) as Record<string, unknown>;
    const integrity = clone.integrity as Record<string, unknown>;
    const signature = integrity.signature as Record<string, unknown>;
    signature.value = 'CHANGED-SIGNATURE-VALUE';
    signature.signed_at = '2026-01-20T00:00:00.000Z';
    expect(recordHash(clone)).toBe(hashA);
  });

  it('does not mutate its argument', () => {
    const before = JSON.stringify(exampleA);
    recordHash(exampleA);
    expect(JSON.stringify(exampleA)).toBe(before);
  });

  it('rejects non-plain-object records and non-plain integrity', () => {
    expect(() => recordHash([] as unknown as Record<string, unknown>)).toThrow(TypeError);
    expect(() => recordHash({ integrity: 'nope' } as Record<string, unknown>)).toThrow(TypeError);
    expect(() => recordHash({ integrity: [1] } as Record<string, unknown>)).toThrow(TypeError);
  });

  it('a deep record value is rejected with a nesting depth error', () => {
    expect(() =>
      recordHash({ integrity: {}, e: deepArray(100000) } as Record<string, unknown>),
    ).toThrow(/nesting depth/);
  });
});

describe('contentHash and hashBytes', () => {
  it('hashes the exact UTF-8 bytes of a string, with no normalization', () => {
    expect(contentHash('')).toBe(EMPTY_HASH);
    expect(contentHash('Release 0.2 binds every input by hash.')).toBe(
      'sha256:81257cfded38b375d5ed057ff0aacf47b2ff991751eae65b128d62cc6e381d55',
    );
    expect(contentHash('\u00e9\r\n')).toBe(contentHash(Buffer.from([0xc3, 0xa9, 0x0d, 0x0a])));
  });

  it('hashes bytes exactly', () => {
    expect(hashBytes(new Uint8Array(0))).toBe(EMPTY_HASH);
    expect(hashBytes(Buffer.from('{"results":[]}'))).toBe(
      'sha256:5021e624e752b001ce3e3846e8f158ed4aeb93a4c9a72fdb35a0c5b14a0eea84',
    );
  });

  it('rejects lone surrogates and other types', () => {
    expect(() => contentHash('\ud800')).toThrow(RangeError);
    expect(() => contentHash('\udc00')).toThrow(RangeError);
    expect(() => contentHash(42 as unknown as string)).toThrow(TypeError);
  });
});

describe('parametersHash (PEL 3.3)', () => {
  it('undefined and null give EMPTY_HASH; an empty object hashes to H("{}")', () => {
    expect(parametersHash()).toBe(EMPTY_HASH);
    expect(parametersHash(null)).toBe(EMPTY_HASH);
    expect(parametersHash(undefined)).toBe(EMPTY_HASH);
    expect(parametersHash({})).toBe(
      'sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a',
    );
  });

  it('worked example: {"temperature":1.0,"max_tokens":256}', () => {
    expect(parametersHash({ temperature: 1.0, max_tokens: 256 })).toBe(
      'sha256:296d422e1cf1acee027d1f0dc3c72e0eb85c822137673a6ef75e401653f7f814',
    );
  });

  it('worked example: Example A parameters', () => {
    expect(parametersHash({ temperature: 0.7, max_tokens: 256 })).toBe(
      'sha256:4efc543d232404524c3a985c097b25b4601811b0f824244122e678f12c34580f',
    );
  });

  it('matches Example A parameters_hash read from the spec', () => {
    const specDir = path.join(__dirname, '..', '..', '..', 'docs', 'specs');
    const cpl = fs.readFileSync(path.join(specDir, 'CPL.md'), 'utf8');
    const exampleA = JSON.parse(jsonBlocks(cpl, '### 3.8', '### 3.9')[0]) as Record<
      string,
      unknown
    >;
    const transformation = exampleA.transformation as Record<string, unknown>;
    expect(parametersHash(transformation.parameters as Record<string, unknown>)).toBe(
      transformation.parameters_hash,
    );
  });

  it('rejects non-plain-object parameters', () => {
    expect(() => parametersHash([] as unknown as Record<string, unknown>)).toThrow(TypeError);
    expect(() => parametersHash('x' as unknown as Record<string, unknown>)).toThrow(TypeError);
  });
});

describe('promptHash (PEL 3.6)', () => {
  it('without a key equals contentHash of the UTF-8 bytes', () => {
    expect(promptHash('Summarize the release notes.')).toBe(
      'sha256:75f0c25f4b15c766fb42220b45d3208ee62b0a3938c86daa05bdb3ab890d961a',
    );
    expect(promptHash('')).toBe(EMPTY_HASH);
    const bytes = Buffer.from('Summarize the release notes.', 'utf8');
    expect(promptHash(bytes)).toBe(contentHash(bytes));
  });

  it('with a key returns hmac-sha256 of the bytes', () => {
    const key = Buffer.alloc(32, 7);
    const hash = promptHash('Summarize the release notes.', key);
    expect(hash).toMatch(/^hmac-sha256:[0-9a-f]{64}$/);
    // Cross-check against node:crypto directly.
    const expected =
      'hmac-sha256:' +
      createHmac('sha256', key).update('Summarize the release notes.', 'utf8').digest('hex');
    expect(hash).toBe(expected);
  });

  it('rejects keys shorter than 32 bytes and lone-surrogate strings', () => {
    expect(() => promptHash('x', Buffer.alloc(31))).toThrow(RangeError);
    expect(() => promptHash('\ud800')).toThrow(RangeError);
    expect(() => promptHash(42 as unknown as string)).toThrow(TypeError);
  });
});

describe('keyId (PEL 4.2)', () => {
  it('RFC 8032 TEST 1 public key', () => {
    const pk = Buffer.from(
      'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
      'hex',
    );
    expect(keyId(pk)).toBe('ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk');
  });

  it('rejects keys that are not exactly 32 bytes', () => {
    expect(() => keyId(Buffer.alloc(31))).toThrow(RangeError);
    expect(() => keyId(Buffer.alloc(33))).toThrow(RangeError);
  });
});

describe('exports', () => {
  it('MAX_NESTING_DEPTH is 256 and EMPTY_HASH is the empty-string SHA-256', () => {
    expect(MAX_NESTING_DEPTH).toBe(256);
    expect(EMPTY_HASH).toBe(
      'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
  });
});

describe('special member names (PEL 2.3: a member name is data)', () => {
  const specialNames = [
    '__proto__',
    'constructor',
    'prototype',
    'toString',
    'hasOwnProperty',
    'valueOf',
    '__defineGetter__',
    '__lookupGetter__',
    'isPrototypeOf',
  ];

  /** A record with `name` created as an own enumerable data property. */
  function withMember(name: string, value: unknown): Record<string, unknown> {
    const o: Record<string, unknown> = {};
    Object.defineProperty(o, name, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
    return o;
  }

  /** Set `name` to `value` inside `target` as an own enumerable data property. */
  function setMember(target: Record<string, unknown>, name: string, value: unknown): void {
    Object.defineProperty(target, name, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }

  it('canonicalize treats a JSON.parse __proto__ member like a defined member', () => {
    const parsed = JSON.parse('{"a":1,"__proto__":{"x":null}}') as Record<string, unknown>;
    const defined = withMember('__proto__', { x: null });
    defined.a = 1;
    expect(canonicalize(parsed)).toEqual(canonicalize(defined));
    expect(canonicalize(parsed).toString('utf8')).toBe('{"__proto__":{"x":null},"a":1}');
  });

  it('canonicalize and parametersHash treat every special name as an ordinary member', () => {
    for (const name of specialNames) {
      const text = '{"a":1,"' + name + '":{"x":null}}';
      const parsed = JSON.parse(text) as Record<string, unknown>;
      const defined = withMember(name, { x: null });
      defined.a = 1;
      expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype);
      expect(canonicalize(parsed)).toEqual(canonicalize(defined));
      expect(canonicalize(parsed).toString('utf8')).toContain('"' + name + '":');
      expect(parametersHash(parsed)).toBe(parametersHash(defined));
      expect(parametersHash(parsed)).not.toBe(parametersHash({ a: 1 }));
    }
  });

  it('recordHash keeps a top-level __proto__ and every other special name in R-prime', () => {
    for (const name of specialNames) {
      const parsed = JSON.parse('{"a":1,"' + name + '":{"x":null}}') as Record<string, unknown>;
      const defined = withMember(name, { x: null });
      defined.a = 1;
      expect(recordHash(parsed)).toBe(recordHash(defined));
      expect(recordHash(parsed)).not.toBe(recordHash({ a: 1 }));
    }
  });

  it('a record whose integrity carries __proto__ keeps it in R-prime', () => {
    const text =
      '{"integrity":{"content_hash":"sha256:00","__proto__":{"y":1},' +
      '"record_hash":"sha256:01","signature":{"value":"s"}}}';
    const parsed = JSON.parse(text) as Record<string, unknown>;
    const integrity = parsed.integrity as Record<string, unknown>;
    expect(Object.hasOwn(integrity, '__proto__')).toBe(true);
    const definedIntegrity = withMember('__proto__', { y: 1 });
    definedIntegrity.content_hash = 'sha256:00';
    definedIntegrity.record_hash = 'sha256:01';
    definedIntegrity.signature = { value: 's' };
    const defined = { integrity: definedIntegrity };
    expect(recordHash(parsed)).toBe(recordHash(defined));
    expect(recordHash(parsed)).not.toBe(recordHash({ integrity: { content_hash: 'sha256:00' } }));
  });

  it('special names at many depths give the same hashes as the defined-member equivalents', () => {
    // Built with JSON.parse so that the __proto__ members are ordinary own
    // data properties (a JS object literal would set the prototype instead).
    const values: unknown[] = [
      JSON.parse('{"a":1}'),
      JSON.parse('[1,{"__proto__":null}]'),
      5,
      's',
      null,
      JSON.parse('{}'),
      JSON.parse('{"__proto__":{"__proto__":[]}}'),
    ];
    const paths: string[][] = [
      [],
      ['origin'],
      ['transformation'],
      ['transformation', 'parameters'],
      ['transformation', 'parameters', 'provider_specific'],
      ['extensions', 'x-acme-a'],
      ['integrity'],
      ['integrity', 'signature'],
      ['context'],
      ['input_refs', '0'],
    ];
    const base = JSON.stringify({
      schema: 'cpl/0.2',
      context: {},
      origin: { kind: 'human' },
      transformation: {
        kind: 'prompt',
        model: 'm',
        parameters: { provider_specific: {} },
        parameters_hash: EMPTY_HASH,
      },
      input_refs: [{}],
      extensions: { 'x-acme-a': {} },
      integrity: { content_hash: EMPTY_HASH, signature: { value: 's' } },
    });
    for (const name of specialNames) {
      for (const path of paths) {
        for (const value of values) {
          // Build the record with the special member as an own data property,
          // then round-trip it through JSON so the member under test is the
          // ordinary own property that JSON.parse creates.
          const defined = JSON.parse(base) as Record<string, unknown>;
          let dnode: unknown = defined;
          for (const step of path) {
            dnode = (dnode as Record<string, unknown>)[step];
          }
          setMember(dnode as Record<string, unknown>, name, value);
          const roundTripped = JSON.parse(JSON.stringify(defined)) as Record<string, unknown>;
          const rtParams = (roundTripped.transformation as Record<string, unknown>)
            .parameters as Record<string, unknown>;
          const dfParams = (defined.transformation as Record<string, unknown>).parameters as Record<
            string,
            unknown
          >;
          expect(canonicalize(roundTripped)).toEqual(canonicalize(defined));
          expect(recordHash(roundTripped)).toBe(recordHash(defined));
          expect(parametersHash(rtParams)).toBe(parametersHash(dfParams));
        }
      }
    }
  });

  it('arguments with special names are never mutated by canonicalize or recordHash', () => {
    const parsed = JSON.parse(
      '{"a":1,"__proto__":{"x":null},"integrity":{"content_hash":"c","__proto__":{"y":1},' +
        '"record_hash":"r","signature":{"value":"s"}}}',
    ) as Record<string, unknown>;
    const snapshot = JSON.stringify(parsed);
    canonicalize(parsed);
    recordHash(parsed);
    parametersHash((parsed.transformation as Record<string, unknown>) ?? null);
    expect(JSON.stringify(parsed)).toBe(snapshot);
  });

  it('canonicalize and recordHash accept null-prototype objects with special names', () => {
    const o = Object.create(null) as Record<string, unknown>;
    Object.defineProperty(o, '__proto__', {
      value: { b: [1] },
      enumerable: true,
      writable: true,
      configurable: true,
    });
    o.integrity = { content_hash: 'x', record_hash: 'y' };
    expect(canonicalize(o).toString('utf8')).toBe(
      '{"__proto__":{"b":[1]},"integrity":{"content_hash":"x","record_hash":"y"}}',
    );
    const p = withMember('__proto__', { b: [1] });
    p.integrity = { content_hash: 'x', record_hash: 'y' };
    expect(canonicalize(o)).toEqual(canonicalize(p));
    expect(recordHash(o)).toBe(recordHash(p));
    expect(parametersHash(o)).toBe(parametersHash(p));
  });
});
