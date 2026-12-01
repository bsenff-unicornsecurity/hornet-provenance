/**
 * Tests for the CPL v0.2 validator (src/typescript/src/validator.ts): the
 * PEL 5.2 procedure, the PEL 2.2 strict parser, the CPL 6 record model and
 * the PEL 5.3 report. Spec values are read from docs/specs at run time.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import * as pel from '../src/pel';
import { CPLRecord } from '../src/record';
import { PELError } from '../src/signing';
import { loadKeyFile } from '../src/trust';
import { CPLRecordError } from '../src/types';
import {
  CODE_ORDER,
  CPLValidator,
  PARSE_CODES,
  checkRecordModel,
  checkValue,
  compareDocumentOrder,
  loadTrust,
  parseStrict,
  pointer,
  validateRecord,
  validateRecordBytes,
} from '../src/validator';

const SPECS = path.join(__dirname, '..', '..', '..', 'docs', 'specs');
const FENCE = String.fromCharCode(96).repeat(3);

function jsonBlocks(file: string, from: string, to: string): string[] {
  const text = fs.readFileSync(path.join(SPECS, file), 'utf8');
  const section = text.split(from)[1].split(to)[0];
  return section
    .split(FENCE + 'json\n')
    .slice(1)
    .map((part) => part.split(FENCE)[0]);
}

const [A_TEXT, B_TEXT] = jsonBlocks('CPL.md', '### 3.8', '### 3.9');
const KEY_FILE = jsonBlocks('PEL.md', '### 5.1', '### 5.2')[0];
const KEY = JSON.parse(KEY_FILE)[0];
const CONTENT_A = 'Release 0.2 binds every input by hash.';
const BS = String.fromCharCode(92);
const Q = String.fromCharCode(34);

const clone = (x: unknown): any => JSON.parse(JSON.stringify(x));
const exampleA = (): any => JSON.parse(A_TEXT);
const exampleB = (): any => JSON.parse(B_TEXT);

/** Example A without its signature, with the hashes recomputed after `mutate`. */
function unsigned(mutate: (r: any) => void = () => undefined): any {
  const r = exampleA();
  delete r.integrity.signature;
  mutate(r);
  if (r.transformation && r.transformation.parameters) {
    r.transformation.parameters_hash = pel.parametersHash(r.transformation.parameters);
  }
  if (r.integrity && typeof r.integrity === 'object') {
    r.integrity.record_hash = pel.recordHash(r);
  }
  return r;
}

const codePath = (value: unknown, trust: unknown = KEY_FILE, options = {}): [unknown, unknown] => {
  const d = validateRecord(value, trust, options).toDict();
  return [d.error_code, d.error_path];
};
const bytesCodePath = (text: string | Uint8Array, trust: unknown = KEY_FILE, options = {}) => {
  const d = validateRecordBytes(text, trust, options).toDict();
  return [d.error_code, d.error_path];
};
const parseCode = (text: string | Uint8Array, depth?: number): string | null => {
  try {
    parseStrict(text, depth);
    return null;
  } catch (err) {
    expect(err).toBeInstanceOf(PELError);
    expect((err as PELError).path).toBe('');
    return (err as PELError).code;
  }
};

describe('Examples A and B (PEL 5.2 with the PEL 5.1 key file)', () => {
  it('are valid and signed, from bytes and from values', () => {
    for (const [text, value] of [
      [A_TEXT, exampleA()],
      [B_TEXT, exampleB()],
    ]) {
      const expected = {
        valid: true,
        error_code: null,
        error_path: null,
        record_hash: value.integrity.record_hash,
        signed: true,
        key_id: KEY.key_id,
        warnings: [],
      };
      expect(validateRecordBytes(Buffer.from(text, 'utf8'), KEY_FILE).toDict()).toStrictEqual(
        expected,
      );
      expect(validateRecord(value, loadKeyFile(KEY_FILE)).toDict()).toStrictEqual(expected);
      expect(Object.keys(validateRecord(value).toDict())).toEqual([
        'valid',
        'error_code',
        'error_path',
        'record_hash',
        'signed',
        'key_id',
        'warnings',
      ]);
    }
  });

  it('reports unsigned records and signature_missing', () => {
    const u = unsigned();
    expect(validateRecord(u).toDict()).toMatchObject({ valid: true, signed: false, key_id: null });
    expect(codePath(u, KEY_FILE, { requireSignature: true })).toEqual([
      'signature_missing',
      '/integrity/signature',
    ]);
    const v = new CPLValidator(KEY_FILE, true);
    expect(v.validate(A_TEXT).valid).toBe(true);
    expect(v.validate(exampleA()).valid).toBe(true);
    expect(v.validate(u).errorCode).toBe('signature_missing');
  });
});

describe('step 0: trust', () => {
  it('accepts key files, stores, lookups and resolvers', () => {
    const a = exampleA();
    expect(codePath(a, null)).toEqual(['unknown_key', '/integrity/signature/key_id']);
    expect(codePath(a, loadKeyFile(KEY_FILE))).toEqual([null, null]);
    expect(codePath(a, Buffer.from(KEY_FILE))).toEqual([null, null]);
    expect(
      codePath(a, { resolve: (k: string) => (k === KEY.key_id ? KEY.public_key : null) }),
    ).toEqual([null, null]);
    expect(
      codePath(a, {
        resolve: () => {
          throw new Error('x');
        },
      }),
    ).toEqual(['unknown_key', '/integrity/signature/key_id']);
    expect(
      codePath(a, {
        get: (k: string) =>
          k === KEY.key_id ? { keyId: k, publicKey: KEY.public_key } : undefined,
      }),
    ).toEqual([null, null]);
    expect(() => loadTrust(Buffer.from('{'))).toThrow(PELError);
  });

  it('fails with invalid_key_file before parsing', () => {
    for (const trust of ['{', '[1]', Buffer.from('['), 5, { neither: 1 }]) {
      expect(validateRecordBytes('[', trust).toDict()).toStrictEqual({
        valid: false,
        error_code: 'invalid_key_file',
        error_path: null,
        record_hash: null,
        signed: false,
        key_id: null,
        warnings: [],
      });
    }
    const signerFile = JSON.stringify([{ ...KEY, signer_id: 'other' }]);
    expect(codePath(exampleA(), signerFile)).toEqual([
      'signer_mismatch',
      '/integrity/signature/signer_id',
    ]);
    const windowFile = JSON.stringify([{ ...KEY, not_after: '2026-01-01T00:00:00.000Z' }]);
    expect(codePath(exampleA(), windowFile)).toEqual([
      'key_outside_validity',
      '/integrity/signature/signed_at',
    ]);
  });
});

describe('step 1: strict parse (PEL 2.2)', () => {
  it('exports the codes in rank and precedence order', () => {
    expect(PARSE_CODES).toEqual([
      'invalid_json',
      'limit_exceeded',
      'duplicate_key',
      'number_not_finite',
      'integer_out_of_range',
      'lone_surrogate',
    ]);
    expect(CODE_ORDER).toEqual([
      'unsupported_version',
      'missing_field',
      'unknown_field',
      'invalid_field',
      'invalid_timestamp',
      'duplicate_input_ref',
    ]);
  });

  it('ranks the parse codes, not their position', () => {
    const cases: [string | Uint8Array, string | null][] = [
      [Buffer.concat([Buffer.from([0xff]), Buffer.from(A_TEXT)]), 'invalid_json'],
      [String.fromCharCode(0xfeff) + A_TEXT, 'invalid_json'],
      ['[' + Q + String.fromCharCode(0xd800) + Q + ']', 'invalid_json'],
      [A_TEXT + 'x', 'invalid_json'],
      ['', 'invalid_json'],
      ['[01]', 'invalid_json'],
      ['[-NaN]', 'invalid_json'],
      ['['.repeat(100000), 'invalid_json'],
      ['['.repeat(257) + ']'.repeat(257), 'limit_exceeded'],
      ['['.repeat(257) + 'NaN' + ']'.repeat(257), 'limit_exceeded'],
      ['['.repeat(100000) + ']'.repeat(100000), 'limit_exceeded'],
      ['{"a":NaN,"a":1}', 'duplicate_key'],
      ['{"a":1,"' + BS + 'u0061":2}', 'duplicate_key'],
      ['[NaN,9007199254740992]', 'number_not_finite'],
      ['[1e400]', 'number_not_finite'],
      ['{"a":-Infinity}', 'number_not_finite'],
      ['[9007199254740992,"' + BS + 'ud800"]', 'integer_out_of_range'],
      ['[-9007199254740992]', 'integer_out_of_range'],
      ['["' + BS + 'udc00"]', 'lone_surrogate'],
      ['{"' + BS + 'ud83d":1}', 'lone_surrogate'],
      ['["' + BS + 'ud83d' + BS + 'ude00", 9007199254740991, 9007199254740991.0, 1e-400]', null],
      ['[1e16,"' + BS + 'ud800"]', 'integer_out_of_range'],
      ['[1e16,1e400]', 'number_not_finite'],
    ];
    for (const [text, code] of cases) {
      expect([text.slice(0, 40), parseCode(text)]).toEqual([text.slice(0, 40), code]);
      expect(bytesCodePath(text)).toEqual(code === null ? ['invalid_field', ''] : [code, '']);
    }
    expect(parseCode('[[[[]]]]', 4)).toBe(null);
    expect(parseCode('[[[[[]]]]]', 4)).toBe('limit_exceeded');
  });

  it('parses exactly, keeping __proto__ as data', () => {
    expect(parseStrict(Buffer.from(A_TEXT))).toStrictEqual(exampleA());
    expect(parseStrict(' [1.0,-0,1e21] ')).toEqual([1, -0, 1e21]);
    const v = parseStrict('{"__proto__":{"a":1}}') as any;
    expect(Object.getPrototypeOf(v)).toBe(Object.prototype);
    expect(Object.keys(v)).toEqual(['__proto__']);
  });

  it('applies the same rules to values', () => {
    const cyclic: unknown[] = [];
    cyclic.push(cyclic);
    let deep: unknown = [];
    for (let i = 1; i < 257; i++) {
      deep = [deep];
    }
    const cases: [unknown, string | null][] = [
      [{ a: 1n }, 'invalid_json'],
      [{ a: undefined }, 'invalid_json'],
      [new Map(), 'invalid_json'],
      [{ a: Buffer.from('x') }, 'invalid_json'],
      [[() => 1], 'invalid_json'],
      [[NaN], 'number_not_finite'],
      [{ x: Infinity }, 'number_not_finite'],
      [{ x: 2 ** 53 }, 'integer_out_of_range'],
      [[1e300], null],
      [{ x: String.fromCharCode(0xd800) }, 'lone_surrogate'],
      [cyclic, 'limit_exceeded'],
      [deep, 'limit_exceeded'],
      [(deep as unknown[])[0], null],
      [Object.create(null), null],
    ];
    for (const [value, code] of cases) {
      expect(checkValue(value)).toBe(code);
      const got = codePath(value)[0] as string;
      expect(code === null ? !PARSE_CODES.includes(got) : got === code).toBe(true);
    }
  });
});

describe('step 2: record model (CPL 6)', () => {
  const cases: [any, [string, string]][] = [
    [[], ['invalid_field', '']],
    [unsigned((r) => (r.cpl_version = '0.1')), ['unsupported_version', '/cpl_version']],
    [unsigned((r) => delete r.origin), ['missing_field', '/origin']],
    [unsigned((r) => (r.zz = 1)), ['unknown_field', '/zz']],
    [
      unsigned((r) => (r.integrity.parent_hashes = [])),
      ['unknown_field', '/integrity/parent_hashes'],
    ],
    [unsigned((r) => (r['a/b~c'] = 1)), ['unknown_field', '/a~1b~0c']],
    [unsigned((r) => (r.record_id = 'cpl:x')), ['invalid_field', '/record_id']],
    [
      unsigned((r) => (r.timestamp_utc = '2026-02-30T10:30:00.000Z')),
      ['invalid_timestamp', '/timestamp_utc'],
    ],
    [
      unsigned((r) => (r.input_refs = [r.input_refs[0], r.input_refs[0], r.input_refs[0]])),
      ['duplicate_input_ref', '/input_refs/1'],
    ],
    [
      unsigned((r) => (r.transformation.parameters.top_k = 1.5)),
      ['invalid_field', '/transformation/parameters/top_k'],
    ],
    [
      unsigned((r) => (r.transformation.hash_alg = 'hmac-sha256')),
      ['invalid_field', '/transformation/hash_key_id'],
    ],
    [
      unsigned((r) => (r.context.models_used = ['a', 1])),
      ['invalid_field', '/context/models_used/1'],
    ],
    [unsigned((r) => (r.extensions = { bad: 1 })), ['invalid_field', '/extensions/bad']],
    [
      unsigned((r) => (r.extensions = { 'x-hcpl-retroactive': { source: 's' } })),
      ['missing_field', '/extensions/x-hcpl-retroactive/recorded_at'],
    ],
  ];
  it.each(cases.map((c, i) => [i, c[0], c[1]]))('case %i', (_i, value, expected) => {
    expect(codePath(value)).toEqual(expected);
    expect(bytesCodePath(JSON.stringify(value))).toEqual(expected);
  });

  it('orders by code, then document order (UTF-16), with warnings in document order', () => {
    const r = unsigned((x) => {
      x.timestamp_utc = 'x';
      x.extensions = { 'x-acme-b': 2, bad: 3, 'x-acme-a': 1 };
    });
    const d = validateRecord(r, KEY_FILE).toDict();
    expect([d.error_code, d.error_path, d.warnings]).toEqual([
      'invalid_field',
      '/extensions/bad',
      [
        { code: 'unknown_extension', path: '/extensions/x-acme-a' },
        { code: 'unknown_extension', path: '/extensions/x-acme-b' },
      ],
    ]);
    const u = unsigned((x) => {
      x[String.fromCharCode(0xfb33)] = 1;
      x[String.fromCodePoint(0x1f600)] = 1;
    });
    expect(codePath(u)).toEqual(['unknown_field', '/' + String.fromCodePoint(0x1f600)]);
    const keys: any[] = [['records', 10], ['records', 2], ['records'], ['keys', 0]];
    expect([...keys].sort(compareDocumentOrder)).toEqual([keys[3], keys[2], keys[1], keys[0]]);
    expect(pointer(['a/b~c', 0])).toBe('/a~1b~0c/0');
    expect(checkRecordModel(5)).toEqual([{ code: 'invalid_field', path: '', severity: 'error' }]);
  });
});

describe('steps 3 to 13', () => {
  it('checks the hashes, the content and the signature', () => {
    const a = exampleA();
    const u = unsigned();
    const Z = '0'.repeat(64);
    const sv = a.integrity.signature.value;
    const m = (f: (r: any) => void, base: any = a) => {
      const r = clone(base);
      f(r);
      return r;
    };
    const cases: [any, [string, string] | [null, null]][] = [
      [
        m((r) => (r.transformation.parameters_hash = pel.EMPTY_HASH), u),
        ['parameters_hash_mismatch', '/transformation/parameters_hash'],
      ],
      [
        m((r) => (r.context.models_used = ['o'])),
        ['record_hash_mismatch', '/integrity/record_hash'],
      ],
      [
        m((r) => (r.integrity.signature.algorithm = 'ecdsa-p256')),
        ['unsupported_algorithm', '/integrity/signature/algorithm'],
      ],
      [
        m((r) => (r.integrity.signature.value = sv + '=')),
        ['malformed_signature', '/integrity/signature/value'],
      ],
      [
        m((r) => (r.integrity.signature.key_id = 'ed25519:' + 'A'.repeat(43))),
        ['unknown_key', '/integrity/signature/key_id'],
      ],
      [
        m((r) => (r.integrity.signature.signed_at = '2026-01-19T10:30:00.251Z')),
        ['signature_invalid', '/integrity/signature/value'],
      ],
      [m((r) => (r.integrity.signature.timestamp_token = 'A'.repeat(64))), [null, null]],
    ];
    for (const [value, expected] of cases) {
      expect(codePath(value)).toEqual(expected);
    }
    const mismatch = ['content_hash_mismatch', '/integrity/content_hash'];
    expect(codePath(a, KEY_FILE, { content: Buffer.from(CONTENT_A) })).toEqual([null, null]);
    expect(codePath(a, KEY_FILE, { content: CONTENT_A })).toEqual([null, null]);
    expect(codePath(a, KEY_FILE, { content: '' })).toEqual(mismatch);
    expect(codePath(a, KEY_FILE, { content: CONTENT_A + String.fromCharCode(0xd800) })).toEqual(
      mismatch,
    );
    const f = validateRecord(
      m((r) => (r.integrity.record_hash = 'sha256:' + Z)),
      KEY_FILE,
    );
    expect([f.recordHash, f.keyId]).toEqual([a.integrity.record_hash, KEY.key_id]);
    const t = validateRecord(
      m((r) => (r.timestamp_utc = 'x')),
      KEY_FILE,
    );
    expect([t.errorCode, t.recordHash, t.signed, t.keyId]).toEqual([
      'invalid_timestamp',
      pel.recordHash(m((r) => (r.timestamp_utc = 'x'))),
      false,
      KEY.key_id,
    ]);
    expect(validateRecord(m((r) => (r.integrity = 5))).recordHash).toBe(null);
  });
});

describe('never throws', () => {
  it('returns a report for hostile and random input', () => {
    const hostile = new Proxy(
      {},
      {
        ownKeys() {
          throw new Error('boom');
        },
      },
    );
    const getter = Object.defineProperty({}, 'cpl_version', {
      enumerable: true,
      get() {
        throw new Error('boom');
      },
    });
    let seed = 405;
    const rnd = (): number => {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      return seed / 2147483648;
    };
    const inputs: unknown[] = [hostile, getter, Symbol('s'), undefined, 7n];
    for (let i = 0; i < 2000; i++) {
      const b = Buffer.from(A_TEXT);
      for (let k = 0; k < 1 + Math.floor(rnd() * 4); k++) {
        b[Math.floor(rnd() * b.length)] = Math.floor(rnd() * 256);
      }
      inputs.push(b);
    }
    for (const input of inputs) {
      for (const report of [
        validateRecord(input, KEY_FILE),
        validateRecordBytes(input as any, KEY_FILE),
      ]) {
        const d = report.toDict();
        expect(typeof d.valid).toBe('boolean');
        expect(d.error_code === null).toBe(d.valid);
      }
    }
  });

  it('CPLRecord.fromJSON reports the parse codes of parseStrict', () => {
    const code = (text: string): unknown => {
      try {
        CPLRecord.fromJSON(text);
        return null;
      } catch (err) {
        expect(err).toBeInstanceOf(CPLRecordError);
        return [(err as CPLRecordError).code, (err as CPLRecordError).path];
      }
    };
    expect(code('['.repeat(257) + ']'.repeat(257))).toEqual(['limit_exceeded', '']);
    expect(code('{"a":9007199254740992}')).toEqual(['integer_out_of_range', '']);
    expect(code('{"a":"' + BS + 'ud800"}')).toEqual(['lone_surrogate', '']);
    expect(code('{"a":"' + String.fromCharCode(0xd800) + '"}')).toEqual(['invalid_json', '']);
    expect(code(A_TEXT)).toBe(null);
  });
});
