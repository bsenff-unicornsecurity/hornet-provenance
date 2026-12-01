/**
 * Canonical output is always accepted input (PEL 2.2 rule 4, 2.3, 2.4).
 *
 * JCS writes every number of magnitude above 2^53-1 and below 1e21 as an
 * integer literal, and rule 4 rejects such a literal. So rule 4 applies to
 * the parsed value: `1e16` or `9007199254740992.0` is integer_out_of_range at
 * parse time, at the value level and in the canonicalizer, and no SDK can
 * emit a record whose own JCS bytes fail verification (PEL 2.3).
 */

import { CPLEmitter } from '../src/emitter';
import * as pel from '../src/pel';
import { PELError } from '../src/signing';
import { loadKeyFile } from '../src/trust';
import { checkValue, parseStrict, validateRecord, validateRecordBytes } from '../src/validator';

// Integral doubles whose canonical form is an out-of-range integer literal.
const OUT_OF_RANGE = [
  '[9007199254740992.0,1e16]',
  '{"n":1e16}',
  '[-1e20]',
  '[1.5e16]',
  '[9.999999999999999e20]',
  '[9007199254740991.5]',
];

// Accepted documents at the edges of the range.
const IN_RANGE = [
  '[9007199254740991.0]',
  '[-9007199254740991e0]',
  '[1e21]',
  '[4503599627370495.5]',
  '[0.5]',
];

function emit(providerSpecific: Record<string, unknown>): Record<string, unknown> {
  return new CPLEmitter('local')
    .emit({
      producerType: 'local_llm',
      producerId: 'm',
      operation: 'generate',
      content: 'out',
      parameters: { provider_specific: providerSpecific },
    })
    .toDict() as Record<string, unknown>;
}

describe('canonical output re-parses', () => {
  it.each(IN_RANGE)('%s', (text) => {
    const canonical = pel.canonicalize(parseStrict(text));
    expect(pel.canonicalize(parseStrict(canonical))).toEqual(canonical);
  });
});

describe('an integral double out of range is integer_out_of_range', () => {
  it.each(OUT_OF_RANGE)('%s', (text) => {
    expect(() => parseStrict(text)).toThrow(PELError);
    try {
      parseStrict(text);
    } catch (err) {
      expect((err as PELError).code).toBe('integer_out_of_range');
    }
  });

  it.each([1e16, -1e20, 9007199254740992, 9.999999999999999e20])('value %d', (value) => {
    expect(checkValue({ n: value })).toBe('integer_out_of_range');
    expect(() => pel.canonicalize({ n: value })).toThrow(RangeError);
  });

  it('in a key file', () => {
    expect(() => loadKeyFile('[{"n":1e16}]')).toThrow(/outside/);
  });
});

describe('emitted records', () => {
  it('verify from their own JCS bytes', () => {
    const record = emit({ n: 9007199254740991 });
    expect(validateRecordBytes(pel.canonicalize(record)).toDict()).toMatchObject({ valid: true });
  });

  it('refuse an integral double out of range', () => {
    expect(() => emit({ n: 1e16 })).toThrow(RangeError);
  });
});

describe('value-level and text-level validation agree', () => {
  it('on an integral double out of range', () => {
    const record = emit({ n: 1 });
    const text = pel.canonicalize(record).toString('utf8').replace('{"n":1}', '{"n":1e16}');
    (
      (record.transformation as Record<string, Record<string, Record<string, unknown>>>).parameters
        .provider_specific as Record<string, unknown>
    ).n = 1e16;
    const byValue = validateRecord(record).toDict();
    expect(byValue).toMatchObject({ error_code: 'integer_out_of_range' });
    expect(validateRecordBytes(text).toDict()).toEqual(byValue);
  });
});
