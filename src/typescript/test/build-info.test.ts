/**
 * Tests for buildInfo and the legacy key identifier helpers (legacyKeyId,
 * TrustStore.findLegacy; PEL 4.2 note).
 */

import * as fs from 'fs';
import * as path from 'path';
import { buildInfo } from '../src/build';
import { keyIdFor, legacyKeyId } from '../src/signing';
import { loadKeyFile } from '../src/trust';
import { TrustStore } from '../src/trust';

const TEST1_PUBLIC = '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo';
const TEST2_PUBLIC = 'PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw';

describe('buildInfo', () => {
  it('has the documented shape', () => {
    const info = buildInfo();
    expect(Object.keys(info).sort()).toEqual(
      ['commit', 'cpl_version', 'implementation', 'sdk_version'].sort(),
    );
    expect(info.implementation).toBe('typescript');
    expect(info.sdk_version).toBe(
      JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8')).version,
    );
    expect(info.cpl_version).toBe('0.2');
    expect(info.commit === null || /^[0-9a-f]{40}$/.test(info.commit)).toBe(true);
  });
});

describe('legacy key identifiers', () => {
  it('legacyKeyId is the v0.1 prefix', () => {
    expect(keyIdFor(TEST1_PUBLIC)).toBe('ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk');
    expect(legacyKeyId(TEST1_PUBLIC)).toBe('ed25519:If4x36FUomFia_hU');
    expect(keyIdFor(TEST1_PUBLIC).startsWith(legacyKeyId(TEST1_PUBLIC))).toBe(true);
  });

  it('findLegacy maps a registry row forward', () => {
    const store = loadKeyFile(
      JSON.stringify([
        { key_id: keyIdFor(TEST1_PUBLIC), algorithm: 'ed25519', public_key: TEST1_PUBLIC },
        { key_id: keyIdFor(TEST2_PUBLIC), algorithm: 'ed25519', public_key: TEST2_PUBLIC },
      ]),
    );
    expect(store.findLegacy(legacyKeyId(TEST2_PUBLIC)).map((k) => k.keyId)).toEqual([
      keyIdFor(TEST2_PUBLIC),
    ]);
    expect(store.findLegacy('ed25519:AAAAAAAAAAAAAAAA')).toEqual([]);
    expect(new TrustStore().findLegacy(legacyKeyId(TEST1_PUBLIC))).toEqual([]);
  });
});
