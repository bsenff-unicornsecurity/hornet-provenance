import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pel, verifyBundle } from '../src/core';

interface Fixture {
  id: string;
  terminal_record_id: string;
  record_count: number;
  files: Record<string, string>;
}

const root = join(__dirname, '..', '..', '..', 'tests', 'compatibility', 'v0.2');
const manifest = JSON.parse(readFileSync(join(root, 'MANIFEST.json'), 'utf8')) as {
  fixtures: Fixture[];
};

test.each(manifest.fixtures)('verifies frozen v0.2 fixture $id', (fixture) => {
  const read = (name: string) => readFileSync(join(root, fixture.id, name));
  for (const [name, expected] of Object.entries(fixture.files)) {
    expect(pel.hashBytes(read(name))).toBe(expected);
  }

  const bundle = read('bundle.json');
  const keys = read('public-keys.json');
  const artifact = read('artifact.json');
  const report = verifyBundle(bundle, keys, { artifact });
  expect(report.valid && report.artifactChecked).toBe(true);
  expect(report.records).toHaveLength(fixture.record_count);
  expect(report.records.every((record) => record.signed === true)).toBe(true);
  expect(report.records.at(-1)?.record_id).toBe(fixture.terminal_record_id);
  expect(pel.canonicalize(report.toDict())).toEqual(read('report.json'));
  const changed = Buffer.concat([artifact, Buffer.from('\n')]);
  expect(verifyBundle(bundle, keys, { artifact: changed }).errorCode).toBe('artifact_mismatch');
  expect(verifyBundle(bundle, '[]', { artifact }).errorCode).toBe('unknown_key');
});
