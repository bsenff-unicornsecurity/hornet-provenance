/**
 * Conformance of the TypeScript SDK to the CPL/PEL v0.2 vector corpus
 * (test-vectors/v0.2). Every vector listed in MANIFEST.json is one test: the
 * file's sha256 must match the manifest, and the SDK must reproduce `expected`
 * exactly (canonical bytes or parse code for pel/, the PEL 5.3 result for
 * record/, the CPL 4.6 report for chain/). A missing corpus fails the suite.
 */

import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { verifyBundle } from '../src/chain';
import * as pel from '../src/pel';
import { PELError } from '../src/signing';
import { parseStrict, validateRecordBytes } from '../src/validator';

const CORPUS = path.join(__dirname, '..', '..', '..', 'test-vectors', 'v0.2');

interface Entry {
  id: string;
  kind: 'pel' | 'record' | 'chain';
  polarity: 'positive' | 'negative';
  path: string;
  sha256: string;
}

const MEMBERS: Record<string, string[]> = {
  pel: ['id', 'description', 'input', 'expected'],
  record: ['id', 'description', 'input', 'keys', 'content', 'require_signature', 'expected'],
  chain: ['id', 'description', 'bundle', 'keys', 'artifact', 'limits', 'expected'],
};

/** Optional members, each written just before `expected` when present. */
const OPTIONAL_MEMBERS: Record<string, string[]> = {
  pel: [],
  record: [],
  chain: ['accept_profiles'],
};

/** The expected member list of a vector: the base members plus the optional ones it has. */
function members(kind: string, actual: string[]): string[] {
  const base = MEMBERS[kind];
  const extra = actual.filter(
    (name) => !base.includes(name) && OPTIONAL_MEMBERS[kind].includes(name),
  );
  return [...base.slice(0, -1), ...extra, ...base.slice(-1)];
}

// Read at load time: a missing corpus throws here and fails the suite.
const MANIFEST = JSON.parse(fs.readFileSync(path.join(CORPUS, 'MANIFEST.json'), 'utf8'));
const ENTRIES: Entry[] = MANIFEST.vectors;

/** Decode a byte-string object ({utf8} or {base64}); null stays null. */
function bytes(value: any): Buffer | null {
  if (value === null) {
    return null;
  }
  expect(Object.keys(value)).toHaveLength(1);
  return typeof value.utf8 === 'string'
    ? Buffer.from(value.utf8, 'utf8')
    : Buffer.from(value.base64, 'base64');
}

function result(kind: string, v: any): unknown {
  if (kind === 'pel') {
    try {
      const canonical = pel.canonicalize(parseStrict(bytes(v.input) as Buffer));
      return { canonical_hex: canonical.toString('hex'), error_code: null };
    } catch (err) {
      if (err instanceof PELError) {
        return { canonical_hex: null, error_code: err.code };
      }
      throw err;
    }
  }
  if (kind === 'record') {
    return validateRecordBytes(bytes(v.input) as Buffer, bytes(v.keys), {
      content: bytes(v.content),
      requireSignature: v.require_signature,
    }).toDict();
  }
  return verifyBundle(bytes(v.bundle), bytes(v.keys), {
    artifact: bytes(v.artifact),
    limits: v.limits,
    acceptProfiles: v.accept_profiles,
  }).toDict();
}

describe('conformance vectors v0.2', () => {
  it('MANIFEST.json lists every vector file', () => {
    expect(MANIFEST.cpl_version).toBe('0.2');
    const onDisk: string[] = [];
    for (const kind of ['pel', 'record', 'chain']) {
      for (const polarity of ['positive', 'negative']) {
        const dir = path.join(CORPUS, kind, polarity);
        for (const name of fs.readdirSync(dir)) {
          onDisk.push(`${kind}/${polarity}/${name}`);
        }
      }
    }
    expect(ENTRIES.map((e) => e.path).sort()).toEqual(onDisk.sort());
    const counts: Record<string, number> = {};
    for (const e of ENTRIES) {
      counts[`${e.kind}/${e.polarity}`] = (counts[`${e.kind}/${e.polarity}`] ?? 0) + 1;
    }
    expect(counts).toEqual(MANIFEST.counts);
    expect(new Set(ENTRIES.map((e) => e.id)).size).toBe(ENTRIES.length);
  });

  it.each(ENTRIES.map((e) => [e.id, e] as const))('%s', (id, entry) => {
    const raw = fs.readFileSync(path.join(CORPUS, entry.path));
    expect('sha256:' + createHash('sha256').update(raw).digest('hex')).toBe(entry.sha256);
    const vector = JSON.parse(raw.toString('utf8'));
    expect(entry.path).toBe(`${entry.kind}/${entry.polarity}/${id}.json`);
    expect(Object.keys(vector)).toEqual(members(entry.kind, Object.keys(vector)));
    expect(vector.id).toBe(id);
    expect(vector.expected.error_code === null).toBe(entry.polarity === 'positive');
    const got = result(entry.kind, vector);
    expect(pel.canonicalize(got).toString('utf8')).toBe(
      pel.canonicalize(vector.expected).toString('utf8'),
    );
  });
});
