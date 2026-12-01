import { DEFAULT_LIMITS, verifyBundle, type ChainReport, type VerifyBundleOptions } from './chain';
import type { CPLRecord } from './record';
import { RECORD_ID_PATTERN } from './types';
import { parseStrict } from './validator';

/** Application convention for the export's declared receipt inventory. */
export const EXPORT_INVENTORY = 'x-hcpl-export-inventory';

export interface InventoryEntry {
  readonly record_id: string;
  readonly record_hash: string;
}

interface InventoryResult {
  readonly errorCode: 'invalid_inventory' | 'inventory_mismatch' | null;
  readonly missing: readonly string[];
  readonly extra: readonly string[];
  readonly hashMismatch: readonly string[];
}

/** Capture the expected ancestor IDs and hashes before creating the export receipt. */
export function buildExportInventory(records: readonly CPLRecord[]): InventoryEntry[] {
  const entries = records.map((record) => ({
    record_id: record.record_id,
    record_hash: record.integrity.record_hash,
  }));
  if (new Set(entries.map((entry) => entry.record_id)).size !== entries.length) {
    throw new RangeError('duplicate record in export inventory');
  }
  return entries.sort((a, b) =>
    a.record_id < b.record_id ? -1 : a.record_id > b.record_id ? 1 : 0,
  );
}

function readInventory(
  value: unknown,
  terminalId: string,
  max: number,
): Map<string, string> | null {
  if (!Array.isArray(value) || value.length > max) return null;
  const expected = new Map<string, string>();
  for (const item of value as unknown[]) {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) return null;
    const { record_id, record_hash } = item as Partial<InventoryEntry>;
    if (
      Object.keys(item).length !== 2 ||
      typeof record_id !== 'string' ||
      !RECORD_ID_PATTERN.test(record_id) ||
      record_id === terminalId ||
      expected.has(record_id) ||
      typeof record_hash !== 'string' ||
      !/^sha256:[0-9a-f]{64}$/.test(record_hash)
    ) {
      return null;
    }
    expected.set(record_id, record_hash);
  }
  return expected;
}

/**
 * Verify CPL and require the signed export's declared inventory to match its ancestry.
 * The inventory is evidence of what the producer declared for this case revision.
 */
export function verifyExportInventory(
  bundle: Uint8Array,
  trust: unknown,
  options: Pick<VerifyBundleOptions, 'artifact' | 'limits'> = {},
): { valid: boolean; chain: ChainReport; inventory: InventoryResult | null } {
  if (!(bundle instanceof Uint8Array)) throw new TypeError('export bundle must be bytes');
  const { artifact, limits } = options;
  const verificationOptions = { artifact, limits };
  const maxBytes = limits?.max_bundle_bytes ?? DEFAULT_LIMITS.max_bundle_bytes;
  // Do not allocate a snapshot of an input already over the verifier's limit.
  if (bundle.byteLength > maxBytes) {
    return {
      valid: false,
      chain: verifyBundle(bundle, trust, verificationOptions),
      inventory: null,
    };
  }
  const bytes = Buffer.from(bundle);
  const chain = verifyBundle(bytes, trust, verificationOptions);
  if (!chain.valid) return { valid: false, chain, inventory: null };

  const { records } = parseStrict(bytes, chain.limits.max_nesting_depth) as {
    records: (InventoryEntry & {
      integrity: { record_hash: string };
      extensions?: Record<string, unknown>;
    })[];
  };
  const terminal = records[records.length - 1];
  const expected = readInventory(
    terminal.extensions?.[EXPORT_INVENTORY],
    terminal.record_id,
    chain.limits.max_records - 1,
  );
  if (expected === null || chain.records.at(-1)?.signed !== true) {
    return {
      valid: false,
      chain,
      inventory: { errorCode: 'invalid_inventory', missing: [], extra: [], hashMismatch: [] },
    };
  }

  const actual = new Map(
    records.slice(0, -1).map((item) => [item.record_id, item.integrity.record_hash]),
  );
  const missing = [...expected.keys()].filter((id) => !actual.has(id)).sort();
  const extra = [...actual.keys()].filter((id) => !expected.has(id)).sort();
  const hashMismatch = [...expected.keys()]
    .filter((id) => actual.has(id) && expected.get(id) !== actual.get(id))
    .sort();
  const valid = missing.length + extra.length + hashMismatch.length === 0;
  return {
    valid,
    chain,
    inventory: { errorCode: valid ? null : 'inventory_mismatch', missing, extra, hashMismatch },
  };
}
