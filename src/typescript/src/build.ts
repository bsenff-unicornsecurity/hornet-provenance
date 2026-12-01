/**
 * Build identification of the TypeScript SDK (docs/FORMATS.md, "Build
 * information").
 *
 * {@link buildInfo} names the implementation, the SDK and CPL versions and
 * the git commit the package was built from. The commit is recorded when the
 * package is built (`scripts/build-info.mjs` writes `dist/build-info.json`),
 * so comparing it with the Python and Rust SDKs tells a stale build from a
 * current one.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { CPL_VERSION } from './types';

/** The implementation name reported by {@link buildInfo}. */
export const IMPLEMENTATION = 'typescript';

/** What {@link buildInfo} returns. */
export interface BuildInfo {
  /** Always `typescript`. */
  implementation: string;
  /** The package version. */
  sdk_version: string;
  /** The CPL version implemented. */
  cpl_version: string;
  /** The 40-hex commit the package was built from, or null when unknown. */
  commit: string | null;
}

/** The commit recorded at build time, or null when missing or invalid. */
function recordedCommit(): string | null {
  try {
    const data = JSON.parse(fs.readFileSync(path.join(__dirname, 'build-info.json'), 'utf8'));
    const commit = data !== null && typeof data === 'object' ? data.commit : null;
    return typeof commit === 'string' && /^[0-9a-f]{40}$/.test(commit) ? commit : null;
  } catch {
    return null;
  }
}

/**
 * Return `{implementation, sdk_version, cpl_version, commit}`.
 *
 * @returns the build information; `commit` is the 40-hex commit recorded
 *   when the package was built, or null when it cannot be determined
 */
export function buildInfo(): BuildInfo {
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8')) as {
    version: string;
  };
  return {
    implementation: IMPLEMENTATION,
    sdk_version: pkg.version,
    cpl_version: CPL_VERSION,
    commit: recordedCommit(),
  };
}
