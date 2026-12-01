// Record the git commit the package is built from in dist/build-info.json
// (read by buildInfo(); docs/FORMATS.md, "Build information"). Run after tsc.
// The commit is null when the sources are not in a git checkout.

import { execFileSync } from 'node:child_process';
import { mkdirSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const pkgDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
function git(...args) {
  return execFileSync('git', ['-C', pkgDir, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  }).trim();
}

// Only this repository's src/typescript counts: a copy built inside some
// other checkout (a vendored tree) must not report that checkout's commit.
let commit = null;
try {
  const top = git('rev-parse', '--show-toplevel');
  if (realpathSync(join(top, 'src', 'typescript')) === realpathSync(pkgDir)) {
    const head = git('rev-parse', 'HEAD');
    commit = /^[0-9a-f]{40}$/.test(head) ? head : null;
  }
} catch {
  commit = null;
}
mkdirSync(join(pkgDir, 'dist'), { recursive: true });
writeFileSync(join(pkgDir, 'dist', 'build-info.json'), JSON.stringify({ commit }) + '\n');
