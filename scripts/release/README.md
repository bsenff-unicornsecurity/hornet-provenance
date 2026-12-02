# Release scripts

## Pre-release audit

`prerelease_audit.py` runs the pre-release checklist against the committed
state of the repository. Unless `--in-place` is given, it clones the
repository's committed HEAD into a temporary directory (a clean clone, so
uncommitted and untracked files never count) and runs the checks in that
clone. Each check prints one line, `PASS`, `FAIL` or `SKIP`, the check name
and a detail:

```bash
python scripts/release/prerelease_audit.py
```

Exit status: `0` when nothing failed, `1` when any check failed, `2` on a
usage error (an unknown check name) or when the clone fails. With `--keep`
the temporary clone is kept and its path is printed.

| Check | What it runs | Network |
| --- | --- | --- |
| guard | the internal-name scrub guard: `grep -rEn -f .github/internal-names.regex` with the CI guard job's exclusions; any hit fails | none |
| links | relative Markdown links in git-tracked `*.md` files (outside `planning/`); a missing plain filename fails, and an anchor into a `.md` file must match a heading slug | none |
| vectors-python | the Python conformance vectors: `pytest tests/python/test_vectors.py` | none |
| provenance | `hornet-cpl verify` for every `provenance/records/*.json` record and `verify-chain` for every `provenance/bundles/*.provenance.json` bundle against `provenance/keys.json` (skips while none exist) | none |
| wheel | builds the Python wheel, runs `scripts/check_wheel.py` on it, installs it in a fresh virtual environment, and runs the top-level README.md quickstart blocks against the installed package | none when setuptools >= 77 is installed |
| npm | `npm ci`, `npm run build` and `npm run test:pack` in `src/typescript` (the pack smoke test installs the tarball in a temp project and runs the TS quickstart) | `npm ci` |
| vectors-ts | the TypeScript conformance vectors: `npx jest vector` in `src/typescript` | `npm ci` |
| interop | the cross-language runners `tests/interop/run_interop.py` and `tests/interop/run_emit_interop.py` | `npm ci` |
| demos | `demos/multi-agent/pipeline.py --out <tmp>`, `demos/tamper/campaign.py`, and a check that `demos/tamper/RESULTS.md` is current | none |

Options:

- `--only NAMES` run only these checks (comma separated)
- `--skip NAMES` skip these checks (comma separated)
- `--repo PATH` audit another checkout (default: this repository)
- `--in-place` audit the working tree instead of a clean clone of HEAD
- `--keep` keep the temporary clone and print its path
- `--list` print the check names, one per line, and exit

A fast offline subset:

```bash
python scripts/release/prerelease_audit.py --only guard,links,vectors-python
```

The interpreter that runs the script runs the Python checks: the clone's
`src/python` is put on `PYTHONPATH`, so that interpreter needs `pytest` and
`cryptography` (the `sign` extra).


## Private release candidate

Build with Linux x86-64, Python 3.12, Node 22.14.0 and npm 10.9.2.
Install the requirements in `candidate-requirements.txt`; for receipt
signing also install `candidate-signing-requirements.txt` with
`--require-hashes --only-binary=:all:`. Run from a clean checkout.

```sh
python scripts/release/build_candidate.py --out /tmp/first
TZ=America/Phoenix python scripts/release/build_candidate.py --out /tmp/second
diff -rq /tmp/first /tmp/second
python scripts/release/build_candidate.py --out /tmp/hornet-1.0-rc2 --sign-kit
```

The reproducibility comparison covers the manifest, both source ZIPs, the
wheel, sdist, npm tarball, Worker, walkthrough, SBOM, and digest notes.
The signing step creates fresh review receipts and a separate
`.anchor.json` with the kit digest and review-key fingerprint. Provide
those two values through an authenticated channel outside the ZIP. This
review key has no authority to approve a stable release.

The `Build private release candidate` Actions workflow compares builds,
verifies the signed kit's payload against those builds, and can attest the
ZIP and the separate anchor. Private-repository attestations depend on the
repository's GitHub plan and explicit `HORNET_PRIVATE_ATTESTATIONS` enablement.
The workflow uploads review artifacts and never publishes a release.
The stable publication workflow requires separate approval.
