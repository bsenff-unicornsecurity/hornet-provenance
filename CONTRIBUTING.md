# Contributing to HORNET CPL Framework

Thank you for your interest in the HORNET CPL Framework. This document explains how to
set up a development environment, what conventions to follow, and how specification
changes are proposed.

## Developer Certificate of Origin (DCO)

All contributions must be signed off with the DCO. Sign off each commit with:

```
git commit -s
```

This appends a `Signed-off-by:` line with your name and email, certifying that you have
the right to submit the work and agree to the
[Developer Certificate of Origin](https://developercertificate.org/). Commits without a
sign-off are not accepted.

## Development setup

### Python

From the repository root:

```
pip install -e 'src/python[dev,sign]'
pytest tests/python
```

The Python core is stdlib only; `cryptography` is pulled in via the `sign` extra.
`HCPL_PY` (if set) points at a prepared interpreter with the dev tools installed; do
not `pip install` into the system interpreter.

### TypeScript

From the repository root:

```
cd src/typescript && npm ci && npm run build && npm test && npm run lint && npm run format:check
```

TypeScript uses `node:crypto` only, with no other runtime dependencies.

## Normative specifications

`docs/specs/CPL.md` and `docs/specs/PEL.md` are the **normative** specifications.
When code and spec disagree, the spec wins. The conformance vectors under
`test-vectors/` are the executable definition of correctness: a change is correct when
all vectors still pass (and new vectors are added for new behaviour).

## Proposing a specification change

1. Open a GitHub issue first, using the *spec change* issue template. Describe the
   motivation, the affected sections of CPL/PEL, the compatibility impact, and the test
   vectors that would cover the change.
2. The specification is changed **before** the code. A code change that alters behaviour
   covered by the spec must land only after (or together with) the spec change.

## Coding conventions

- Python: `black` (line length 100), `ruff`, `mypy` strict; type hints and docstrings
  on public API.
- TypeScript: strict mode, `prettier`, `eslint`. JSDoc on exports.
- SHA-256 everywhere, formatted as `sha256:` followed by 64 lowercase hex characters.
- Keep diffs minimal; do not reformat files you are not otherwise changing.
