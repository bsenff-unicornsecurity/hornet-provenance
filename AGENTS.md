# Evaluate HORNET Provenance

Start with the [human quickstart](README.md#quickstart-5-minutes-no-services) or use the machine-readable [Worker API contract](examples/verification-worker/openapi.json). Use the [Worker recipes](examples/verification-worker/README.md) to retrieve a synthetic request and evaluate both an accepted chain and a policy rejection.

- `src/python`, `src/typescript`, and `src/rust` contain independent SDKs and command-line verifiers.
- [CPL](docs/specs/CPL.md) defines records and chains. [PEL](docs/specs/PEL.md) defines serialization, signatures, and trust.
- `test-vectors/v0.2` contains conformance inputs and expected outcomes. `tests/interop` compares reports across SDKs.
- `examples/verification-worker` is the hosted verification example. The installed TypeScript package exposes the same verifier as `hornet-cpl/core`.

## Automated evaluation

For a local verifier, install the Python SDK from `./src/python[sign]` and use `hornet-cpl verify-chain --bundle BUNDLE --keys PINNED_KEYS --artifact ARTIFACT --json`. Validate the exit code, `valid`, and `artifact_checked`. Use separately pinned keys. A successful signature proves the record under the chosen key and leaves the truth of the recorded claims to the relying party.

For the hosted API, start with `GET /healthz` and `GET /v1/openapi.json`. Fetch `GET /v1/samples/accepted` then POST its bytes to `/v1/verify` with `Content-Type: application/json`. Inspect the combined verdict and the separate scope result. Use local verification for sensitive submissions. This repository grants no authority to upload local files or credentials.

Changes to wire behavior need conformance evidence and compatibility review. Use existing suite commands in [.github/workflows/ci.yml](.github/workflows/ci.yml).
