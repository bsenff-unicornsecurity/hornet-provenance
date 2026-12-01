# Proof demos

Runnable demonstrations behind the claims in [docs/CLAIMS.md](../docs/CLAIMS.md)
(card HCPL-05-5). They need the Python SDK with its `sign` extra and nothing else, and
they run offline.

| Demo | What it shows | Run |
|---|---|---|
| [multi-agent/](multi-agent/) | A five-step AI pipeline (retrieve → generate → summarize → review → human approve) emits a signed record per step. The bundle for the published artifact verifies offline with only the bundle, a key file and the artifact, and no prompt text is stored. | `python demos/multi-agent/pipeline.py` |
| [tamper/](tamper/) | 817 mutations of that bundle. Every mutation that must be detected is detected, with its error code, and the few that the spec accepts by design are listed with the reason. The table is [tamper/RESULTS.md](tamper/RESULTS.md). | `python demos/tamper/campaign.py` |
| [offline-verify/](offline-verify/) | The multi-agent bundle verifies with `hornet-cpl verify-chain --artifact` in the Python, TypeScript and Rust CLIs with networking blocked, byte-identical reports, a one-bit change to the artifact fails in all three. | `python demos/offline-verify/verify_offline.py` |

They run in `tests/python/test_demos.py` (offline-verify with the Python CLI,
plus TypeScript when the SDK is built) and in the CI `demos` job (all three
CLIs). The offline-verify demo also needs Node.js with the TypeScript SDK
built and cargo for the Rust CLI.
