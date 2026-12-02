# AISOC compatibility probe

AISOC regenerated this synthetic stand-in for its December 1, 2026 Worker
probe with the historical TypeScript SDK at `a8d045d`. It uses three signed
receipts, fixed record IDs and timestamps, and a one-time non-extractable
WebCrypto Ed25519 key. The artifact contains synthetic case data.

The signed bundle, artifact and public key preserve the shuttle bytes. The
shuttle's `case-report.json` is stored as `artifact.json`. The canonical
`report.json` omits the CLI's final newline. The fixture manifest pins all
four files. The generator is included for reference. Running it creates a
fresh signing key and different bundle bytes.

Verify with `hornet-cpl verify-chain --bundle bundle.json --keys public-keys.json
--artifact artifact.json --json` and expect a valid artifact check. Changing
the artifact gives `artifact_mismatch`. An empty trust list gives `unknown_key`.
