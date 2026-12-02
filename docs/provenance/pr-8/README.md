# CPL contribution record for PR #8

The operator signed the contribution statement for [the README heading change](https://github.com/bsenff-unicornsecurity/hornet-provenance/pull/8). The statement binds the PR commit, the approved RC3 ZIP digest, and the verification checks. It credits Sol 6.2 for the contribution. The signature verifies the operator's statement, and the model attribution is recorded in the statement as maintainer-requested credit.

Download the three JSON files in this directory. Compare the public-key file digest to the production fingerprint from a trusted release source, then verify the bundle using Hornet CPL.

    sha256sum PRODUCTION-KEYS.json
    hornet-cpl verify-chain \
      --bundle PR-8-CONTRIBUTION.json.provenance.json \
      --keys PRODUCTION-KEYS.json \
      --artifact PR-8-CONTRIBUTION.json --json

The expected key file SHA-256 is 056ceffb1ea0f870f0e40c0d1ea7f5a993f39ea4f88dc5705a4d27b532f5393c. The verification report should show true for valid, artifact_checked, and records[0].signed.
