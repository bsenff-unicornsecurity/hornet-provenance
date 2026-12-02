# Publish the reviewed HORNET 1.0 bytes

Use the [separate manual workflow](../../.github/workflows/publish-reviewed-1.0.yml)
to promote the GitHub Actions RC3 candidate approved by AISOC from commit
`f26bb22277ea672324569bedfb6d39861a70e177`. Its [approval statement](reviewed-1.0.0.json)
pins the Git tree, original review ZIP, catalog, nine payload artifacts, and the
review evidence for each artifact and the catalog. The workflow
copies verified bytes without invoking any build or repackaging command.

## Rehearse without publishing

Updates to PR #5 trigger the read-only verification job. It downloads the
original RC3 artifact from GitHub Actions run 46931768361 and verifies the
approved source, digests and review receipts. The publication job requires
manual dispatch and cannot run on a pull request.

For manual dispatch and long-term staging, keep the original review ZIP as a GitHub release asset in separate maintainer
storage within this repository. Use a private draft and keep the staging
release distinct from the final `v1.0.0` release. Record the numeric asset ID.
The workflow downloads this asset by ID from the same repository and checks
the pinned ZIP digest before parsing any member. Only allowlisted files are
copied out.

To check the bytes locally:

```sh
python3 scripts/release/promote_reviewed_1_0.py stage \
  /path/to/original-review.zip /path/to/new-reviewed-output
(cd /path/to/new-reviewed-output && sha256sum --strict -c SHA256SUMS)
```

For a manual dry run, dispatch with `publish` false. The read-only job reads
the pinned original Actions artifact. GitHub withholds the private draft asset
from that job's read-only token. Provide `candidate_asset_id` for publication.
The separate protected publishing job downloads and verifies the exact draft
asset with its release-write token. It also requires
the public repository, `main`, production approval, and
`HORNET_REVIEWED_1_0_PUBLISH_ENABLED=true`. Keep `HORNET_RELEASE_ENABLED=false`
to keep the existing tag build workflow disabled.

## Independent approval

Configure the protected GitHub environment `release` for the `main` dispatch
branch, with an independent reviewer and self-approval and bypass disabled.
Protect the default branch and `v1.0.0` tag from unauthorized changes. The final
tag must already resolve to the exact reviewed commit. The workflow performs
that check before contacting a registry.

The operator independently checks the manifest, then signs the exact
`reviewed-1.0.0.json` file as a CPL artifact named `RELEASE-APPROVAL.json`.
The terminal record must be `human` / `operator` / `publish`, with
`signer_id=operator` under the approved production key. Stage the resulting
bundle and production PEL public keys as separate release assets in the same
repo. Record their asset IDs and pin the production key file's SHA-256 in the
protected `release` environment variable `HORNET_PRODUCTION_KEYS_SHA256`.
No private key enters GitHub. Keep the same key file and approval bundle when
retrying.

From an offline working directory containing the exact manifest (copied as
`RELEASE-APPROVAL.json`), use the installed CLI:

```sh
mkdir records
cat > approval-spec.json <<'JSON'
{
  "origin": {
    "producer_type": "human",
    "producer_id": "operator",
    "producer_version": "release-approval-v1",
    "execution_environment": "local"
  },
  "transformation": {"operation": "publish"},
  "content_file": "RELEASE-APPROVAL.json"
}
JSON
hornet-cpl emit --spec approval-spec.json --sign-key "$OPERATOR_PRIVATE_KEY" \
  --signer-id operator > approved-record.json
hornet-cpl bundle --subject approved-record.json --store records \
  --out operator-approval.json --name RELEASE-APPROVAL.json
hornet-cpl verify-chain --bundle operator-approval.json --keys "$PRODUCTION_PUBLIC_KEYS" \
  --artifact RELEASE-APPROVAL.json
```

## Registry and GitHub publication

- PyPI pending publisher maps `hornet-cpl` to owner
  `bsenff-unicornsecurity`, repository `hornet-provenance`, workflow
  `publish-reviewed-1.0.yml`, and environment `release`. That workflow uses
  trusted publishing and requests PyPI publish attestations.
  [PyPI trusted publishing](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/)
- npm's first upload takes a short-lived credential in the protected environment
  secret `HORNET_NPM_BOOTSTRAP_TOKEN`. Remove it after the first successful
  publish and configure npm trusted publishing for the workflow adopted for
  subsequent releases. RC3 was produced in GitHub Actions run 46931768361. The npm
  bootstrap command leaves npm provenance disabled because it runs in a
  separate promotion workflow. The signed build catalog and receipt bundles
  accompany the release.
  [npm trusted publishing prerequisites](https://docs.npmjs.com/cli/v11/commands/npm-trust/#prerequisites)
  [npm build provenance requirements](https://docs.npmjs.com/generating-provenance-statements/)
- Preflight checks existing registry bytes. A retry skips files already present
  with the exact digest and rejects conflicts before uploading missing files.
  The GitHub draft accepts only matching existing assets and missing approved
  assets. The workflow rechecks registries and draft bytes before undrafting.
  The Worker ZIP carries the deployable example. Worker deployment has its own
  approval and configuration.

The workflow's PyPI attestations describe publication. The signed CPL
catalog records the two matching builds, and the source CI is identified
in the release approval manifest. The release page gives the production
public-key fingerprint and original review ZIP digest. Verify the operator
approval with `PRODUCTION-KEYS.json` and the signed build catalog with
`review-keys.json`.
