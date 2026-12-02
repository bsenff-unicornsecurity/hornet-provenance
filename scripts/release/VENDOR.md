# Reproducible vendor artifacts

Run this from a HORNET checkout with Python 3.10 or newer and Git. The npm
build uses Linux, Node 22.14.0, and npm 10.9.2. Dependency versions and
integrity checks come from the committed package lock. npm needs access to
the registry or an appropriate cache to install the locked dependencies.
The builder rejects other Node and npm versions, including newer patch builds,
because the output needs to be reproducible byte for byte. Install Node 22.14.0
using the [official Node release](https://nodejs.org/en/blog/release/v22.14.0)
or your version manager. Verify `node --version` prints `v22.14.0` and
`npm --version` prints `10.9.2` before starting.

```sh
commit=$(git rev-parse HEAD)
python3 scripts/release/vendor_snapshot.py build "$commit" --out /tmp/hcpl-first
python3 scripts/release/vendor_snapshot.py build "$commit" --out /tmp/hcpl-second
cmp /tmp/hcpl-first/hornet-cpl-vendor-*.zip /tmp/hcpl-second/hornet-cpl-vendor-*.zip
cmp /tmp/hcpl-first/hornet-cpl-*.tgz /tmp/hcpl-second/hornet-cpl-*.tgz
```

Use independent output directories. The builder reads Git blobs from the
resolved commit and filters them through a source allowlist. The ZIP uses a
short, fixed `hcpl` root, sorted entries, fixed timestamps and portable file
modes. Its stored entries avoid a compressor-dependent ZIP digest.
The npm tarball embeds the same commit in its build metadata. It appears
both in the output directory and under `hcpl/packages/`.

The release workflow builds these files from the reviewed tag and includes
the ZIP, npm tarball, and `VENDOR-RELEASE.md` in the release assets. The notes
contain the exact source commit and
the SHA-256 digests of the archive, extracted manifest and npm tarball. For a
source-only local build with no npm install, append `--source-only`.

## Consumer verification

Obtain the published digests from the approved release channel. Verify the ZIP
digest before extracting, then run the verifier on the directory before
installing dependencies or generating files inside it. Running a verifier
from an independently trusted checkout keeps the archive's code outside
this check.

```sh
python3 scripts/release/vendor_snapshot.py verify /path/to/hcpl --manifest-sha256 sha256:<manifest-digest>
```

Without a pinned manifest digest, the checker still detects file inventory
and byte mismatches against the supplied manifest. It relies on the
independently obtained digest for authenticity. Verify the tarball digest
before installing the local package from the application directory.

```sh
npm install --ignore-scripts /path/to/hcpl/packages/hornet-cpl-<version>.tgz
node -e "console.log(require('hornet-cpl/core').CPL_VERSION)"
```

The TypeScript tarball carries built JavaScript and declarations, including
the `hornet-cpl/core` subpath. For offline bundle verification, install the
included Python SDK and its signing dependencies while they are available.
Then run the SDK CLI with the artifact and independently provisioned keys.

```sh
python3 -m pip install '/path/to/hcpl/src/python[sign]'
hornet-cpl verify-chain --bundle artifact.provenance.json --keys trusted-keys.json --artifact artifact.json --json
```
