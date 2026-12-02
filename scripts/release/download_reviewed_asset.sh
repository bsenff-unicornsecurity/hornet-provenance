#!/usr/bin/env bash
set -euo pipefail

asset_id="$1"
output="$2"
[[ "$asset_id" =~ ^[1-9][0-9]{0,19}$ ]] || { echo 'Invalid GitHub release asset ID' >&2; exit 1; }
gh api -H 'Accept: application/octet-stream' "repos/$GITHUB_REPOSITORY/releases/assets/$asset_id" > "$output"
test -s "$output"
