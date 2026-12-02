#!/usr/bin/env bash
set -euo pipefail

mode="$1"
staged="$2"
existing="$(mktemp -d "$RUNNER_TEMP/hornet-release-assets.XXXXXX")"
created=false
if ! release="$(gh release view "$RELEASE_TAG" --json isDraft,assets)"; then
  test "$mode" = stage
  gh release create "$RELEASE_TAG" --verify-tag --draft \
    --title "$RELEASE_TAG" --notes "Exact reviewed artifacts from source $SOURCE_COMMIT. The signed operator approval and pinned hashes are attached."
  release="$(gh release view "$RELEASE_TAG" --json isDraft,assets)"
  created=true
fi
draft="$(jq -r '.isDraft' <<<"$release")"
if [ "$(jq '.assets | length' <<<"$release")" -gt 0 ]; then
  gh release download "$RELEASE_TAG" --dir "$existing"
fi

for file in "$existing/"*; do
  [ -e "$file" ] || continue
  name="${file##*/}"
  test -f "$staged/$name"
  cmp "$file" "$staged/$name"
done
for file in "$staged/"*; do
  name="${file##*/}"
  if [ ! -f "$existing/$name" ]; then
    if [ "$mode" != stage ] || [ "$draft" != true ]; then
      echo "GitHub release is missing a reviewed asset: $name" >&2
      exit 1
    fi
    gh release upload "$RELEASE_TAG" "$file"
  fi
done
if [ "$mode" = publish ] && [ "$draft" = true ]; then
  gh release edit "$RELEASE_TAG" --draft=false
elif [ "$created" = true ]; then
  echo 'Created GitHub draft for the reviewed assets.'
fi
