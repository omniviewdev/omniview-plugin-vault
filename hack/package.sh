#!/usr/bin/env bash
# Build the plugin and package one archive per platform for the marketplace.
#
#   hack/package.sh <version> [platform...]
#
# Writes dist/<plugin-id>-<os>_<arch>.tar.gz. Each archive holds plugin.yaml, README.md, bin/plugin and assets/icon.svg at its root: the manifest
# and the documentation before the larger platform file.
set -euo pipefail

PLUGIN_ID="$(sed -n 's/^id:[[:space:]]*//p' "$(dirname "$0")/../plugin.yaml" | head -n 1)"
if ! echo "$PLUGIN_ID" | grep -Eq '^[a-z0-9][a-z0-9-]*$'; then
  echo "invalid plugin ID '$PLUGIN_ID'" >&2
  exit 1
fi
VERSION="${1:?usage: hack/package.sh <version> [platform...]}"
VERSION="${VERSION#v}"
shift
if [ "$#" -eq 0 ]; then
  set -- darwin_arm64 darwin_amd64 linux_amd64 linux_arm64 windows_amd64
fi

cd "$(dirname "$0")/.."

rm -rf dist
for platform in "$@"; do
  os="${platform%%_*}"
  arch="${platform#*_}"
  ext=""
  if [ "$os" = "windows" ]; then ext=".exe"; fi

  stage="dist/stage/$platform"
  mkdir -p "$stage/bin" "$stage/assets"

  echo "Building $platform"
  GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 GOWORK=off GOFLAGS= \
    go build -trimpath -ldflags="-s -w" -o "$stage/bin/plugin$ext" ./pkg

  # The released version is the one asked for, not whatever plugin.yaml said at the time.
  sed -e "s/^version: .*/version: $VERSION/" plugin.yaml >"$stage/plugin.yaml"
  cp README.md "$stage/README.md"
  cp assets/icon.svg "$stage/assets/icon.svg"
  COPYFILE_DISABLE=1 tar -czf "dist/$PLUGIN_ID-$platform.tar.gz" -C "$stage" plugin.yaml README.md bin assets
done
rm -rf dist/stage

ls -lh dist
