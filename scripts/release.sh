#!/usr/bin/env bash
# Build the plugin for each platform of the marketplace and pack one archive per platform with `ov plugin pack`. A person runs it; it publishes nothing.
#
#   scripts/release.sh <version> [platform...]
#
# Writes dist/<plugin-id>-<os>_<arch>.tar.gz. The platforms must include this machine's: `ov` runs that binary to read what the plugin registers.
set -euo pipefail

VERSION="${1:?usage: scripts/release.sh <version> [platform...]}"
VERSION="${VERSION#v}"
shift
if [ "$#" -eq 0 ]; then
  set -- darwin_arm64 darwin_amd64 linux_amd64 linux_arm64 windows_amd64
fi

cd "$(dirname "$0")/.."
export GOWORK=off GOFLAGS=

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The ov of the SDK the plugin is built with (tools/ov).
go -C tools/ov build -o "$work/ov" github.com/omniviewdev/plugin-sdk/cmd/ov

for platform in "$@"; do
  os="${platform%%_*}"
  arch="${platform#*_}"
  ext=""
  if [ "$os" = "windows" ]; then ext=".exe"; fi

  echo "Building $platform"
  GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$work/bin/$platform/plugin$ext" ./pkg
done

rm -rf dist
"$work/ov" plugin pack --dir . --binaries "$work/bin" --out dist --version "$VERSION"
ls -lh dist
