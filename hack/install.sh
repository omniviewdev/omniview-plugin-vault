#!/bin/sh
# Link this checkout into a development workspace of Omniview. The running host validates the source, builds it and
# installs it transactionally: nothing is copied by hand.
#
#   OMNIVIEW_WORKSPACE_FILE=/path/to/workspace.json OMNIVIEW_DEV_CLI=/path/to/omniview-dev hack/install.sh
set -eu

if [ -z "${OMNIVIEW_WORKSPACE_FILE:-}" ] || [ -z "${OMNIVIEW_DEV_CLI:-}" ]; then
  echo "Installation needs OMNIVIEW_WORKSPACE_FILE and OMNIVIEW_DEV_CLI: it never falls back to a production profile" >&2
  exit 1
fi
source_dir="$(cd "$(dirname "$0")/.." && pwd)"
GOWORK=off GOFLAGS= exec "$OMNIVIEW_DEV_CLI" plugin dev link --workspace "$OMNIVIEW_WORKSPACE_FILE" --path "$source_dir" --wait --json
