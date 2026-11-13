#!/usr/bin/env bash
# Build pinned VPP .deb packages via Docker and place them in dataplane/out/.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck disable=SC1091
source "$here/VERSIONS"
mkdir -p "$here/out"
docker build -f "$here/Dockerfile.build" --target export \
  --build-arg VPP_TAG="$VPP_TAG" --build-arg VPP_REPO="$VPP_REPO" \
  -o "$here/out" "$here/.."
ls -la "$here/out"
