#!/usr/bin/env bash
# Build the pinned Suricata .deb into engines/out/ (Docker). Pins: dataplane/VERSIONS.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
# shellcheck disable=SC1091
source "$repo/dataplane/VERSIONS"
mkdir -p "$repo/engines/out"
docker build -f "$here/Dockerfile.build" --target export \
  --build-arg SURICATA_TARBALL="$SURICATA_TARBALL" --build-arg SURICATA_SHA256="$SURICATA_SHA256" \
  -o "$repo/engines/out" "$here"
ls -l "$repo/engines/out"/gencore-suricata_*.deb
