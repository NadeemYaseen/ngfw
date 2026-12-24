#!/usr/bin/env bash
# Build a container image with the packaged Suricata (engines/out, engines/suricata/build.sh) for
# the live tests that run the real engine against the dev VPP (TestLiveIPSSuricata, ADR-0099):
#   tools/vpp-dev/suricata-image.sh [tag]   (default gencore-suricata-dev)
#   GENCORE_SURICATA_IMAGE=gencore-suricata-dev go test -run TestLiveIPSSuricata ...
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
tag=${1:-gencore-suricata-dev}
deb=$(find "$repo/engines/out" -maxdepth 1 -name "gencore-suricata_*_amd64.deb" 2>/dev/null | sort -V | tail -1)
if [ -z "$deb" ]; then
  echo "no Suricata package in engines/out: run engines/suricata/build.sh first" >&2
  exit 1
fi
ctx=$(mktemp -d)
trap 'rm -rf -- "$ctx"' EXIT
cp "$deb" "$ctx/suricata.deb"
cat > "$ctx/Dockerfile" <<'DOCKERFILE'
FROM debian:trixie
COPY suricata.deb /tmp/
RUN apt-get update && apt-get install -y --no-install-recommends /tmp/suricata.deb && rm -rf /var/lib/apt/lists/* /tmp/suricata.deb
DOCKERFILE
docker build -q -t "$tag" "$ctx"
