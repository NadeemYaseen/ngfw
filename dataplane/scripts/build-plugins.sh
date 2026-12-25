#!/usr/bin/env bash
# Build the Gencore VPP plugins and libndpi as .deb files into dataplane/out/ (Docker).
#   dataplane/scripts/build-plugins.sh [dir with the VPP .debs; default dataplane/out]
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck disable=SC1091
source "$here/VERSIONS"
debs=${1:-$here/out}
ls "$debs"/vpp-dev_*.deb >/dev/null 2>&1 || { echo "no vpp-dev .deb in $debs (run build-vpp.sh, or pass the dir)" >&2; exit 1; }
ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
mkdir -p "$ctx/vpp-debs" "$ctx/dataplane"
cp "$debs"/libvppinfra_*.deb "$debs"/libvppinfra-dev_*.deb "$debs"/vpp_*.deb "$debs"/vpp-dev_*.deb "$ctx/vpp-debs/"
cp -r "$here/plugins" "$here/packaging" "$here/ndpi" "$ctx/dataplane/"
mkdir -p "$here/out"
docker build -f "$here/Dockerfile.plugins" --target export \
  --build-arg NDPI_TAG="$NDPI_TAG" --build-arg NDPI_COMMIT="$NDPI_COMMIT" --build-arg NDPI_REPO="$NDPI_REPO" \
  -o "$here/out" "$ctx"
ls -l "$here/out"/gencore-*.deb
