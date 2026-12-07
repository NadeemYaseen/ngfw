#!/usr/bin/env bash
# Build the GencoreOS image (OS-01, ADR-0007, ADR-0062) with mkosi in its build container.
#
#   os/build-image.sh <output dir> [--bundle <release bundle .tar.gz>] [mkosi options, e.g. --profile dev]
#
# With --bundle the image carries that release's packages, agent and units (profile product).
# The container (os/Dockerfile.build) is built on first use; mkosi's package cache stays in
# <output dir>/cache. Output: <output dir>/gencoreos.raw (the disk image: ESP, slot A's
# verity root; the data partition is made on first boot). Test it with os/test-image.sh.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "${1:?usage: build-image.sh <output dir> [mkosi options]}" && cd "$1" && pwd)
shift
bundle=()
if [ "${1:-}" = --bundle ]; then
  rm -rf "$out/bundle" && mkdir -p "$out/bundle"
  tar -C "$out/bundle" --strip-components=1 -xzf "${2:?--bundle needs a file}"
  (cd "$out/bundle" && sha256sum -c SHA256SUMS --quiet)
  bundle=(-v "$out/bundle:/bundle:ro")
  shift 2
  set -- --profile product "$@"
fi
docker image inspect gencore-os-build >/dev/null 2>&1 || docker build -q -t gencore-os-build -f "$here/Dockerfile.build" "$here"
mkdir -p "$out/cache"
docker run --rm --privileged -v "$here/..:/src" "${bundle[@]}" -v "$out:/out" -v "$out/cache:/cache" gencore-os-build \
  "$@" --output-directory /out --cache-directory /cache -f build
ls -la "$out/gencoreos.raw"
