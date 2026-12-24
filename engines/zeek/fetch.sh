#!/usr/bin/env bash
# Fetches the pinned Zeek package (IDS-10, ADR-0126) into engines/out for the bundle:
#
#   engines/zeek/fetch.sh
#
# Debian 13 ships no Zeek; upstream publishes binary packages in the openSUSE Build Service
# (project security:zeek). The package carries no licence texts, so Zeek's COPYING and
# COPYING-3rdparty of the same tag are fetched next to it. Every file is checked against the
# SHA-256 pinned in dataplane/VERSIONS.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck disable=SC1091
. "$repo/dataplane/VERSIONS"
out=$repo/engines/out
mkdir -p "$out/zeek-licenses"
fetch() { # url dest sha256
  local tmp
  tmp=$(mktemp "$2.XXXXXX")
  curl -fsSL --retry 3 -o "$tmp" "$1"
  echo "$3  $tmp" | sha256sum -c --quiet - || { rm -f "$tmp"; echo "checksum mismatch: $1" >&2; exit 1; }
  chmod 0644 "$tmp" && mv "$tmp" "$2"
}
deb=$out/$(basename "$ZEEK_DEB")
if ! { [ -f "$deb" ] && echo "$ZEEK_DEB_SHA256  $deb" | sha256sum -c --quiet - 2>/dev/null; }; then
  fetch "$ZEEK_DEB" "$deb" "$ZEEK_DEB_SHA256"
fi
raw=https://raw.githubusercontent.com/zeek/zeek/v$ZEEK_VERSION
fetch "$raw/COPYING" "$out/zeek-licenses/COPYING" "$ZEEK_COPYING_SHA256"
fetch "$raw/COPYING-3rdparty" "$out/zeek-licenses/COPYING-3rdparty" "$ZEEK_COPYING_3RDPARTY_SHA256"
echo "zeek $ZEEK_VERSION: $deb"
