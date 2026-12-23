#!/usr/bin/env bash
# Downloads the ClickHouse packages pinned in os/VERSIONS into <dir> and checks each against its
# pinned SHA-256 (ADR-0087). Packages already there and correct are kept.
#
#   os/fetch-clickhouse.sh <dir>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=${1:?usage: fetch-clickhouse.sh <dir>}
# shellcheck source=/dev/null
. "$here/VERSIONS"
mkdir -p "$dir"
for p in clickhouse-common-static clickhouse-server clickhouse-client; do
  f=${p}_${CLICKHOUSE_VERSION}_amd64.deb
  var=CLICKHOUSE_SHA256_${p//-/_}
  want=${!var:?no $var in os/VERSIONS}
  if [ ! -s "$dir/$f" ] || [ "$(sha256sum "$dir/$f" | cut -d' ' -f1)" != "$want" ]; then
    echo "fetching $f"
    curl -fsSL --retry 3 -o "$dir/$f.part" "$CLICKHOUSE_POOL/$f"
    got=$(sha256sum "$dir/$f.part" | cut -d' ' -f1)
    if [ "$got" != "$want" ]; then
      rm -f "$dir/$f.part"
      echo "fetch-clickhouse: $f has SHA-256 $got, os/VERSIONS pins $want" >&2
      exit 1
    fi
    mv "$dir/$f.part" "$dir/$f"
  fi
done
# Only the pinned packages: an old version left in the directory would be a second candidate.
find "$dir" -maxdepth 1 -name 'clickhouse-*.deb' ! -name "*_${CLICKHOUSE_VERSION}_amd64.deb" -delete
