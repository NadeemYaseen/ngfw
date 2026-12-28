#!/usr/bin/env bash
# Check a built gencore-suricata package (IDS-01) in a clean Debian 13 container:
#   engines/suricata/check-package.sh [engines/out/gencore-suricata_<version>-<rev>_amd64.deb]
# - it installs with its declared dependencies only;
# - suricata is the pinned version (dataplane/VERSIONS), built with DPDK, and its memif and ring
#   mempool drivers are installed (the gsteer memif transport, IDS-03);
# - the shipped binary has no debug sections, keeps its symbol table, and stays under MAX_MB;
# - suricata -T accepts its default configuration;
# - the GPL text, the source reference and the Rust crate notices are in the package.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
# shellcheck disable=SC1091
source "$repo/dataplane/VERSIONS"
deb=${1:-$(ls "$repo"/engines/out/gencore-suricata_*.deb | tail -1)}
[ -f "$deb" ] || { echo "no package: $deb" >&2; exit 1; }
MAX_MB=${MAX_MB:-25}
want=${SURICATA_TAG#suricata-}
dir=$(cd "$(dirname "$deb")" && pwd)
docker run --rm -v "$dir:/pkg:ro" -e DEB="$(basename "$deb")" -e WANT="$want" -e MAX_MB="$MAX_MB" debian:trixie bash -euo pipefail -c '
  apt-get update -qq >/dev/null
  apt-get install -y -qq --no-install-recommends "/pkg/$DEB" binutils >/dev/null
  fail=0
  ok()  { echo "  PASS $*"; }
  bad() { echo "  FAIL $*"; fail=1; }
  v=$(suricata -V | grep -o "[0-9][0-9.]*" | head -1)
  [ "$v" = "$WANT" ] && ok "suricata $v" || bad "suricata $v, pinned $WANT"
  suricata --build-info | grep -Eq "DPDK support: +yes" && ok "built with DPDK" || bad "no DPDK support"
  for d in librte_net_memif librte_mempool_ring; do
    ls /usr/lib/x86_64-linux-gnu/$d.so.* >/dev/null 2>&1 && ok "$d installed" || bad "$d missing"
  done
  b=/usr/bin/suricata
  readelf -S $b | grep -q "\.debug_" && bad "debug sections in $b" || ok "no debug sections"
  readelf -S $b | grep -q "\.symtab" && ok "symbol table kept" || bad "no symbol table"
  mb=$(( $(stat -c %s $b) / 1048576 ))
  [ "$mb" -lt "$MAX_MB" ] && ok "binary $mb MB (limit $MAX_MB)" || bad "binary $mb MB, limit $MAX_MB"
  mkdir -p /var/log/suricata /var/lib/suricata/rules && touch /var/lib/suricata/rules/suricata.rules
  suricata -T -c /etc/suricata/suricata.yaml >/tmp/t.log 2>&1 && ok "suricata -T accepts the default configuration" || { tail -5 /tmp/t.log; bad "suricata -T failed"; }
  doc=/usr/share/doc/gencore-suricata
  for f in GPL-2.0 copyright rust-crates.txt; do [ -s $doc/$f ] && ok "$doc/$f" || bad "$doc/$f missing"; done
  grep -q "^SHA-256: " $doc/copyright && ok "source reference with its SHA-256" || bad "no source SHA-256 in $doc/copyright"
  [ $fail = 0 ] && echo "ALL PASS" || { echo "SOME FAILED"; exit 1; }
'
