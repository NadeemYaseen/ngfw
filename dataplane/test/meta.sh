#!/usr/bin/env bash
# Tests of gdpi's metadata extractors (DPI-08, ADR-0128), in a container:
#   dataplane/test/meta.sh [-v]
# 1. meta_test: unit tests (ASan, UBSan).
# 2. meta_compare: host names and JA4 against the pinned nDPI on every pcap of nDPI's test
#    suite (about 600). Fails when both name a flow differently.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck disable=SC1091
source "$here/VERSIONS"
img=gencore-dp-meta
docker build -q -f "$here/test/Dockerfile.meta" --build-arg NDPI_TAG="$NDPI_TAG" --build-arg NDPI_REPO="$NDPI_REPO" -t "$img" "$here" >/dev/null
docker run --rm "$img" meta_test
# Every flow (with -v) or the differences go to the log; the differences and totals are shown.
log=$(mktemp)
trap 'rm -f "$log"' EXIT
rc=0
docker run --rm "$img" sh -c "cd /src/nDPI/tests/cfgs/default/pcap && meta_compare ${1:-} \$(ls | grep -E '\\.pcapng?\$')" >"$log" || rc=$?
grep -E '^(DIFFER|TOTAL)' "$log" || true
[ -z "${1:-}" ] || cat "$log"
exit $rc
