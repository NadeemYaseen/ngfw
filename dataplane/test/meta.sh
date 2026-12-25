#!/usr/bin/env bash
# Tests of gdpi's metadata extractors (DPI-08, ADR-0128) and of its classification on nDPI 6's
# LGPL core (DPI-11, ADR-0137), in a container:
#   dataplane/test/meta.sh [-v]
# 1. meta_test: unit tests (ASan, UBSan).
# 2. meta_compare: host names and JA4 against nDPI 5.0, the reference (NDPI_REF_TAG), on every
#    capture of its test suite (about 600). Fails when both name a flow differently, other than
#    the known differences.
# 3. appid_dump: the application of every flow of the pinned nDPI's test captures, by nDPI 5.0
#    alone and by gdpi's code on the LGPL core; appid_compare.py fails on any difference not
#    reviewed in appid_expected.tsv (each one is explained in ADR-0137).
# GC_META_IMAGE names the image (default gencore-dp-meta).
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck disable=SC1091
source "$here/VERSIONS"
img=${GC_META_IMAGE:-gencore-dp-meta}
docker build -q -f "$here/test/Dockerfile.meta" --build-arg NDPI_TAG="$NDPI_TAG" --build-arg NDPI_COMMIT="$NDPI_COMMIT" \
  --build-arg NDPI_REF_TAG="$NDPI_REF_TAG" --build-arg NDPI_REPO="$NDPI_REPO" -t "$img" "$here" >/dev/null
docker run --rm "$img" meta_test
# Every flow (with -v) or the differences go to the log; the differences and totals are shown.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Expanded in the container, in the capture directory.
# shellcheck disable=SC2016
pcaps='$(ls | grep -E "\.(pcap|pcapng|cap)$")'
rc=0
docker run --rm "$img" sh -c "cd /src/nDPI-ref/tests/cfgs/default/pcap && meta_compare ${1:-} $pcaps" >"$work/meta.log" || rc=$?
grep -E '^(DIFFER|TOTAL)' "$work/meta.log" || true
[ -z "${1:-}" ] || cat "$work/meta.log"

docker run --rm "$img" sh -c "cd /src/nDPI/tests/cfgs/default/pcap && appid_dump_ref $pcaps" >"$work/ref.tsv"
docker run --rm "$img" sh -c "cd /src/nDPI/tests/cfgs/default/pcap && appid_dump $pcaps" >"$work/new.tsv"
python3 -I "$here/test/appid_compare.py" "$work/ref.tsv" "$work/new.tsv" "$here/test/appid_expected.tsv" || rc=$?
exit $rc
