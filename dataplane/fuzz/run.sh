#!/usr/bin/env bash
# Build and run the gdpi libFuzzer targets (SEC-03) in a container.
#   dataplane/fuzz/run.sh [seconds per target, default 60] [target ...]
# GC_FUZZ_IMAGE names the image (default gencore-dp-fuzz).
# A crash fails the run and leaves its input in dataplane/fuzz/out/<target>/; the corpus grows
# in dataplane/fuzz/out/<target>/corpus across runs (CI caches it).
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck disable=SC1091
source "$here/VERSIONS"
secs=${1:-60}
shift || true
targets=("$@")
[ ${#targets[@]} -gt 0 ] || targets=(fuzz_url_lookup fuzz_url_db fuzz_gdpi_ndpi fuzz_gdpi_meta fuzz_gdpi_cert)
img=${GC_FUZZ_IMAGE:-gencore-dp-fuzz}
docker build -q -f "$here/fuzz/Dockerfile" --build-arg NDPI_TAG="$NDPI_TAG" --build-arg NDPI_COMMIT="$NDPI_COMMIT" \
  --build-arg NDPI_REPO="$NDPI_REPO" -t "$img" "$here" >/dev/null
mkdir -p "$here/fuzz/out"
fail=0
for t in "${targets[@]}"; do
  echo "== $t (${secs}s)"
  mkdir -p "$here/fuzz/out/$t"
  # The full log stays in out/<target>/fuzz.log; the exit status is the fuzzer's.
  if ! docker run --rm -v "$here/fuzz/out/$t:/art" "$img" sh -c \
      "mkdir -p /art/corpus && cp /out/seeds/$t/* /art/corpus/ && /out/$t -max_total_time=$secs -max_len=4096 -artifact_prefix=/art/ -print_final_stats=1 /art/corpus > /art/fuzz.log 2>&1"; then
    grep -E "ERROR|SUMMARY|#[0-9]+ 0x" "$here/fuzz/out/$t/fuzz.log" | head -30 || true
    echo "!! $t failed: inputs in dataplane/fuzz/out/$t/"
    fail=1
  else
    grep -E "^stat::|DONE" "$here/fuzz/out/$t/fuzz.log" | head -8 || true
  fi
done
exit $fail
