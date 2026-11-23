#!/usr/bin/env bash
# Run every Go fuzz target in the module for a fixed time each (SEC-03).
#
#   tools/fuzz.sh [fuzztime]        default 60s; e.g. tools/fuzz.sh 10m
#   FUZZ_FILTER=ipfix tools/fuzz.sh  only packages whose path contains "ipfix"
#
# Targets are discovered from `func FuzzXxx(f *testing.F)` in *_test.go files, so a new target
# is picked up without editing this script or the CI job. A failing input is written by Go to
# <pkg>/testdata/fuzz/<FuzzName>/; commit it so the crash becomes a permanent regression seed.
# Exits non-zero if any target fails.
set -euo pipefail

cd "$(dirname "$0")/.."
GO=${GO:-go}
command -v "$GO" >/dev/null || GO=$HOME/.local/go/bin/go
FUZZTIME=${1:-60s}
FILTER=${FUZZ_FILTER:-}

mapfile -t targets < <(
  grep -rEo --include='*_test.go' --exclude-dir=.claude --exclude-dir=node_modules \
    '^func Fuzz[A-Za-z0-9_]+\(f \*testing\.F\)' . |
    sed -E 's#^(.*)/[^/]+_test\.go:func (Fuzz[A-Za-z0-9_]+).*#\1 \2#' | sort -u
)
[ ${#targets[@]} -gt 0 ] || { echo "no fuzz targets found" >&2; exit 1; }

failed=()
for t in "${targets[@]}"; do
  read -r pkg name <<<"$t"
  pkg=./${pkg#./}
  [[ -z $FILTER || $pkg == *"$FILTER"* ]] || continue
  echo "::group::$name ($pkg, $FUZZTIME)"
  if ! "$GO" test -run '^$' -fuzz "^${name}\$" -fuzztime "$FUZZTIME" "$pkg"; then
    failed+=("$name $pkg")
  fi
  echo "::endgroup::"
done

if [ ${#failed[@]} -gt 0 ]; then
  printf 'FAILED: %s\n' "${failed[@]}" >&2
  exit 1
fi
echo "all fuzz targets passed ($FUZZTIME each)"
