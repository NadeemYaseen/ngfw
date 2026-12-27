#!/usr/bin/env bash
# Check the carried VPP patches (DP-11, dataplane/patches/README.md):
#   - names NNNN-short-description.patch, numbered from 0001 without gaps;
#   - a git format-patch header that VPP's Gerrit accepts (extras/scripts/check_commit_msg.sh):
#     "Subject: [PATCH] <feature id>: ...", a known "Type:", a Change-Id and a Signed-off-by;
#   - one README row per patch, and none for a patch that is not there.
# With --maintainers FILE (VPP's MAINTAINERS, as in the dataplane build) the subject's feature
# ids must also be VPP's own (its "I:" lines).
# Usage: tools/check-patches.sh [--maintainers FILE] [patch directory]
set -euo pipefail
maintainers=
if [ "${1:-}" = --maintainers ]; then
  maintainers="${2:?--maintainers needs a file}"
  shift 2
fi
dir="${1:-$(cd "$(dirname "$0")/.." && pwd)/dataplane/patches}"
readme="$dir/README.md"
types=" feature fix refactor improvement style docs test make ci "
known=
if [ -n "$maintainers" ]; then
  known=" $(sed -ne 's/^I:[[:space:]]*//p' "$maintainers" | tr '\n' ' ') "
fi
fail=0
err() { echo "check-patches: $*" >&2; fail=1; }

want=1
for p in "$dir"/*.patch; do
  [ -e "$p" ] || continue
  name=$(basename "$p" .patch)
  num=${name%%-*}
  if ! [[ "$name" =~ ^[0-9]{4}-[a-z0-9][a-z0-9-]*$ ]]; then
    err "$name: not named NNNN-short-description.patch"
  elif [ "$((10#$num))" -ne "$want" ]; then
    err "$name: expected number $(printf %04d "$want")"
  fi
  want=$((want + 1))
  # The header ends at the first line that is exactly "---".
  head=$(sed -n '1,/^---$/p' "$p")
  subject=$(sed -n 's/^Subject: \[PATCH\] //p' <<<"$head" | head -1)
  features=$(sed -ne 's/^\([a-z0-9_ -]*\):.*$/\1/p' <<<"$subject")
  if [ -z "$features" ]; then
    err "$name: the subject has no feature id (\"<feature>: ...\"): $subject"
  elif [ -n "$known" ]; then
    for f in $features; do
      [[ "$known" == *" $f "* ]] || err "$name: feature id '$f' is not in VPP's MAINTAINERS"
    done
  fi
  type=$(sed -ne 's/^Type:[[:space:]]*//p' <<<"$head" | head -1)
  [[ -n "$type" && "$types" == *" $type "* ]] || err "$name: Type '$type' is not one of:$types"
  grep -qE '^Change-Id: I[0-9a-f]{40}$' <<<"$head" || err "$name: no Change-Id"
  grep -qE '^Signed-off-by: .+ <.+>$' <<<"$head" || err "$name: no Signed-off-by"
  grep -qF "| $name |" "$readme" || err "$name: no row in $(basename "$readme")"
done
# README rows whose patch is gone.
while read -r row; do
  [ -e "$dir/$row.patch" ] || err "README row $row: no such patch"
done < <(sed -n 's/^| \([0-9]\{4\}-[a-z0-9-]*\) |.*/\1/p' "$readme")
[ "$fail" -eq 0 ] && echo "check-patches: $((want - 1)) patches OK"
exit "$fail"
