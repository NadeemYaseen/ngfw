#!/usr/bin/env bash
# Every direct Go dependency must appear in docs/research/02-license-policy.md (license policy rule).
set -euo pipefail
reg=docs/research/02-license-policy.md
missing=0
while read -r mod; do
  short=${mod#github.com/}
  if ! grep -qiF -- "$mod" "$reg" && ! grep -qiF -- "$short" "$reg"; then
    echo "UNREGISTERED dependency: $mod"; missing=1
  fi
done < <(${GO:-go} list -m -f '{{if not .Indirect}}{{if not .Main}}{{.Path}}{{end}}{{end}}' all)
[ $missing -eq 0 ] && echo "all direct dependencies registered"
exit $missing
