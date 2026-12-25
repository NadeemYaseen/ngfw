#!/usr/bin/env bash
# nDPI's LGPL core for gdpi (DPI-11, ADR-0137). Run in a clean nDPI source tree of the pinned tag,
# before autogen/configure:
#   dataplane/ndpi/prepare.sh <nDPI source dir>
#   dataplane/ndpi/prepare.sh --check-lib <libndpi.so or libndpi.a>
#   dataplane/ndpi/prepare.sh --list-symbols <nDPI source dir>   (when the pin changes)
#
# 1. Licence audit. Every file that carries ntop's dual-licence marking (the "commercial nDPI
#    license" header, or a dissector registered as DISSECTOR_LICENSE_NTOP_DUAL_LICENSE) must be
#    in the reviewed list below. A new nDPI version that marks another file fails here until
#    the file is reviewed and added (to the removal list, or with an ADR, kept).
# 2. Removes the dual-licensed dissectors and adds gencore_lgpl_core.c (LGPL-3.0-or-later) with
#    the symbols the LGPL dissectors call in them.
# 3. Checks that no marked file is left except nDPI's own licence switch (ndpi_main.c,
#    ndpi_private.h), which stays: gdpi also initialises nDPI as NDPI_LICENSE_FOR_PROFIT_LGPL.
# --check-lib: a built library has none of the removed dissectors' functions
#    (removed-symbols.txt: every function the four files define, less the names
#    gencore_lgpl_core.c or another nDPI file defines; the audit checks the list against the
#    tree), has gencore_lgpl_core.o, and needs no shared library beyond libc and libm.
set -euo pipefail
export LC_ALL=C # sort and comm order
here=$(cd "$(dirname "$0")" && pwd)

# Reviewed for nDPI 6.0 (tag 6.0, commit 1a529339) on 2026-12-25, ADR-0137.
removed=(src/lib/protocols/tls.c src/lib/protocols/quic.c src/lib/protocols/dns.c src/lib/protocols/dhcp.c)
# nDPI's licence switch: the enum, the dissector licence type and the check that skips them.
switch_files=(src/include/ndpi_private.h src/lib/ndpi_main.c)
# Function definitions of a C file (nDPI's style: the name at the start of a line).
defined() {
  grep -hoE '^(static +)?(inline +)?(const +)?(unsigned +|signed +|struct +|enum +)?[A-Za-z_][A-Za-z0-9_]*[ *]+[*]*[A-Za-z_][A-Za-z0-9_]* *\(' "$@" |
    sed -E 's/ *\($//; s/.*[ *]//' | sort -u
}

# The functions of the removed files that nothing left in the library defines.
removed_symbols() {
  local others
  others=$(find src/lib -name '*.c' ! -path src/lib/protocols/tls.c ! -path src/lib/protocols/quic.c \
    ! -path src/lib/protocols/dns.c ! -path src/lib/protocols/dhcp.c ! -name gencore_lgpl_core.c)
  # shellcheck disable=SC2086
  comm -23 <(defined "${removed[@]}") <(defined $others "$here/gencore_lgpl_core.c")
}

marked() {
  { grep -rlE 'commercial nDPI license|DISSECTOR_LICENSE_NTOP_DUAL_LICENSE' src || true; } | sort
}

if [ "${1:-}" = "--list-symbols" ]; then
  cd "${2:?nDPI source dir}"
  removed_symbols
  exit 0
fi

if [ "${1:-}" = "--check-lib" ]; then
  lib=${2:?library}
  syms=$( (nm "$lib" 2>/dev/null; nm -D "$lib" 2>/dev/null) | awk 'NF >= 2 && $(NF-1) ~ /^[TtDdBbRrWw]$/ {print $NF}' | sort -u)
  bad=$(comm -12 <(echo "$syms") <(sort -u "$here/removed-symbols.txt"))
  if [ -n "$bad" ]; then
    echo "prepare.sh: $lib defines functions of the dual-licensed nDPI files: ${bad//$'\n'/ }" >&2
    exit 1
  fi
  grep -qx init_tls_dissector <<<"$syms" || { echo "prepare.sh: $lib lacks gencore_lgpl_core.o" >&2; exit 1; }
  case "$lib" in
  *.a) ;;
  *)
    needed=$(readelf -d "$lib" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' | sort | tr '\n' ' ')
    for n in $needed; do
      case "$n" in
      libc.so.6 | libm.so.6) ;;
      *) echo "prepare.sh: $lib needs $n (only libc and libm are allowed)" >&2; exit 1 ;;
      esac
    done
    ;;
  esac
  echo "prepare.sh: $lib: LGPL core only, $(wc -l <"$here/removed-symbols.txt") removed functions absent, needs: ${needed:-static}"
  exit 0
fi

src=${1:?nDPI source dir}
cd "$src"
expect=$(printf '%s\n' "${removed[@]}" "${switch_files[@]}" | sort)
found=$(marked)
if [ "$found" != "$expect" ]; then
  echo "prepare.sh: the dual-licence markings of this nDPI tree differ from the reviewed list:" >&2
  diff <(echo "$expect") <(echo "$found") >&2 || true
  exit 1
fi
want_syms=$(removed_symbols)
if [ "$want_syms" != "$(cat "$here/removed-symbols.txt")" ]; then
  echo "prepare.sh: the functions of the removed files differ from removed-symbols.txt (review, then" >&2
  echo "  regenerate it with prepare.sh --list-symbols):" >&2
  diff "$here/removed-symbols.txt" <(echo "$want_syms") >&2 || true
  exit 1
fi
# The same four files as removed[] (literal paths).
rm -f src/lib/protocols/tls.c src/lib/protocols/quic.c src/lib/protocols/dns.c src/lib/protocols/dhcp.c
cp "$here/gencore_lgpl_core.c" src/lib/protocols/gencore_lgpl_core.c
left=$(marked)
want=$(printf '%s\n' "${switch_files[@]}" | sort)
if [ "$left" != "$want" ]; then
  echo "prepare.sh: dual-licensed files left: $left" >&2
  exit 1
fi
echo "prepare.sh: removed ${removed[*]}; added gencore_lgpl_core.c"
