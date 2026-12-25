#!/usr/bin/env bash
# nDPI's LGPL core for gdpi (DPI-11, ADR-0137). Run in a clean nDPI source tree of the pinned tag,
# before autogen/configure:
#   dataplane/ndpi/prepare.sh <nDPI source dir>
#   dataplane/ndpi/prepare.sh --check-lib <libndpi.so or libndpi.a>
#
# 1. Licence audit. Every file that carries ntop's dual-licence marking (the "commercial nDPI
#    license" header, or a dissector registered as DISSECTOR_LICENSE_NTOP_DUAL_LICENSE) must be
#    in the reviewed list below. A new nDPI version that marks another file fails here until
#    the file is reviewed and added (to the removal list, or with an ADR, kept).
# 2. Removes the dual-licensed dissectors and adds gencore_lgpl_core.c (LGPL-3.0-or-later) with
#    the symbols the LGPL dissectors call in them.
# 3. Checks that no marked file is left except nDPI's own licence switch (ndpi_main.c,
#    ndpi_private.h), which stays: gdpi also initialises nDPI as NDPI_LICENSE_FOR_PROFIT_LGPL.
# --check-lib: a built library has none of the removed dissectors' functions.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

# Reviewed for nDPI 6.0 (tag 6.0, commit 1a529339) on 2026-12-25, ADR-0137.
removed=(src/lib/protocols/tls.c src/lib/protocols/quic.c src/lib/protocols/dns.c src/lib/protocols/dhcp.c)
# nDPI's licence switch: the enum, the dissector licence type and the check that skips them.
switch_files=(src/include/ndpi_private.h src/lib/ndpi_main.c)
# Functions defined only in the removed files (not in gencore_lgpl_core.c).
removed_syms=(processClientServerHello processCertificate processCertificateElements ndpi_search_dns
  process_chlo get_crypto_data quic_len is_version_with_tls)

marked() {
  { grep -rlE 'commercial nDPI license|DISSECTOR_LICENSE_NTOP_DUAL_LICENSE' src || true; } | sort
}

if [ "${1:-}" = "--check-lib" ]; then
  lib=${2:?library}
  syms=$(nm "$lib" 2>/dev/null; nm -D "$lib" 2>/dev/null) || true
  for s in "${removed_syms[@]}"; do
    if grep -qwE "[TtDdBbRr] $s" <<<"$syms"; then
      echo "prepare.sh: $lib defines $s from a dual-licensed nDPI file" >&2
      exit 1
    fi
  done
  grep -qw "T init_tls_dissector" <<<"$syms" || { echo "prepare.sh: $lib lacks gencore_lgpl_core.o" >&2; exit 1; }
  echo "prepare.sh: $lib: LGPL core only"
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
