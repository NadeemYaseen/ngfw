#!/usr/bin/env bash
# Configure an nDPI source tree as Gencore's LGPL-core libndpi (DPI-11, ADR-0137). Used by every
# build that links nDPI 6 (dataplane/Dockerfile.plugins, the fuzz and test images), so they all
# build the same library:
#   dataplane/ndpi/configure.sh <nDPI source dir> <commit> [extra configure arguments]
# 1. Checks that the checkout is the pinned commit (dataplane/VERSIONS NDPI_COMMIT).
# 2. prepare.sh: licence audit, removal of the dual-licensed dissectors, Gencore's stubs.
# 3. autogen and configure: libndpi only, no runtime-loaded dissectors (plugins), no global
#    context (gdpi passes none; it is the only user of libpthread), and libnuma reported absent
#    (6.0 probes it for PF_RING), so the library needs nothing beyond libc and libm.
#    prepare.sh --check-lib and --check-needed check the built library.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
src=${1:?nDPI source dir}
commit=${2:?pinned commit}
shift 2
cd "$src"
have=$(git rev-parse HEAD)
if [ "$have" != "$commit" ]; then
  echo "ndpi/configure.sh: $src is at $have, not the pinned $commit" >&2
  exit 1
fi
"$here/prepare.sh" "$src"
./autogen.sh >/dev/null
ac_cv_lib_numa_numa_available=no ./configure --with-only-libndpi --disable-plugin-support \
  --disable-global-context-support "$@" >/dev/null
echo "ndpi/configure.sh: nDPI $commit configured (LGPL core)"
