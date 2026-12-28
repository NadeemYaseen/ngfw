#!/bin/sh
# ABI check of the built libndpi (DPI-01): its ABI, as libabigail reads it from the library's
# DWARF and nDPI's public headers, must equal the baseline recorded for the pinned nDPI
# (dataplane/ndpi/abi/libndpi.abi). Run in the build container of dataplane/Dockerfile.plugins:
#   abi-check.sh <baseline.abi> <libndpi.so> <public headers dir> <out.abi>
# It always writes the build's ABI to <out.abi> (exported with the packages). Any difference
# fails, compatible ones too: a new pin changes the ABI on purpose, and the reviewer then reads
# the report, checks gdpi against it (struct layouts it uses, the SONAME its package depends
# on), and records the new baseline:
#   NDPI_ABI_UPDATE=1 dataplane/scripts/build-plugins.sh <VPP .debs>   (records, does not compare)
#   cp dataplane/out/libndpi.abi dataplane/ndpi/abi/libndpi.abi
set -eu
base=$1 lib=$2 headers=$3 out=$4

# No source locations or build paths, so that the same source gives the same file.
abidw --headers-dir "$headers" --no-corpus-path --no-comp-dir-path --no-show-locs --out-file "$out" "$lib"
echo "libndpi ABI: $(grep -c '<elf-symbol ' "$out") ELF symbols, written to $out"
if [ "${NDPI_ABI_UPDATE:-0}" = 1 ]; then
  echo "abi-check: NDPI_ABI_UPDATE=1, recorded only (not compared with $base)"
  exit 0
fi

if [ ! -s "$base" ]; then
  echo "abi-check: no baseline $base; record it from this build (see the header of $0)" >&2
  exit 1
fi
set +e
abidiff --headers-dir2 "$headers" --no-show-locs "$base" "$lib"
rc=$?
set -e
# abidiff's exit status is a bit field: 1 error, 2 usage error, 4 ABI change, 8 incompatible.
if [ "$rc" -eq 0 ]; then
  echo "libndpi ABI equals the baseline"
  exit 0
fi
if [ $((rc & 3)) -ne 0 ]; then
  echo "abi-check: abidiff failed (status $rc)" >&2
  exit 1
fi
if [ $((rc & 8)) -ne 0 ]; then
  echo "abi-check: the libndpi ABI changed INCOMPATIBLY against $base (report above)" >&2
else
  echo "abi-check: the libndpi ABI changed compatibly against $base (report above)" >&2
fi
echo "abi-check: review it against gdpi, then record the new baseline (see the header of $0)" >&2
exit 1
