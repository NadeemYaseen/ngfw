#!/usr/bin/env bash
# DP-10 (docs/plan/14-vpp-upgrades.md): what moving the VPP pin to another tag would take,
# before VERSIONS changes. Fetches the pinned and the candidate tag (shallow, blobs on demand)
# and reports:
#   1. each Gencore patch against the candidate, applied in order as the build does
#      (dataplane/Dockerfile.build: git apply --3way): clean, by 3-way merge, or conflict;
#   2. the DPDK version VPP vendors at each tag (build/external/packages/dpdk.mk), for
#      VERSIONS' DPDK_VERSION;
#   3. the VPP API files the agent has Go bindings for (agent/internal/vppapi) that changed:
#      their bindings need regenerating, and the agent's checks of message CRCs fail until then.
# Exit 0 when every patch applies, 1 when one does not, 2 on a usage or fetch error.
#
#   tools/vpp-upgrade-check.sh [-w WORKDIR] TAG     e.g. v27.02, or master
#
# The work tree is kept (WORKDIR, default a new directory under ${TMPDIR:-/tmp}) for rebasing.
set -euo pipefail

usage() {
  echo "usage: $0 [-w WORKDIR] TAG" >&2
  exit 2
}
work=
while getopts w: o; do
  case $o in
  w) work=$OPTARG ;;
  *) usage ;;
  esac
done
shift $((OPTIND - 1))
[ $# = 1 ] || usage
target=$1
repo=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck disable=SC1091 # the pins
. "$repo/dataplane/VERSIONS"
base=$VPP_TAG
[ -n "$work" ] || work=$(mktemp -d "${TMPDIR:-/tmp}/vpp-upgrade.XXXXXX")
mkdir -p "$work"
src=$work/vpp

if [ ! -d "$src/.git" ]; then
  git init -q "$src"
  git -C "$src" remote add origin "$VPP_REPO"
fi
ref() { case $1 in v*) echo "refs/tags/$1:refs/tags/$1" ;; *) echo "refs/heads/$1:refs/remotes/origin/$1" ;; esac }
name() { case $1 in v*) echo "$1" ;; *) echo "origin/$1" ;; esac }
echo "fetching $base and $target from $VPP_REPO"
git -C "$src" fetch -q --depth 1 --filter=blob:none origin "$(ref "$base")" "$(ref "$target")" ||
  { echo "cannot fetch $base and $target" >&2; exit 2; }
git -C "$src" checkout -q --force "$(name "$target")"
git -C "$src" clean -q -fdx

echo
echo "== patches against $target (pinned: $base)"
failed=0
for p in "$repo"/dataplane/patches/*.patch; do
  n=$(basename "$p")
  if git -C "$src" apply --check "$p" 2>/dev/null; then
    git -C "$src" apply --whitespace=nowarn "$p"
    echo "  clean     $n"
  elif git -C "$src" apply --3way "$p" >/dev/null 2>&1; then
    echo "  3-way     $n (applies, but the build's context differs: rebase it)"
  else
    git -C "$src" reset -q --hard
    git -C "$src" clean -q -fd
    echo "  CONFLICT  $n"
    failed=1
    # Later patches are tried on the tree without this one; one that depends on it fails too.
    for q in "$repo"/dataplane/patches/*.patch; do
      [[ $q < $p ]] || break
      git -C "$src" apply --3way "$q" >/dev/null 2>&1 || true
    done
  fi
done

echo
echo "== DPDK vendored by VPP"
dpdk() { git -C "$src" show "$(name "$1"):build/external/packages/dpdk.mk" 2>/dev/null | sed -n 's/^dpdk_version *?*= *//p' | head -1; }
b=$(dpdk "$base")
t=$(dpdk "$target")
echo "  $base: ${b:-?}   $target: ${t:-?}   VERSIONS: $DPDK_VERSION"
[ "$t" = "$DPDK_VERSION" ] || echo "  VERSIONS' DPDK_VERSION changes to ${t:-?} with the pin"

echo
echo "== VPP APIs with agent bindings (agent/internal/vppapi) changed from $base to $target"
changed=0
apis=$(git -C "$src" ls-tree -r --name-only "$(name "$target")" -- src | grep '\.api$' || true)
for d in "$repo"/agent/internal/vppapi/*/; do
  api=$(basename "$d")
  # Gencore's own plugins are built out of tree: their APIs are in dataplane/plugins.
  [ -e "$repo/dataplane/plugins/$api/$api.api" ] && continue
  f=$(echo "$apis" | grep -E "/${api}\.api$" | head -1 || true)
  if [ -z "$f" ]; then
    echo "  gone      $api (no $api.api at $target)"
    changed=1
    continue
  fi
  if ! git -C "$src" diff --quiet "$(name "$base")" "$(name "$target")" -- "$f" 2>/dev/null; then
    echo "  changed   $api ($f): regenerate its bindings"
    changed=1
  fi
done
[ $changed = 1 ] || echo "  none"

echo
echo "work tree: $src (the candidate with the patches that applied)"
exit $failed
