#!/usr/bin/env bash
# Disposable VPP for agent development and TestLiveVPP (ADR-0026): builds an image from the
# dataplane.yml .debs, starts it privileged, and creates the dataplane netns and two veth pairs:
# veth-a and veth-b stay in the container's netns for af_packet ports; their peers are moved
# into the test hosts' namespaces h1 and h2 (configure them with `docker exec gc-vpp ip netns
# exec h1 ...`). veth-c and h4 are a second Internet link (multi-WAN tests).
#
#   tools/vpp-dev/vpp-dev.sh <dir with the .deb files>   # build and start
#   GENCORE_VPP_SOCKET=$(tools/vpp-dev/vpp-dev.sh socket) go test -run TestLiveVPP ./agent/internal/vpprender/
#   tools/vpp-dev/vpp-dev.sh stop
# GC_VPP_NAME runs a second instance beside the first (default gc-vpp; volume <name>-run).
# Gencore plugin packages (gencore-*.deb from dataplane/scripts/build-plugins.sh) in the deb dir
# are installed too.
# GC_VPP_WORKERS=<n> starts n worker threads (default: main thread only).
# GC_VPP_STARTUP_EXTRA='<stanza>' appends a startup.conf stanza, e.g. 'gdpi { memory-mb 5 }'.
# GC_VPP_PLUGIN_OVERRIDES=<dir> mounts each *_plugin.so in dir over the packaged plugin of the same
# name: a patch built out of tree is tried before the CI build carries it.
set -euo pipefail
name=${GC_VPP_NAME:-gc-vpp}
vol=$name-run
here="$(cd "$(dirname "$0")" && pwd)"
case "${1:-}" in
stop) docker rm -f "$name" >/dev/null; exit 0 ;;
socket) echo "$(docker volume inspect "$vol" -f '{{.Mountpoint}}')/api.sock"; exit 0 ;;
"") echo "usage: $0 <deb dir> | socket | stop" >&2; exit 2 ;;
esac
debs="$1"
ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
cp "$here/Dockerfile" "$here/startup.conf" "$ctx/"
# GC_VPP_WORKERS=<n> runs n worker threads, as the appliance does (NAT handoff, gdpi flow owners).
if [ -n "${GC_VPP_WORKERS:-}" ]; then
  sed -i "s/^cpu { main-core 0 }/cpu { main-core 0 workers $GC_VPP_WORKERS }/" "$ctx/startup.conf"
  # NAT allocates its session tables per thread (262 144 sessions each): 512M is too small.
  sed -i "s/main-heap-size 512M/main-heap-size 2G/" "$ctx/startup.conf"
  # Counters are per thread too: SFDP's tenant counters (gfw v2) outgrow the default stats
  # segment and VPP aborts out of memory; the product's startup.conf has 256M.
  sed -i "s|^statseg { socket-name /run/vpp/stats.sock }|statseg { socket-name /run/vpp/stats.sock size 256M }|" "$ctx/startup.conf"
fi
if [ -n "${GC_VPP_STARTUP_EXTRA:-}" ]; then
  printf '%s\n' "$GC_VPP_STARTUP_EXTRA" >>"$ctx/startup.conf"
fi
cp "$debs"/libvppinfra_*.deb "$debs"/vpp_*.deb "$debs"/vpp-plugin-core_*.deb "$debs"/vpp-crypto-engines_*.deb "$ctx/"
cp "$debs"/gencore-*.deb "$ctx/" 2>/dev/null || true
docker build -q -t gencore-vpp-dev "$ctx" >/dev/null
docker rm -f "$name" >/dev/null 2>&1 || true
overrides=()
if [ -n "${GC_VPP_PLUGIN_OVERRIDES:-}" ]; then
  for so in "$GC_VPP_PLUGIN_OVERRIDES"/*_plugin.so; do
    [ -e "$so" ] || continue
    overrides+=(-v "$(realpath "$so")":/usr/lib/x86_64-linux-gnu/vpp_plugins/"$(basename "$so")":ro)
    echo "plugin override: $(basename "$so")"
  done
fi
# The dataplane netns exists before VPP starts, as on the appliance (OS-01): linux-nl listens
# in it from start-up, so kernel routes there reach VPP.
docker run -d --rm --privileged --name "$name" -v "$vol":/run/vpp "${overrides[@]}" gencore-vpp-dev \
  sh -c 'ip netns add dataplane && exec /usr/bin/vpp -c /etc/vpp/startup.conf' >/dev/null
# The volume keeps the previous run's socket files, so wait until VPP answers.
for _ in $(seq 40); do docker exec "$name" vppctl -s /run/vpp/cli.sock show version >/dev/null 2>&1 && break; sleep 0.5; done
docker exec "$name" sh -c 'n=1; for p in a b; do ip netns add h$n; ip link add veth-$p type veth peer name veth-${p}p
    ip link set veth-$p up; ip link set veth-${p}p netns h$n; ip -n h$n link set veth-${p}p up; ip -n h$n link set lo up; n=$((n+1)); done
  # A second Internet link for multi-WAN (ADR-0073): h4 behind veth-c (h3 is the WireGuard test'"'"'s).
  ip netns add h4; ip link add veth-c type veth peer name veth-cp; ip link set veth-c up
  ip link set veth-cp netns h4; ip -n h4 link set veth-cp up; ip -n h4 link set lo up'
docker exec "$name" vppctl -s /run/vpp/cli.sock show version
echo "API socket: $("$0" socket)"
