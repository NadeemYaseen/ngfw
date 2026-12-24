#!/usr/bin/env bash
# Two disposable VPPs on one LAN segment, for the HA tests (DP-09, ADR-0122). Run it as root
# after starting both instances:
#   tools/vpp-dev/vpp-dev.sh <debs>; GC_VPP_NAME=gc-vpp2 tools/vpp-dev/vpp-dev.sh <debs>
#   tools/vpp-dev/ha-pair.sh            # gc-vpp:ha1 and gc-vpp2:ha2 on bridge br-ha
# The bridge lives in netns sw of gc-vpp, with a client in netns hc (hc0, 192.168.50.10/24).
# Stopping either container removes its side; run the script again after a restart.
set -euo pipefail
a=${GC_VPP_NAME:-gc-vpp}
b=${GC_VPP_NAME2:-gc-vpp2}
p1=$(docker inspect -f '{{.State.Pid}}' "$a")
p2=$(docker inspect -f '{{.State.Pid}}' "$b")
docker exec "$a" sh -c 'ip netns del sw 2>/dev/null; ip netns del hc 2>/dev/null; ip link del ha1 2>/dev/null; true'
docker exec "$b" sh -c 'ip link del ha2 2>/dev/null; true'
docker exec "$a" sh -c 'ip netns add sw; ip -n sw link add br-ha type bridge; ip -n sw link set br-ha up
  ip link add ha1 type veth peer name ha1s; ip link set ha1s netns sw; ip link set ha1 up
  ip netns add hc; ip link add hc0 type veth peer name hcs; ip link set hcs netns sw; ip link set hc0 netns hc
  ip -n hc link set hc0 up; ip -n hc link set lo up; ip -n hc addr add 192.168.50.10/24 dev hc0'
# The second node's port crosses container namespaces, so it is created from the host.
ip link add ha2 netns "$p2" type veth peer name ha2s netns "$p1"
docker exec "$b" ip link set ha2 up
docker exec "$a" sh -c 'ip link set ha2s netns sw
  for p in ha1s ha2s hcs; do ip -n sw link set $p master br-ha; ip -n sw link set $p up; done'
echo "segment br-ha: $a:ha1, $b:ha2, client hc (192.168.50.10/24)"
