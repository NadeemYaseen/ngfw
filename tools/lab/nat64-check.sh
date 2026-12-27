#!/usr/bin/env bash
# FW-03 lab check: NAT64 (VPP patch 0014, ADR-0028 addendum 2026-12-25) beside source NAT on the
# lab appliance's wan, with real hosts. Run on the lab host:
#   tools/lab/nat64-check.sh [install.conf]
# It adds fd00:1::1/64 on lan and fd00:2::1/64 on wan, a NAT64 rule lan -> wan from the pool
# 10.2.0.64 and a deny rule for tcp 5001 out of the lan. The IPv6 client fd00:1::10 reaches the
# IPv4 server 10.2.0.10 at 64:ff9b::10.2.0.10. ha-probe.py's echo on the server tells the
# source address it saw. Checks:
#   - TCP and UDP through NAT64 arrive from the pool address;
#   - the policy's deny of tcp 5001 holds for NAT64 traffic too;
#   - the wan keeps its other traffic: IPv4 masquerade, plain IPv6, the appliance's address;
#   - VPP's NAT64 session table has the sessions.
# The appliance's configuration and the client's and server's runtime changes are restored.
set -uo pipefail
# shellcheck disable=SC2029,SC2154 # commands for the VMs are built here; lab.env and api.sh set the variables

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
source "$here/lab.env"
# shellcheck disable=SC1091
[ -f "$here/lab.env.local" ] && source "$here/lab.env.local"

fail=0
ok()  { printf '\e[1;32m  PASS\e[0m %s\n' "$*"; }
bad() { printf '\e[1;31m  FAIL\e[0m %s\n' "$*"; fail=1; }
# shellcheck disable=SC2086
rsh() { local vm=$1; shift; local ipvar="IP_MGMT_$vm"; ssh $SSH_OPTS "gencore@${!ipvar}" "$@"; }
# shellcheck disable=SC2086
rcp() { local ipvar="IP_MGMT_$1"; scp -q $SSH_OPTS "$2" "gencore@${!ipvar}:$3"; }
work=$(mktemp -d)
# shellcheck disable=SC1091
source "$here/api.sh"
api_login "${1:-}" || exit 1
commit() {
  local r
  r=$(api PUT /api/v1/config/candidate "$1")
  if grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r"; then echo "candidate refused: $r" >&2; return 1; fi
  printf '{"message":"%s"}' "$2" >"$work/commit.json"
  r=$(api POST /api/v1/config/commit "$work/commit.json")
  if grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r"; then echo "commit refused: $r" >&2; return 1; fi
  sleep 5
}
C6=fd00:1::10
S6=fd00:2::10
POOL=10.2.0.64
TARGET=64:ff9b::a02:a # 64:ff9b::10.2.0.10
PORT=7796

api GET /api/v1/config/running >"$work/running.json"
python3 -I - "$work/running.json" "$work/base.json" "$work/nat64.json" "$POOL" <<'EOF'
import json, sys, uuid
c = json.load(open(sys.argv[1]))["config"]
json.dump(c, open(sys.argv[2], "w"))
p, net = c["policy"], c["network"]
for i in net["interfaces"]:
    if i["name"] == "lan":
        i["addresses"].append("fd00:1::1/64")
    if i["name"] == "wan":
        i["addresses"].append("fd00:2::1/64")
p.setdefault("address_objects", []).append({"name": "n64-pool", "type": "prefix", "values": [sys.argv[4] + "/32"]})
p.setdefault("service_objects", []).append({"name": "n64-blocked", "protocol": "tcp", "ports": "5001"})
p["rules"] = [{"id": str(uuid.uuid4()), "name": "n64 no 5001", "enabled": True, "from": ["lan"], "to": ["wan"],
               "services": ["n64-blocked"], "action": "deny"}] + p["rules"]
p.setdefault("nat_rules", []).append({"id": str(uuid.uuid4()), "name": "n64", "enabled": True, "type": "nat64",
    "match": {"from_zone": "lan", "to_zone": "wan"}, "translate": {"pool": "n64-pool"}})
json.dump(c, open(sys.argv[3], "w"))
EOF

cleanup() {
  echo "== restoring"
  rsh server "sudo systemctl stop n64-echo n64-echo2 2>/dev/null; pkill -f '^python3 -m http.server 8097'; sudo ip -6 addr del $S6/64 dev wan; sudo ip -6 route del fd00:1::/64" >/dev/null 2>&1 || true
  rsh client "sudo ip -6 addr del $C6/64 dev lan; sudo ip -6 route del fd00:2::/64; sudo ip -6 route del 64:ff9b::/96; sudo ip route del $IP_WAN_server/32" >/dev/null 2>&1 || true
  if commit "$work/base.json" "FW-03 NAT64 lab check: original configuration"; then echo "  original configuration committed"; else echo "  RESTORE FAILED: $work/base.json"; fi
  rm -rf "$work"
}
trap cleanup EXIT

echo "== appliance: IPv6 on lan and wan, NAT64 from $POOL, deny tcp 5001"
commit "$work/nat64.json" "FW-03 NAT64 lab check" || exit 1
api GET /api/v1/config/running >"$work/now.json"
echo "== hosts: client $C6 (64:ff9b::/96 and fd00:2::/64 by the appliance), server $S6; echo on $PORT and 5001"
rcp server "$here/ha-probe.py" /tmp/ha-probe.py
rcp client "$here/multiwan-probe.py" /tmp/multiwan-probe.py
rsh client "sudo ip -6 addr add $C6/64 dev lan nodad && sudo ip -6 route replace fd00:2::/64 via fd00:1::1 && sudo ip -6 route replace 64:ff9b::/96 via fd00:1::1 && sudo ip route replace $IP_WAN_server/32 via $IP_LAN_appliance dev lan" || exit 1
rsh server "sudo ip -6 addr add $S6/64 dev wan nodad && sudo ip -6 route replace fd00:1::/64 via fd00:2::1" || exit 1
rsh server "sudo systemd-run --quiet --unit=n64-echo python3 /tmp/ha-probe.py server $PORT && sudo systemd-run --quiet --unit=n64-echo2 python3 /tmp/ha-probe.py server 5001" || exit 1
rsh server "mkdir -p /tmp/n64 && echo hello6 >/tmp/n64/plain.txt; setsid -f python3 -m http.server 8097 --bind :: --directory /tmp/n64 </dev/null >/dev/null 2>&1"
reach=""
for _ in $(seq 1 30); do
  if rsh client "ping -6 -c1 -W1 $S6" >/dev/null 2>&1; then reach=1; break; fi
  sleep 1
done
[ -n "$reach" ] && ok "plain IPv6 $C6 -> $S6 (ping)" || bad "no IPv6 path to $S6"

echo "== NAT64"
rsh client "python3 /tmp/multiwan-probe.py spread $TARGET $PORT 20" >"$work/tcp.json"
cat "$work/tcp.json"
python3 -I -c 'import json,sys; s=json.load(open(sys.argv[1])); sys.exit(0 if s["seen"].get(sys.argv[2],0)==20 else 1)' "$work/tcp.json" "$POOL" &&
  ok "TCP to [$TARGET]:$PORT: 20 of 20 connections, seen from $POOL" || bad "TCP through NAT64"
rsh client "rm -f /tmp/n64-st.json; python3 /tmp/multiwan-probe.py flows $TARGET $PORT 3 0.2 0 /tmp/n64-st.json" >"$work/udp.json"
python3 -I -c 'import json,sys; u=json.load(open(sys.argv[1]))["udp"]; print("  udp:", u); sys.exit(0 if u["received"]>=10 and [a for _,a in u["changes"]]==[sys.argv[2]] else 1)' "$work/udp.json" "$POOL" &&
  ok "UDP to [$TARGET]:$PORT, seen from $POOL" || bad "UDP through NAT64"
# The control: the echo on 5001 answers on the server itself, so a failure below is the policy's.
rcp server "$here/multiwan-probe.py" /tmp/multiwan-probe.py
rsh server "python3 /tmp/multiwan-probe.py spread 127.0.0.1 5001 1" | grep -q '"failed": 0' && ok "control: the echo on 5001 answers locally" || bad "control: nothing answers on 5001"
if rsh client "python3 /tmp/multiwan-probe.py spread $TARGET 5001 1" | grep -q '"failed": 1'; then
  ok "tcp 5001 through NAT64 is denied by the policy"
else bad "tcp 5001 through NAT64 was not denied"; fi
rsh appliance "sudo vppctl show nat64 session table all" >"$work/sessions.txt"
grep -q "$POOL" "$work/sessions.txt" && ok "NAT64 sessions from $POOL in VPP" || bad "no NAT64 session from $POOL: $(head -20 "$work/sessions.txt")"

echo "== the wan's other traffic"
rsh client "python3 /tmp/multiwan-probe.py spread $IP_WAN_server $PORT 5" >"$work/v4.json"
python3 -I -c 'import json,sys; s=json.load(open(sys.argv[1])); sys.exit(0 if s["seen"].get(sys.argv[2],0)==5 else 1)' "$work/v4.json" "$IP_WAN_appliance" &&
  ok "IPv4 masquerade to $IP_WAN_server, seen from $IP_WAN_appliance" || bad "IPv4 masquerade: $(cat "$work/v4.json")"
[ "$(rsh client "curl -s -m 5 -g http://[$S6]:8097/plain.txt")" = hello6 ] && ok "plain IPv6 TCP to [$S6]:8097" || bad "plain IPv6 TCP"
rsh server "ping -c1 -W1 $IP_WAN_appliance" >/dev/null && ok "the server pings the appliance's $IP_WAN_appliance" || bad "the appliance's address does not answer"
rsh client "ping -6 -c1 -W1 fd00:1::1" >/dev/null && ok "the client pings the appliance's fd00:1::1" || bad "the appliance's IPv6 address does not answer"

[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
