#!/usr/bin/env bash
# DP-18 step 5 (ADR-0073 §6): multi-WAN acceptance on the lab with two WANs. Run on the lab host:
#   tools/lab/multiwan-check.sh [install.conf]
# The second WAN is VLAN 100 on the wan link: the appliance's wan2 (10.3.0.1/24) and the
# server's wan.100 (10.3.0.10/24). The server's 198.51.100.10 stands for the Internet; it is
# reachable by either link. The check commits two links (isp1 on wan weight 1, isp2 on wan2
# weight 3, each monitored by pinging its gateway) and checks:
#   1. weights: of 1000 new connections, isp2 carries 75% +- 5 points;
#   2. failover: the server drops the link of a running UDP flow; the flow continues on the
#      other link within 3 s, and new connections all take the other link;
#   3. sticky: TCP connections on the other link run through the failure and the recovery
#      without a break or a change of address; the UDP flow stays on its new link after the
#      recovery; new connections use both links again; the API shows both links up.
# The server's echo is ha-probe.py; the client side multiwan-probe.py. The appliance's
# configuration and the server's and client's runtime changes are restored at the end.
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
rcp() { local vm=$1 ipvar="IP_MGMT_$1"; scp -q $SSH_OPTS "$2" "gencore@${!ipvar}:$3"; }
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
  sleep 8
}
INET=198.51.100.10
PORT=7790
A1=10.2.0.1   # isp1's address
A2=10.3.0.1   # isp2's address

api GET /api/v1/config/running >"$work/running.json"
python3 -I - "$work/running.json" "$work/base.json" "$work/mwan.json" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))["config"]
json.dump(c, open(sys.argv[2], "w"))
n = c["network"]
n.setdefault("vlans", []).append({"name": "wan2", "parent": "wan", "id": 100, "addresses": ["10.3.0.1/24"]})
n["multi_wan"] = {"links": [
    {"name": "isp1", "interface": "wan", "gateway": "10.2.0.10", "weight": 1, "monitor": {"targets": ["10.2.0.10"]}},
    {"name": "isp2", "interface": "wan2", "gateway": "10.3.0.10", "weight": 3, "monitor": {"targets": ["10.3.0.10"]}},
]}
for z in c["policy"]["zones"]:
    if z["name"] == "wan":
        z["interfaces"].append("wan2")
json.dump(c, open(sys.argv[3], "w"))
EOF

cleanup() {
  echo "== restoring"
  rsh server "sudo systemctl stop mwan-echo 2>/dev/null; sudo nft delete table inet mwantest 2>/dev/null; sudo ip link del wan.100 2>/dev/null; sudo ip addr del $INET/32 dev lo 2>/dev/null" || true
  rsh client "sudo ip route del $INET/32 2>/dev/null" || true
  if commit "$work/base.json" "DP-18 lab check: original configuration"; then echo "  original configuration committed"; else echo "  RESTORE FAILED: $work/base.json"; fi
  rm -rf "$work"
}
trap cleanup EXIT

echo "== server: wan.100, the Internet address $INET and the echo; client: a route to it"
rcp server "$here/ha-probe.py" /tmp/ha-probe.py
rcp client "$here/multiwan-probe.py" /tmp/multiwan-probe.py
rsh server "sudo ip link add link wan name wan.100 type vlan id 100 && sudo ip addr add 10.3.0.10/24 dev wan.100 && sudo ip link set wan.100 up && sudo ip addr add $INET/32 dev lo && sudo systemd-run --quiet --unit=mwan-echo python3 /tmp/ha-probe.py server $PORT $INET" || exit 1
rsh client "sudo ip route replace $INET/32 via $IP_LAN_appliance dev lan" || exit 1

echo "== appliance: two links, isp1 (wan, weight 1) and isp2 (wan2, weight 3)"
commit "$work/mwan.json" "DP-18 lab check: two WAN links" || exit 1
links() { api GET /api/v1/network/wan-links >"$work/links.json"; python3 -I -c '
import json,sys
for l in json.load(open(sys.argv[1]))["links"]:
    print(l["name"], "up" if l["up"] else "down", l.get("address"), l.get("loss_percent"), l.get("latency_ms"), l.get("reason") or "")' "$work/links.json"; }
up=""
for _ in $(seq 1 30); do
  if [ "$(links | grep -c ' up ')" = 2 ]; then up=1; break; fi
  sleep 2
done
links
[ -n "$up" ] && ok "both links up" || { bad "links not up"; exit 1; }

echo "== 1. weights over 1000 connections"
rsh client "python3 /tmp/multiwan-probe.py spread $INET $PORT 1000" >"$work/spread.json"
cat "$work/spread.json"
python3 -I - "$work/spread.json" $A1 $A2 <<'EOF' && ok "isp2's share within 5 points of 75%" || bad "isp2's share off"
import json, sys
s = json.load(open(sys.argv[1])); a1, a2 = sys.argv[2:4]
n1, n2 = s["seen"].get(a1, 0), s["seen"].get(a2, 0)
share = n2 / max(1, n1 + n2)
print(f"  isp1 {n1}, isp2 {n2}, other {sum(s['seen'].values()) - n1 - n2}, failed {s['failed']}: isp2 {share:.1%}")
sys.exit(0 if abs(share - 0.75) <= 0.05 and s["failed"] == 0 and n1 + n2 == s["count"] else 1)
EOF

echo "== 2-3. failover and recovery with running connections"
# 16 TCP connections (so that some take each link) and one UDP flow for 45 s, a message every 0.1 s.
# The previous run's status file goes first, before the probe starts (not in its command: the
# wait below would find the old file and the probe's removal race the read).
rsh client "rm -f /tmp/mwan-status.json"
rsh client "python3 /tmp/multiwan-probe.py flows $INET $PORT 45 0.1 16 /tmp/mwan-status.json" >"$work/flows.json" &
flows=$!
# The probe writes it once every flow has had a reply, after 5 s at the latest.
t_end=$((SECONDS + 20))
while [ $SECONDS -lt $t_end ]; do rsh client "test -s /tmp/mwan-status.json" && break; sleep 0.5; done
rsh client "cat /tmp/mwan-status.json" >"$work/status.json"
cat "$work/status.json"; echo
failed=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["udp"])' "$work/status.json")
case "$failed" in
  "$A1") fiface=wan;     other=$A2 ;;
  "$A2") fiface=wan.100; other=$A1 ;;
  *) bad "the UDP flow has no link: $failed"; wait $flows; cat "$work/flows.json"; exit 1 ;;
esac
sleep 3
echo "-- the server drops everything from $failed on $fiface (the UDP flow's link)"
rsh server "sudo nft add table inet mwantest && sudo nft add chain inet mwantest in '{ type filter hook input priority -100; }' && sudo nft add rule inet mwantest in iifname $fiface ip saddr $failed drop"
sleep 6
links
links | grep -q "^isp. down $failed" && ok "the failed link is down in the API" || bad "the failed link is not down in the API"
rsh client "python3 /tmp/multiwan-probe.py spread $INET $PORT 100" >"$work/spread-down.json"
python3 -I -c 'import json,sys; s=json.load(open(sys.argv[1])); print("  during the failure:", s); sys.exit(0 if s["seen"].get(sys.argv[2],0)==100 else 1)' "$work/spread-down.json" "$other" &&
  ok "new connections all take the other link" || bad "new connections during the failure"
sleep 4
echo "-- recovery"
rsh server "sudo nft delete table inet mwantest"
sleep 9
links
[ "$(links | grep -c ' up ')" = 2 ] && ok "both links up again" || bad "the link did not come back"
rsh client "python3 /tmp/multiwan-probe.py spread $INET $PORT 200" >"$work/spread-up.json"
python3 -I -c 'import json,sys; s=json.load(open(sys.argv[1])); print("  after the recovery:", s); sys.exit(0 if len([v for v in s["seen"].values() if v>0])==2 else 1)' "$work/spread-up.json" &&
  ok "new connections use both links again" || bad "new connections after the recovery"
wait $flows
python3 -I - "$work/flows.json" "$failed" "$other" <<'EOF'
import json, sys
f = json.load(open(sys.argv[1])); failed, other = sys.argv[2:4]
rc = 0
u = f.pop("udp")
print(f"  udp: changes {u['changes']}, longest gap {u['max_gap_s']} s, received {u['received']}/{u['sent']}")
addrs = [a for _, a in u["changes"]]
if addrs == [failed, other] and u["max_gap_s"] < 3:
    print(f"PASS the UDP flow moved to {other} once, after {u['max_gap_s']} s, and stayed there through the recovery")
else:
    print("FAIL the UDP flow: expected one move to the other link within 3 s"); rc = 1
surviving = 0
for name, t in sorted(f.items()):
    addrs = [a for _, a in t["changes"]]
    if addrs[:1] == [other]:
        good = addrs == [other] and not t["error"] and t["received"] == t["sent"]
        print(f"{'PASS' if good else 'FAIL'} {name} on the surviving link: changes {t['changes']}, {t['received']}/{t['sent']}, gap {t['max_gap_s']} s, error {t['error']}")
        rc |= 0 if good else 1
        surviving += 1
    else:
        print(f"  info {name} on the failed link (ends or stalls by design: the server sees a new address): changes {t['changes']}, error {t['error']}")
if not surviving:
    print("FAIL no TCP connection took the surviving link: stickiness not shown (run again)"); rc = 1
sys.exit(rc)
EOF
[ $? = 0 ] && ok "flows: failover and stickiness" || bad "flows"
[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
