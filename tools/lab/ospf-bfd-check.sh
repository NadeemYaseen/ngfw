#!/usr/bin/env bash
# ENG-01 lab check: OSPF with BFD between the appliance (wan, 10.2.0.1) and the lab server's FRR
# (10.2.0.10, which provisioning sets up with ospfd on 10.2.0.0/24). Run on the lab host:
#   tools/lab/ospf-bfd-check.sh [install.conf]
# It commits OSPF area 0 on wan with BFD (lan passive), turns on BFD on the server's wan
# (runtime only) and gives the server a dummy 172.31.77.0/24 to advertise, then checks:
#   - the adjacency is Full, the BFD session up, the route in VPP's FIB, BFD in the routing status;
#   - with the server dropping everything from the appliance, the appliance loses the neighbor
#     within 3 s (BFD's 0.9 s, not the 40 s dead interval) and the route leaves VPP;
#   - adjacency and BFD come back when the drop is removed.
# The appliance's configuration and the server's runtime state are restored at the end.
# The admin password is ADMIN_PASSWORD of the install.conf given, else the lab provisioning's.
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
avtysh() { rsh appliance "sudo ip netns exec dataplane vtysh -c '$1'"; }

api GET /api/v1/config/running >"$work/running.json"
python3 -I - "$work/running.json" "$work/base.json" "$work/ospf.json" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))["config"]
json.dump(c, open(sys.argv[2], "w"))
c["network"].setdefault("routing", {})["ospf"] = {
    "router_id": "10.2.0.1",
    "areas": [{"id": "0", "interfaces": ["wan", "lan"], "passive": ["lan"], "bfd": True}],
}
json.dump(c, open(sys.argv[3], "w"))
EOF

cleanup() {
  echo "== restoring"
  rsh server "sudo nft delete table inet ospfbfdtest 2>/dev/null; sudo ip link del ospftest 2>/dev/null; sudo vtysh -c 'conf t' -c 'interface wan' -c 'no ip ospf bfd' -c 'end'" >/dev/null
  rm -rf "$work"
  if commit "$work/base.json" "ENG-01 lab check: original configuration"; then echo "  original configuration committed"; else echo "  RESTORE FAILED: $work/base.json"; fi
}
trap cleanup EXIT

echo "== server: a prefix to advertise and BFD on wan (runtime)"
rsh server "sudo ip link add ospftest type dummy && sudo ip addr add 172.31.77.1/24 dev ospftest && sudo ip link set ospftest up"
rsh server "sudo vtysh -c 'conf t' -c 'interface wan' -c 'ip ospf bfd' -c 'end'"

echo "== appliance: OSPF area 0 on wan with BFD"
commit "$work/ospf.json" "ENG-01 lab check: OSPF with BFD" || exit 1
echo "-- frr.conf ospf part on the appliance"
avtysh "show running-config" | sed -n '/^interface wan/,/^exit/p;/^router ospf/,/^exit/p' 

full=""
for _ in $(seq 1 60); do
  if avtysh "show ip ospf neighbor" | grep -q "10.2.0.10.*Full"; then full=1; break; fi
  sleep 2
done
[ -n "$full" ] && ok "OSPF adjacency with 10.2.0.10 Full" || bad "no Full adjacency: $(avtysh 'show ip ospf neighbor')"
sleep 3
bfd=$(avtysh "show bfd peers brief")
echo "$bfd"
grep -q "10.2.0.10.*up" <<<"$bfd" && ok "BFD session with 10.2.0.10 up" || bad "BFD session not up"
avtysh "show ip ospf neighbor 10.2.0.10 detail" | grep -i -A3 "bfd" | head -6
rt=$(rsh appliance "sudo vppctl show ip fib 172.31.77.0/24")
grep -q "10.2.0.10" <<<"$rt" && ok "172.31.77.0/24 via 10.2.0.10 in the VPP FIB" || bad "route not in VPP: $rt"
api GET /api/v1/routing/status >"$work/status.json"
python3 -I -c 'import json,sys; s=json.load(open(sys.argv[1])); print(json.dumps(s.get("ospf", s), indent=1)[:1200])' "$work/status.json"
grep -qi '"bfd' "$work/status.json" && ok "routing status carries the BFD state" || bad "routing status without BFD state"

echo "== failure: the server drops everything from 10.2.0.1"
# The appliance polls its own neighbor table every ~0.1 s for 15 s; the server's drop is set at
# a known point of the appliance's clock (offset measured below).
rsh appliance "sudo sh -c 'end=\$((\$(date +%s)+15)); while [ \$(date +%s) -lt \$end ]; do printf \"%s \" \$(date +%s.%N); ip netns exec dataplane vtysh -c \"show ip ospf neighbor\" | grep -c 10.2.0.10; sleep 0.1; done'" >"$work/poll.txt" &
poller=$!
sleep 3
a0=$(rsh appliance "date +%s.%N"); s0=$(rsh server "date +%s.%N"); a1=$(rsh appliance "date +%s.%N")
t_block=$(rsh server "sudo nft add table inet ospfbfdtest && sudo nft add chain inet ospfbfdtest in '{ type filter hook input priority -100; }' && sudo nft add rule inet ospfbfdtest in ip saddr 10.2.0.1 drop && date +%s.%N")
wait $poller
python3 -I - "$work/poll.txt" "$a0" "$s0" "$a1" "$t_block" <<'EOF'
import sys
poll = [l.split() for l in open(sys.argv[1]) if len(l.split()) == 2]
a0, s0, a1, tb = map(float, sys.argv[2:6])
offset = s0 - (a0 + a1) / 2          # server clock minus appliance clock (approx.)
tb_a = tb - offset                   # block time on the appliance's clock
gone = [float(t) for t, n in poll if float(t) > tb_a and n == "0"]
print(f"clock offset server-appliance {offset*1000:.0f} ms (rtt-bound {abs(a1-a0)*1000:.0f} ms)")
if not gone:
    print("RESULT neighbor never went away"); sys.exit(1)
d = gone[0] - tb_a
print(f"RESULT neighbor gone {d:.2f} s after the block")
sys.exit(0 if d < 3 else 1)
EOF
[ $? = 0 ] && ok "neighbor gone within 3 s (BFD, not the 40 s dead interval)" || bad "neighbor not gone within 3 s"
rt=$(rsh appliance "sudo vppctl show ip fib 172.31.77.0/24")
grep -q "10.2.0.10" <<<"$rt" && bad "route still via 10.2.0.10 in VPP after the failure" || ok "route withdrawn from VPP"
rsh appliance "sudo journalctl -u frr --since '-30s' --no-pager" | grep -i -E "bfd|ospf.*(down|deleted)" | tail -5

echo "== recovery"
rsh server "sudo nft delete table inet ospfbfdtest"
full=""
for _ in $(seq 1 40); do
  if avtysh "show ip ospf neighbor" | grep -q "10.2.0.10.*Full"; then full=1; break; fi
  sleep 2
done
[ -n "$full" ] && ok "adjacency back to Full" || bad "adjacency did not come back"
sleep 3
avtysh "show bfd peers brief" | grep -q "10.2.0.10.*up" && ok "BFD up again" || bad "BFD not up again"
[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
