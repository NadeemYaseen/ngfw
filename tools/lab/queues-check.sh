#!/usr/bin/env bash
# DP-16 lab check (ADR-0066 §1): queues per client on the lab appliance. Run on the lab host:
#   tools/lab/queues-check.sh [install.conf]
# It commits two queues and no rule change:
#   - qc-every: every client of zone lan, 8 Mbit/s each way, per client;
#   - qc-vip: the exception for one client (10.1.0.11, a second address on the client VM),
#     16 Mbit/s each way.
# With 20 ms of delay on the server's side (an Internet round trip; guide section 12), iperf3
# with 4 streams from each client address must reach 90% to 105% of its queue's limit, alone
# and with both clients at once (each client its own budget). The acceptance is "within 5%":
# never more than 5% over the limit; the 90% floor is what TCP reaches through a policer
# (TestLiveQueues: 98% on the dev VPP).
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
C1=$IP_LAN_client
C2=10.1.0.11
EVERY=8
VIP=16

api GET /api/v1/config/running >"$work/running.json"
python3 -I - "$work/running.json" "$work/base.json" "$work/queues.json" "$C2" "$EVERY" "$VIP" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))["config"]
json.dump(c, open(sys.argv[2], "w"))
c2, every, vip = sys.argv[4], int(sys.argv[5]) * 1000, int(sys.argv[6]) * 1000
p = c["policy"]
p.setdefault("address_objects", []).append({"name": "qc-vip", "type": "prefix", "values": [c2 + "/32"]})
p["queues"] = [
    {"name": "qc-every", "enabled": True, "addresses": ["any"], "zones": ["lan"],
     "download_kbps": every, "upload_kbps": every, "per": "client"},
    {"name": "qc-vip", "enabled": True, "addresses": ["qc-vip"],
     "download_kbps": vip, "upload_kbps": vip, "per": "client"},
]
json.dump(c, open(sys.argv[3], "w"))
EOF

sdev=$(rsh server "ip -o route get $C1 | sed -n 's/.* dev \([^ ]*\).*/\1/p'")
cleanup() {
  echo "== restoring"
  rsh server "sudo tc qdisc del dev $sdev root 2>/dev/null; pkill -x iperf3" || true
  rsh client "sudo ip addr del $C2/24 dev lan 2>/dev/null" || true
  if commit "$work/base.json" "DP-16 lab check: original configuration"; then echo "  original configuration committed"; else echo "  RESTORE FAILED: $work/base.json"; fi
  rm -rf "$work"
}
trap cleanup EXIT

echo "== client: second address $C2; server: 20 ms on $sdev and two iperf3 servers"
rsh client "sudo ip addr add $C2/24 dev lan" || exit 1
rsh server "sudo tc qdisc replace dev $sdev root netem delay 20ms limit 10000; pkill -x iperf3; iperf3 -s -D -p 5201; iperf3 -s -D -p 5202" || exit 1
sleep 1

echo "== the queues: every lan client $EVERY Mbit/s, $C2 $VIP Mbit/s"
commit "$work/queues.json" "DP-16 lab check: queues" || exit 1
api GET /api/v1/config/running >"$work/now.json"
python3 -I -c 'import json,sys
a=json.load(open(sys.argv[1]))["policy"]["rules"]; b=json.load(open(sys.argv[2]))["config"]["policy"]["rules"]
sys.exit(0 if a==b else 1)' "$work/base.json" "$work/now.json" && ok "no rule changed" || bad "rules differ"

mbps() { python3 -I -c 'import json,sys; print(round(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6,2))' 2>/dev/null; }
verdict() { # verdict <label> <measured> <limit>
  if [ -n "$2" ] && python3 -I -c 'import sys; v,l=map(float,sys.argv[1:]); sys.exit(0 if 0.90*l<=v<=1.05*l else 1)' "$2" "$3"; then
    ok "$1: $2 Mbit/s of $3 ($(python3 -I -c 'import sys; print(round(100*float(sys.argv[1])/float(sys.argv[2])))' "$2" "$3")%)"
  else bad "$1: ${2:-none} Mbit/s of $3 (want 90-105%)"; fi
}
run() { # run <bind> <port> <extra args>
  rsh client "iperf3 -c $IP_WAN_server -B $1 -p $2 -t 10 -P 4 -O 2 $3 -J" | mbps
}

echo "== one client at a time"
verdict "$C1 download (qc-every)" "$(run "$C1" 5201 -R)" $EVERY
verdict "$C1 upload (qc-every)" "$(run "$C1" 5201 "")" $EVERY
verdict "$C2 download (qc-vip)" "$(run "$C2" 5201 -R)" $VIP
verdict "$C2 upload (qc-vip)" "$(run "$C2" 5201 "")" $VIP

echo "== both clients at once (download)"
run "$C1" 5201 -R >"$work/c1" &
p1=$!
run "$C2" 5202 -R >"$work/c2" &
p2=$!
wait $p1 $p2
verdict "$C1 download beside $C2" "$(cat "$work/c1")" $EVERY
verdict "$C2 download beside $C1" "$(cat "$work/c2")" $VIP

[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
