#!/usr/bin/env bash
# DP-08 lab probe (ADR-0057; guide section 12): how close one TCP connection gets to a rule's
# rate limit against the round trip, with NAT on and off. Run on the lab host:
#   tools/lab/policer-rtt-probe.sh [install.conf]
# It limits the LAN-to-Internet rule to 5 Mbit/s (rate_limit_kbps), then for NAT on (the lab's
# masquerade) and off (the server routes 10.1.0.0/24 back by the appliance) and for 0, 1, 5 and
# 20 ms of delay added on the server's side, runs one iperf3 stream for 10 s each way and prints
# the rate reached and TCP's retransmissions. Fails only if a measurement exceeds the limit by
# more than 5%. The appliance's configuration and the server's delay are restored.
set -uo pipefail
# shellcheck disable=SC2029,SC2154 # commands for the VMs are built here; lab.env and api.sh set the variables

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
source "$here/lab.env"
# shellcheck disable=SC1091
[ -f "$here/lab.env.local" ] && source "$here/lab.env.local"

fail=0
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
LIMIT=5

api GET /api/v1/config/running >"$work/running.json"
python3 -I - "$work/running.json" "$work/base.json" "$work/nat-on.json" "$work/nat-off.json" "$LIMIT" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))["config"]
json.dump(c, open(sys.argv[2], "w"))
for r in c["policy"]["rules"]:
    if r["action"] == "allow" and "lan" in r["from"] and "wan" in r["to"]:
        r["rate_limit_kbps"] = int(sys.argv[5]) * 1000
json.dump(c, open(sys.argv[3], "w"))
c["policy"]["nat_rules"] = []
json.dump(c, open(sys.argv[4], "w"))
EOF

sdev=$(rsh server "ip -o route get $IP_LAN_client | sed -n 's/.* dev \([^ ]*\).*/\1/p'")
cleanup() {
  echo "== restoring"
  rsh server "sudo tc qdisc del dev $sdev root 2>/dev/null; pkill -x iperf3" || true
  if commit "$work/base.json" "DP-08 lab probe: original configuration"; then echo "  original configuration committed"; else echo "  RESTORE FAILED: $work/base.json"; fi
  rm -rf "$work"
}
trap cleanup EXIT
rsh server "pkill -x iperf3; iperf3 -s -D -p 5201" || exit 1

measure() { # measure <extra iperf3 args>: prints "<Mbit/s> <retransmissions>"
  rsh client "iperf3 -c $IP_WAN_server -p 5201 -t 10 -O 2 -P 1 $1 -J" | python3 -I -c '
import json,sys
e=json.load(sys.stdin)["end"]
print(round(e["sum_received"]["bits_per_second"]/1e6,2), e["sum_sent"].get("retransmits","-"))' 2>/dev/null || echo "- -"
}

printf '\n%-4s %-6s %-22s %-22s\n' NAT delay "download Mbit/s (retr)" "upload Mbit/s (retr)"
for nat in on off; do
  commit "$work/nat-$nat.json" "DP-08 lab probe: limit $LIMIT Mbit/s, NAT $nat" || exit 1
  for d in 0 1 5 20; do
    if [ "$d" = 0 ]; then rsh server "sudo tc qdisc del dev $sdev root 2>/dev/null" || true
    else rsh server "sudo tc qdisc replace dev $sdev root netem delay ${d}ms limit 10000"; fi
    read -r dn dr <<<"$(measure -R)"
    read -r un ur <<<"$(measure "")"
    printf '%-4s %-6s %-22s %-22s\n' "$nat" "${d}ms" "$dn ($dr, $(python3 -I -c 'import sys; print(round(100*float(sys.argv[1])/float(sys.argv[2])))' "$dn" $LIMIT 2>/dev/null || echo -)%)" \
      "$un ($ur, $(python3 -I -c 'import sys; print(round(100*float(sys.argv[1])/float(sys.argv[2])))' "$un" $LIMIT 2>/dev/null || echo -)%)"
    for v in "$dn" "$un"; do
      python3 -I -c 'import sys; sys.exit(0 if sys.argv[1]=="-" or float(sys.argv[1])<=1.05*float(sys.argv[2]) else 1)' "$v" $LIMIT || { echo "  FAIL $v Mbit/s exceeds the limit"; fail=1; }
    done
  done
done
echo
[ $fail = 0 ] && echo "limit never exceeded by more than 5%" || echo "LIMIT EXCEEDED"
exit $fail
