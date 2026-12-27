#!/usr/bin/env bash
# DPI-04 lab check (ADR-0057; ADR-0034): rate limits per application on the lab appliance. Run on
# the lab host:
#   tools/lab/app-limit-check.sh [install.conf]
# Two allow rules with applications and a limit go before the LAN-to-Internet rule:
#   - "al bulk": the custom application GencoreBulk (tcp 5202, DPI-06), 8 Mbit/s;
#   - "al yt": nDPI's YouTube, recognised from the HTTP Host of a request to the lab server, 4 Mbit/s.
# With 20 ms of delay on the server's side, the application's traffic must reach 85% to 105% of
# its limit, and traffic of the same zones that is not the application must exceed the limit
# clearly (more than twice), so the limit is the application's and not the zones'.
# The appliance's configuration and the server's runtime changes are restored.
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
BULK=8
YT=4

api GET /api/v1/config/running >"$work/running.json"
python3 -I - "$work/running.json" "$work/base.json" "$work/apps.json" "$BULK" "$YT" <<'EOF'
import json, sys, uuid
c = json.load(open(sys.argv[1]))["config"]
json.dump(c, open(sys.argv[2], "w"))
bulk, yt = int(sys.argv[4]) * 1000, int(sys.argv[5]) * 1000
p = c["policy"]
c.setdefault("security", {}).setdefault("dpi", {}).setdefault("custom_apps", []).append(
    {"name": "GencoreBulk", "ports": ["tcp:5202"]})
p.setdefault("app_objects", []).extend([{"name": "al-bulk", "apps": ["GencoreBulk"]}, {"name": "al-yt", "apps": ["YouTube"]}])
rule = lambda name, app, kbps: {"id": str(uuid.uuid4()), "name": name, "enabled": True, "from": ["lan"], "to": ["wan"],
                                "apps": [app], "action": "allow", "rate_limit_kbps": kbps}
p["rules"] = [rule("al bulk", "al-bulk", bulk), rule("al yt", "al-yt", yt)] + p["rules"]
json.dump(c, open(sys.argv[3], "w"))
EOF

sdev=$(rsh server "ip -o route get $IP_LAN_client | sed -n 's/.* dev \([^ ]*\).*/\1/p'")
cleanup() {
  echo "== restoring"
  rsh server "sudo tc qdisc del dev $sdev root 2>/dev/null; pkill -x iperf3; sudo systemctl stop al-web 2>/dev/null" || true
  if commit "$work/base.json" "DPI-04 lab check: original configuration"; then echo "  original configuration committed"; else echo "  RESTORE FAILED: $work/base.json"; fi
  rm -rf "$work"
}
trap cleanup EXIT

echo "== server: 20 ms on $sdev, iperf3 on 5201 and 5202, a web server on 80 with a 12 MB file"
rsh server "sudo tc qdisc replace dev $sdev root netem delay 20ms limit 10000; pkill -x iperf3; iperf3 -s -D -p 5201; iperf3 -s -D -p 5202" || exit 1
rsh server "mkdir -p /tmp/al-www && head -c 12000000 /dev/urandom >/tmp/al-www/video.bin && sudo systemd-run --quiet --unit=al-web python3 -m http.server 80 --directory /tmp/al-www" || exit 1
echo "== the rules: GencoreBulk $BULK Mbit/s, YouTube $YT Mbit/s"
commit "$work/apps.json" "DPI-04 lab check: rate limits per application" || exit 1
sleep 2

mbps() { python3 -I -c 'import json,sys; print(round(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6,2))' 2>/dev/null; }
pct() { python3 -I -c 'import sys; print(round(100*float(sys.argv[1])/float(sys.argv[2])))' "$1" "$2"; }
limited() { # limited <label> <measured> <limit>
  if [ -n "$2" ] && python3 -I -c 'import sys; v,l=map(float,sys.argv[1:]); sys.exit(0 if 0.85*l<=v<=1.05*l else 1)' "$2" "$3"; then
    ok "$1: $2 Mbit/s of $3 ($(pct "$2" "$3")%)"
  else bad "$1: ${2:-none} Mbit/s of $3 (want 85-105%)"; fi
}
free() { # free <label> <measured> <limit>
  if [ -n "$2" ] && python3 -I -c 'import sys; v,l=map(float,sys.argv[1:]); sys.exit(0 if v>2*l else 1)' "$2" "$3"; then
    ok "$1: $2 Mbit/s, not held to $3"
  else bad "$1: ${2:-none} Mbit/s (want more than twice $3)"; fi
}
web() { # web <host header>: download rate in Mbit/s
  rsh client "curl -s -o /dev/null -m 60 -H 'Host: $1' -w '%{speed_download}' http://$IP_WAN_server/video.bin" |
    python3 -I -c 'import sys; print(round(float(sys.stdin.read())*8/1e6,2))' 2>/dev/null
}

echo "== GencoreBulk (custom application, tcp 5202)"
limited "download, 4 streams to 5202" "$(rsh client "iperf3 -c $IP_WAN_server -p 5202 -t 10 -P 4 -O 2 -R -J" | mbps)" $BULK
limited "upload, 4 streams to 5202" "$(rsh client "iperf3 -c $IP_WAN_server -p 5202 -t 10 -P 4 -O 2 -J" | mbps)" $BULK
free "the same zones, tcp 5201 (no application rule)" "$(rsh client "iperf3 -c $IP_WAN_server -p 5201 -t 10 -P 4 -O 2 -R -J" | mbps)" $BULK

echo "== YouTube (nDPI, by the HTTP Host)"
limited "download as www.youtube.com" "$(web www.youtube.com)" $YT
free "the same server as files.example.org" "$(web files.example.org)" $YT

[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
