#!/usr/bin/env bash
# CAP-01 lab check over IPv6 (ADR-0060): alert-triggered capture of an IPv6 connection, with
# Suricata on the appliance and gdpi's pre-alert window. Run on the lab host:
#   tools/lab/capture-v6-check.sh [install.conf]
# It adds fd00:1::1/64 on lan and fd00:2::1/64 on wan (client fd00:1::10, server fd00:2::10),
# a capture profile cv6-on-alert (on_alert_only), a Detect profile and a rule lan -> wan tcp
# 8083 with both. The server's web server answers plain.txt and id.txt (an attack response,
# "uid=0(root)"). Checks:
#   - the clean request is not kept; the alerting one is, with trigger "alert";
#   - its pcap holds the connection from the SYN (the pre-alert window) and the payload;
#   - the capture names its profile (cv6-on-alert);
#   - the alert is in the alerts API.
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
C6=fd00:1::10
S6=fd00:2::10

api GET /api/v1/config/running >"$work/running.json"
python3 -I - "$work/running.json" "$work/base.json" "$work/cv6.json" <<'EOF'
import json, sys, uuid
c = json.load(open(sys.argv[1]))["config"]
json.dump(c, open(sys.argv[2], "w"))
p, sec, net = c["policy"], c.setdefault("security", {}), c["network"]
for i in net["interfaces"]:
    if i["name"] == "lan":
        i["addresses"].append("fd00:1::1/64")
    if i["name"] == "wan":
        i["addresses"].append("fd00:2::1/64")
p.setdefault("service_objects", []).append({"name": "cv6-web", "protocol": "tcp", "ports": "8083"})
sec.setdefault("capture_profiles", []).append({"name": "cv6-on-alert", "on_alert_only": True, "snaplen": 1600})
sec.setdefault("ips_profiles", []).append({"name": "cv6-detect", "mode": "ids"})
p["rules"] = [{"id": str(uuid.uuid4()), "name": "cv6 web", "enabled": True, "from": ["lan"], "to": ["wan"],
               "services": ["cv6-web"], "action": "allow", "ips_profile": "cv6-detect",
               "capture_profile": "cv6-on-alert"}] + p["rules"]
json.dump(c, open(sys.argv[3], "w"))
EOF

cleanup() {
  echo "== restoring"
  rsh server "pkill -f '^python3 -m http.server 8083'; sudo ip -6 addr del $S6/64 dev wan; sudo ip -6 route del fd00:1::/64" >/dev/null 2>&1 || true
  rsh client "sudo ip -6 addr del $C6/64 dev lan; sudo ip -6 route del fd00:2::/64" >/dev/null 2>&1 || true
  if commit "$work/base.json" "CAP-01 IPv6 lab check: original configuration"; then echo "  original configuration committed"; else echo "  RESTORE FAILED: $work/base.json"; fi
  rm -rf "$work"
}
# CV6_KEEP=1 leaves everything in place to look into a failure; the original configuration's
# file is printed (commit it, then remove the addresses by hand).
if [ "${CV6_KEEP:-0}" = 1 ]; then
  cp "$work/base.json" /tmp/cv6-base.json
  trap 'echo "CV6_KEEP: left in place; the original configuration is /tmp/cv6-base.json"; rm -rf "$work"' EXIT
else
  trap cleanup EXIT
fi

echo "== appliance: IPv6 on lan and wan, the capture profile and the rule"
commit "$work/cv6.json" "CAP-01 IPv6 lab check" || exit 1
echo "== client $C6, server $S6 with a web server on 8083"
rsh client "sudo ip -6 addr add $C6/64 dev lan nodad && sudo ip -6 route replace fd00:2::/64 via fd00:1::1" || exit 1
rsh server "sudo ip -6 addr add $S6/64 dev wan nodad && sudo ip -6 route replace fd00:1::/64 via fd00:2::1" || exit 1
rsh server "mkdir -p /tmp/cv6 && echo hello6 >/tmp/cv6/plain.txt && printf 'uid=0(root) gid=0(root) groups=0(root)\n' >/tmp/cv6/id.txt; setsid -f python3 -m http.server 8083 --bind :: --directory /tmp/cv6 </dev/null >/dev/null 2>&1"
# IPv6 needs neighbor discovery on both sides after the commit; wait until it works.
reach=""
for _ in $(seq 1 30); do
  if rsh client "ping -6 -c1 -W1 $S6" >/dev/null 2>&1; then reach=1; break; fi
  sleep 1
done
[ -n "$reach" ] && ok "IPv6 from $C6 to $S6 through the appliance" || bad "no IPv6 path to $S6"
sleep 1
since=$(rsh appliance "date -u +%Y-%m-%dT%H:%M:%S+00:00")
r=$(rsh client "curl -s -m 10 -g http://[$S6]:8083/plain.txt")
[ "$r" = hello6 ] && ok "the clean request over IPv6 passed" || bad "clean request: '$r'"
sleep 2
r=$(rsh client "curl -s -m 10 -g http://[$S6]:8083/id.txt")
grep -q "uid=0(root)" <<<"$r" && ok "the alerting response passed (Detect)" || bad "alerting request: '$r'"

echo "== the capture (capd closes a segment within 5 minutes; open ones are listed)"
sessions=""
for _ in $(seq 1 36); do
  api GET "/api/v1/captures?addr=$C6&limit=20" >"$work/caps.json"
  sessions=$(python3 -I -c 'import json,sys
from datetime import datetime
since=datetime.fromisoformat(sys.argv[2])
s=[x for x in json.load(open(sys.argv[1])).get("sessions",[]) if datetime.fromisoformat(x["first"]) >= since]
print(len(s))' "$work/caps.json" "$since")
  [ "${sessions:-0}" -ge 1 ] && break
  sleep 5
done
python3 -I -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1])).get("sessions"), indent=1)[:1500])' "$work/caps.json"
read -r n sid trig prof <<<"$(python3 -I -c 'import json,sys
from datetime import datetime
since=datetime.fromisoformat(sys.argv[2])
s=[x for x in json.load(open(sys.argv[1])).get("sessions",[]) if datetime.fromisoformat(x["first"]) >= since]
a=[x for x in s if x.get("trigger")=="alert"]
x=a[0] if a else {}
print(len(s), x.get("session_id","-"), x.get("trigger","-"), x.get("profile","-"))' "$work/caps.json" "$since")"
[ "$n" = 1 ] && ok "one session kept (the clean one was not)" || bad "$n sessions kept for $C6"
[ "$trig" = alert ] && ok "trigger alert" || bad "no session with trigger alert"
[ "$prof" = cv6-on-alert ] && ok "the capture names profile cv6-on-alert" || bad "profile '$prof'"
if [ "$sid" != - ]; then
  rsh appliance "curl -sk -H 'Authorization: Bearer $api_token' -o /tmp/cv6.pcap $api_base/api/v1/captures/$sid"
  rsh appliance "cat /tmp/cv6.pcap; rm -f /tmp/cv6.pcap" >"$work/cv6.pcap"
  python3 -I - "$work/cv6.pcap" "$C6" "$S6" <<'EOF' && ok "pcap: IPv6 packets from the SYN, with the payload" || bad "pcap content"
import ipaddress, struct, sys
data = open(sys.argv[1], "rb").read()
c6, s6 = ipaddress.ip_address(sys.argv[2]).packed, ipaddress.ip_address(sys.argv[3]).packed
# pcapng or pcap: find IPv6 headers (version 6, next header TCP) between the two addresses.
pkts, syn_first, i = 0, None, 0
while True:
    i = data.find(c6, i)
    if i < 0:
        break
    h = i - 8  # source address at offset 8 of the IPv6 header
    if h >= 0 and data[h] >> 4 == 6 and data[h + 6] == 6 and data[h + 24:h + 40] == s6:
        flags = data[h + 40 + 13]
        if syn_first is None:
            syn_first = bool(flags & 0x02) and not flags & 0x10
        pkts += 1
    i += 1
print(f"  {len(data)} bytes, {pkts} client-to-server IPv6 TCP packets, first is a SYN: {syn_first}, payload: {b'uid=0(root)' in data}")
sys.exit(0 if pkts >= 3 and syn_first and b"uid=0(root)" in data else 1)
EOF
fi
api GET "/api/v1/analytics/alerts?window=15m" >"$work/alerts.json"
grep -q "$S6" "$work/alerts.json" && ok "the IPv6 alert is in the alerts API" || bad "no alert from $S6"

[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
