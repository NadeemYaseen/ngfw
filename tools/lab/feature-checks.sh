#!/usr/bin/env bash
# Feature checks of a release on the installed lab appliance (release process step 7), for what
# the smoke test does not cover. Run from the host after fresh-install.sh or upgrade-test.sh:
#   tools/lab/feature-checks.sh [install.conf]
# The admin password is ADMIN_PASSWORD of the install.conf given (a bundle install), else the
# lab provisioning's /etc/gencore/admin.password on the appliance.
# It adds one test configuration through the agent API (prefixed "fc-"), checks each feature
# with traffic between the lab's client (LAN) and server (WAN), and commits the original
# configuration again at the end, also when a check fails.
#   (the server's link gets 20 ms of delay meanwhile, as an Internet link has)
#   1. bandwidth limit (DP-08): a rule limited to 5 Mbit/s delivers 3.75–5.25 Mbit/s
#   2. shaping (DP-12): the WAN shaped to 40 Mbit/s delivers 34–41 Mbit/s to an unlimited rule,
#      and the shaper's counters move
#   3. denied-connection logging (FW-12): a blocked connection appears in the session log with
#      verdict deny
#   4. hairpin NAT (FW-03): the LAN client reaches its own port forward by the WAN address
#   5. capture (CAP-01..04): a rule's connection is captured and downloads as a pcap
#   6. alert blocking (IDS-12): an alert in a Detect profile blocks the alert's source address
#      (whichever ET Open rule fires first); unblocking from the API lets traffic through again
#   7. inline IPS (IDS-02): on a rule with a Prevent profile, a normal request passes, a response
#      an ET Open drop rule matches does not, and VPP's main thread stays mostly idle (ADR-0035
#      addendum 2026-12-07: it no longer polls for the inline timeouts)
# Exit non-zero on any failure.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
source "$here/lab.env"
[ -f "$here/lab.env.local" ] && source "$here/lab.env.local"

fail=0
ok()  { printf '\e[1;32m  PASS\e[0m %s\n' "$*"; }
bad() { printf '\e[1;31m  FAIL\e[0m %s\n' "$*"; fail=1; }
# shellcheck disable=SC2086
rsh() { local vm=$1; shift; local ipvar="IP_MGMT_$vm"; ssh $SSH_OPTS "gencore@${!ipvar}" "$@"; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# shellcheck disable=SC1091
source "$here/api.sh"
api_login "${1:-}" || exit 1
commit() { # commit <config file> <message>
  local r
  r=$(api PUT /api/v1/config/candidate "$1")
  if grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r"; then echo "candidate refused: $r" >&2; return 1; fi
  printf '{"message":"%s"}' "$2" >"$work/commit.json"
  r=$(api POST /api/v1/config/commit "$work/commit.json")
  if grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r"; then echo "commit refused: $r" >&2; return 1; fi
  sleep 5 # the renderers apply it
}

api GET /api/v1/config/running >"$work/running.json"
python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1]))["config"]; c["policy"]; json.dump(c, open(sys.argv[2], "w"))' \
  "$work/running.json" "$work/base.json" || { echo "no running config" >&2; exit 1; }
restore() {
  echo "== restoring the original configuration"
  if commit "$work/base.json" "feature checks: original configuration"; then ok "original configuration committed"
  else bad "original configuration not restored: commit $work/base.json by hand"; trap - EXIT; fi
}

wan=$(python3 -I -c '
import json,sys
c=json.load(open(sys.argv[1]))
w=[i for i in c["network"]["interfaces"] if i["name"]=="wan"][0]
print(w["addresses"][0].split("/")[0])' "$work/base.json")

python3 -I - "$work/base.json" "$work/test.json" "$wan" "$IP_LAN_client" <<'EOF'
import json, sys, uuid
c = json.load(open(sys.argv[1])); wan, client = sys.argv[3], sys.argv[4]
p, sec, net = c["policy"], c.setdefault("security", {}), c["network"]
p.setdefault("service_objects", []).extend([
    {"name": "fc-deny", "protocol": "tcp", "ports": "9"},
    {"name": "fc-limit", "protocol": "tcp", "ports": "5202"},
    {"name": "fc-capture", "protocol": "tcp", "ports": "5203"},
    {"name": "fc-ids", "protocol": "tcp", "ports": "8082"},
    {"name": "fc-inline", "protocol": "tcp", "ports": "8083"},
    {"name": "fc-forward", "protocol": "tcp", "ports": "8085"},
    {"name": "fc-inside", "protocol": "tcp", "ports": "8086"},
])
p.setdefault("address_objects", []).append({"name": "fc-wan", "type": "prefix", "values": [wan + "/32"]})
p.setdefault("bandwidth_profiles", []).append({"name": "fc-5m", "download_kbps": 5000, "upload_kbps": 5000})
sec.setdefault("capture_profiles", []).append({"name": "fc-all", "snaplen": 256})
sec.setdefault("ips_profiles", []).extend([{"name": "fc-detect", "mode": "ids",
    "block": {"on_severity": 3, "address": "source", "address_minutes": 10}},
    {"name": "fc-prevent", "mode": "ips", "drop_on_severity": 3}])
net["shapers"] = [{"interface": "wan", "upload_kbps": 40000, "download_kbps": 40000}]
rule = lambda name, svc, **kw: {"id": str(uuid.uuid4()), "name": name, "enabled": True,
                                "from": ["lan"], "to": ["wan"], "services": [svc], **kw}
p["rules"] = [
    rule("fc deny", "fc-deny", action="deny", log="start"),
    rule("fc limit", "fc-limit", action="allow", bandwidth_profile="fc-5m"),
    rule("fc capture", "fc-capture", action="allow", capture_profile="fc-all"),
    rule("fc ids", "fc-ids", action="allow", ips_profile="fc-detect"),
    rule("fc inline", "fc-inline", action="allow", ips_profile="fc-prevent"),
    {**rule("fc hairpin", "fc-inside", action="allow"), "to": ["lan"]},
] + p["rules"]
p.setdefault("nat_rules", []).append({"id": str(uuid.uuid4()), "name": "fc forward", "enabled": True, "type": "dnat",
    "match": {"from_zone": "wan", "dst": "fc-wan", "service": "fc-forward"},
    "translate": {"address": client, "port": 8086}})
json.dump(c, open(sys.argv[2], "w"))
EOF

echo "== committing the test configuration"
if ! commit "$work/test.json" "feature checks"; then
  bad "test configuration refused"; exit 1
fi
# The server's side gets 20 ms of delay, as an Internet link has: a policer's rate depends on
# the round trip (on the lab's 0.5 ms, one TCP connection reaches about half the limit; guide
# section 12).
sdev=$(rsh server "ip -o route get $IP_LAN_client | sed -n 's/.* dev \([^ ]*\).*/\1/p'")
rsh server "sudo tc qdisc replace dev $sdev root netem delay 20ms limit 10000"
# FC_KEEP=1 leaves the test configuration and the delay in place, to look into a failure; commit
# the original configuration again afterwards (its file is printed).
if [ "${FC_KEEP:-0}" = 1 ]; then
  cp "$work/base.json" /tmp/fc-base.json
  trap 'echo "FC_KEEP: test configuration left in place; the original is /tmp/fc-base.json (server delay on $sdev)"; rm -rf "$work"' EXIT
else
  trap 'rsh server "sudo tc qdisc del dev $sdev root" 2>/dev/null; restore; rm -rf "$work"' EXIT
fi

mbps() { python3 -I -c 'import json,sys; print(round(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6,1))' 2>/dev/null; }
within() { python3 -I -c 'import sys; v,lo,hi=map(float,sys.argv[1:]); sys.exit(0 if lo<=v<=hi else 1)' "$@"; }
rsh server "pkill iperf3 >/dev/null 2>&1; iperf3 -s -D -p 5201; iperf3 -s -D -p 5202" || true
sleep 1

echo "== 1. bandwidth limit (rule limited to 5 Mbit/s)"
v=$(rsh client "iperf3 -c $IP_WAN_server -p 5202 -t 8 -J" | mbps)
if [ -n "$v" ] && within "$v" 3.75 5.25; then ok "upload $v Mbit/s"; else bad "upload ${v:-none} Mbit/s (want 3.75–5.25)"; fi
v=$(rsh client "iperf3 -c $IP_WAN_server -p 5202 -t 8 -R -J" | mbps)
if [ -n "$v" ] && within "$v" 3.75 5.25; then ok "download $v Mbit/s"; else bad "download ${v:-none} Mbit/s (want 3.75–5.25)"; fi
bw=$(api GET /api/v1/firewall/bandwidth)
if python3 -I -c 'import json,sys; c=[x for x in json.load(sys.stdin)["classes"] if x["name"]=="fc-5m"]; sys.exit(0 if c and sum(c[0]["passed_bytes"])>0 else 1)' <<<"$bw"; then
  ok "bandwidth counters of fc-5m move"
else bad "bandwidth status: $bw"; fi

echo "== 2. shaping (WAN at 40 Mbit/s)"
v=$(rsh client "iperf3 -c $IP_WAN_server -p 5201 -t 8 -P 4 -J" | mbps)
if [ -n "$v" ] && within "$v" 34 41; then ok "upload through the shaper $v Mbit/s"; else bad "upload ${v:-none} Mbit/s (want 34–41)"; fi
sh=$(api GET /api/v1/network/shapers)
if python3 -I -c 'import json,sys; s=json.load(sys.stdin)["shapers"]; sys.exit(0 if any(sum(k["sent_bytes"] for k in x["classes"])>0 for x in s) else 1)' <<<"$sh"; then
  ok "shaper counters move"
else bad "shapers: $sh"; fi

echo "== 3. denied-connection logging"
if rsh client "curl -s -m 3 http://$IP_WAN_server:9/" >/dev/null 2>&1; then bad "port 9 was not blocked"; else ok "port 9 blocked"; fi
found=0
for _ in $(seq 24); do
  s=$(api GET "/api/v1/analytics/sessions?window=15m&verdict=deny&port=9")
  if grep -q "$IP_LAN_client" <<<"$s"; then found=1; break; fi
  sleep 5
done
if [ $found = 1 ]; then ok "the denied connection is in the session log"; else bad "no deny session within 2 min: $s"; fi

echo "== 4. hairpin NAT (the client reaches its own port forward at $wan:8085)"
rsh client "mkdir -p /tmp/fc-www && echo hairpin-ok > /tmp/fc-www/index.html; ss -ltn | grep -q ':8086 ' || setsid -f python3 -m http.server 8086 --directory /tmp/fc-www </dev/null >/dev/null 2>&1"
sleep 1
if [ "$(rsh client "curl -s -m 5 http://$wan:8085/")" = hairpin-ok ]; then ok "hairpin connection works"
else bad "no answer through $wan:8085"; fi

echo "== 5. capture"
rsh server "mkdir -p /tmp/fc-www && head -c 200000 /dev/urandom > /tmp/fc-www/blob; ss -ltn | grep -q ':5203 ' || setsid -f python3 -m http.server 5203 --directory /tmp/fc-www </dev/null >/dev/null 2>&1"
sleep 1
rsh client "curl -s -o /dev/null -m 5 http://$IP_WAN_server:5203/blob" || bad "download through the capture rule failed"
sid=""
for _ in $(seq 24); do # capd closes a segment after 5 min at the latest; the list includes open ones
  c=$(api GET "/api/v1/captures?addr=$IP_LAN_client&limit=10")
  sid=$(python3 -I -c 'import json,sys
d=json.load(sys.stdin); s=d.get("sessions", d if isinstance(d,list) else [])
print(s[0]["session_id"] if s else "")' <<<"$c" 2>/dev/null)
  [ -n "$sid" ] && break
  sleep 5
done
if [ -n "$sid" ]; then
  rsh appliance "curl -sk -H 'Authorization: Bearer $api_token' -o /tmp/fc.pcap $api_base/api/v1/captures/$sid"
  size=$(rsh appliance "stat -c %s /tmp/fc.pcap; rm -f /tmp/fc.pcap")
  if [ "${size:-0}" -gt 1000 ]; then ok "session $sid captured, pcap of $size bytes"; else bad "pcap of session $sid has ${size:-0} bytes"; fi
else bad "no captured session within 2 min: $c"; fi

echo "== 6. alert blocking (Detect profile, the alert's source address blocked)"
rsh server "mkdir -p /tmp/smoke-www && echo 'uid=0(root) gid=0(root) groups=0(root)' > /tmp/smoke-www/id.txt; ss -ltn | grep -q ':8082 ' || setsid -f python3 -m http.server 8082 --directory /tmp/smoke-www </dev/null >/dev/null 2>&1"
sleep 1
rsh client "curl -s -o /dev/null -m 5 http://$IP_WAN_server:8082/id.txt" || true
addr=""
for _ in $(seq 20); do
  b=$(api GET /api/v1/security/blocks)
  addr=$(python3 -I -c 'import json,sys
a=[x for x in (json.load(sys.stdin).get("addresses") or []) if x.get("profile")=="fc-detect"]
print(a[0]["addr"].split("/")[0] + " " + a[0]["signature"].replace(" ", "_") if a else "")' <<<"$b" 2>/dev/null)
  [ -n "$addr" ] && break
  sleep 1
done
if [ -n "$addr" ]; then
  read -r addr sig <<<"$addr"
  ok "alert \"${sig//_/ }\" blocked its source $addr"
  if rsh client "curl -s -o /dev/null -m 3 http://$IP_WAN_server:5203/blob"; then bad "traffic of the blocked address still passes"
  else ok "traffic of the blocked address is dropped"; fi
  # The test response raises a second alert, from the server: unblock every address the
  # profile blocked, so that the next checks are not cut off.
  sleep 3
  for a in $(api GET /api/v1/security/blocks | python3 -I -c 'import json,sys
for x in json.load(sys.stdin).get("addresses") or []:
    if x.get("profile")=="fc-detect": print(x["addr"].split("/")[0])'); do
    printf '{"addr":"%s"}' "$a" >"$work/unblock.json"
    api POST /api/v1/security/blocks/unblock "$work/unblock.json" >/dev/null
  done
  sleep 2
  if rsh client "curl -s -o /dev/null -m 5 http://$IP_WAN_server:5203/blob"; then ok "unblocked from the API"
  else bad "still blocked after unblock"; fi
else bad "no address blocked within 20 s: $b"; fi

echo "== 7. inline IPS (Prevent profile)"
left=$(api GET /api/v1/security/blocks | python3 -I -c 'import json,sys; print(" ".join(x["addr"] for x in json.load(sys.stdin).get("addresses") or []))')
[ -z "$left" ] || bad "addresses still blocked before the inline check: $left"
rsh server "mkdir -p /tmp/smoke-www && echo hello > /tmp/smoke-www/plain.txt; ss -ltn | grep -q ':8083 ' || setsid -f python3 -m http.server 8083 --directory /tmp/smoke-www </dev/null >/dev/null 2>&1"
sleep 2
ua="Mozilla/5.0 (X11; Linux x86_64)" # curl's own user agent to an address is itself an ET Open alert
r=$(rsh client "curl -s -m 5 -A '$ua' -w ' http=%{http_code} connect=%{time_connect}s total=%{time_total}s' http://$IP_WAN_server:8083/plain.txt; echo \" curl=\$?\"")
if [[ $r == hello* ]]; then ok "a normal request passes inline inspection"
else
  bad "a normal request did not pass inline inspection: $r; gsteer: $(rsh appliance "sudo vppctl show gsteer" 2>&1 | tr -s ' \n' ' ' | cut -c1-400)"
  # Why Suricata dropped it: its non-zero drop counters, and drop rules that raise no alert.
  rsh appliance "sudo suricatasc -c dump-counters /run/gencore/suricata-command.sock" 2>/dev/null | python3 -I -c '
import json,sys
def walk(p,o):
    if isinstance(o,dict):
        for k,v in o.items(): walk(p+"."+k if p else k,v)
    elif isinstance(o,(int,float)) and o and any(w in p for w in ("drop","exception","invalid","reject")): print("    suricata", p, o)
walk("", json.load(sys.stdin).get("message",{}))' || true
  rsh appliance "sudo grep -c '^drop' /var/lib/gencore/suricata/rules/gencore.rules; sudo grep '^drop' /var/lib/gencore/suricata/rules/gencore.rules | grep -c noalert" | sed 's/^/    drop rules, then those with noalert: /'
fi
if rsh client "curl -s -o /dev/null -m 5 -A '$ua' http://$IP_WAN_server:8083/id.txt"; then bad "the attack response passed (want: dropped by Suricata)"
else ok "the attack response was dropped inline"; fi
# The drop must come from the attack's signature (an alert marked blocked), not from a rule that
# drops the request itself: until 0.0.2 a noalert rule did, and the check above passed anyway.
for _ in $(seq 1 15); do
  al=$(api GET "/api/v1/analytics/alerts?window=15m&port=8083" | python3 -I -c 'import json,sys
rows=json.load(sys.stdin).get("alerts")
print(" ".join(sorted({str(r.get("action")) for r in rows or [] if "id check returned root" in str(r.get("signature"))})))' 2>/dev/null)
  [[ $al == *blocked* ]] && break
  sleep 2
done
if [[ $al == *blocked* ]]; then ok "its alert is recorded as blocked"
else bad "no alert \"id check returned root\" marked blocked for port 8083 (actions seen: ${al:-none})"; fi
gst=$(rsh appliance "sudo vppctl show gsteer" | sed 's/\x1b\[[0-9;]*m//g')
if grep -qE "^ *released +[1-9]" <<<"$gst" && grep -qE "^ *dropped +[1-9]" <<<"$gst"; then ok "gsteer released and dropped packets by verdict"
else bad "gsteer counters: $(grep -E '^ *(sent|released|dropped) ' <<<"$gst" | tr -s ' ' | tr '\n' ';')"; fi
busy=$(rsh appliance 'p=$(pidof vpp); a=$(awk "{print \$14+\$15}" /proc/$p/task/$p/stat); sleep 5; b=$(awk "{print \$14+\$15}" /proc/$p/task/$p/stat); echo $(( (b-a) * 100 / (5 * $(getconf CLK_TCK)) ))')
if [ "${busy:-100}" -lt 30 ]; then ok "VPP main thread ${busy}% busy with inline inspection on"
else bad "VPP main thread ${busy:-?}% busy with inline inspection on (want < 30%)"; fi

rsh server "pkill -f 'http.server 5203'; pkill -f 'http.server 8082'; pkill -f 'http.server 8083'; pkill iperf3" >/dev/null 2>&1 || true
rsh client "pkill -f 'http.server 8086'" >/dev/null 2>&1 || true
exit $fail
