#!/usr/bin/env bash
# IDS-03 lab check (ADR-0035): Suricata reloads its rules without losing inline packets. Run on
# the lab host:
#   tools/lab/ids-reload-check.sh [install.conf]
# A rule lan -> wan udp 5301 gets the appliance's Prevent (inline) profile. The client sends a
# UDP stream through it with iperf3 (RATE for DURATION seconds), twice:
#   - baseline: no reload;
#   - reloads: RELOADS rule reloads one after the other from 5 s into the stream, each the
#     command the agent sends after a ruleset change (ruleset-reload-rules on Suricata's control
#     socket), timed. With the lab's 53,000 rules one takes about 25 s (35 s over memif with one
#     Suricata worker), so DURATION must outlast them; the check fails if a reload ended after
#     the stream.
# The appliance's loss is iperf3's loss less the datagrams the server's own socket dropped
# (UDP RcvbufErrors): on the lab the server VM shares the host's CPUs with node A, whose reloads
# take CPU, and its iperf3 then falls behind (2026-12-27: nearly all of the receiver's loss).
# Pass: gsteer parked and released at least 99% of the stream's packets (it went through
# Suricata; at 200 Mbit/s the lab's virtual NICs lose a few hundred before gsteer, with or
# without reloads) and dropped none; the appliance's loss in the reload run is no more than the baseline's plus 0.1
# percentage points;
# Suricata's capture drops do not grow during the reloads; every reload succeeds and the rule
# count stays the same.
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
RATE=${RATE:-20M}
DURATION=${DURATION:-90}
RELOADS=${RELOADS:-3}
SOCK=/run/gencore-suricata/command.socket
sc() { rsh appliance "sudo suricatasc -c '$1' $SOCK"; }
# counters: gsteer's released and dropped originals, Suricata's capture drops. Suricata's
# counters lag by its stats interval (8 s), so the caller waits 10 s before reading them.
counters() {
  local g d
  g=$(rsh appliance "sudo vppctl show gsteer" | awk '$1 == "released" {r = $2} $1 == "dropped" {d = $2} END {print r + 0, d + 0}')
  d=$(sc dump-counters | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["message"]["capture"].get("kernel_drops", 0))')
  echo "$g $d"
}

api GET /api/v1/config/running >"$work/running.json"
python3 -I - "$work/running.json" "$work/base.json" "$work/reload.json" <<'EOF'
import json, sys, uuid
c = json.load(open(sys.argv[1]))["config"]
json.dump(c, open(sys.argv[2], "w"))
p, sec = c["policy"], c.setdefault("security", {})
prof = [x["name"] for x in sec.get("ips_profiles") or [] if x.get("mode") == "ips"]
if not prof:
    sec.setdefault("ips_profiles", []).append({"name": "reload-prevent", "mode": "ips"})
    prof = ["reload-prevent"]
p.setdefault("service_objects", []).append({"name": "reload-stream", "protocol": "udp", "ports": "5301"})
p["rules"] = [{"id": str(uuid.uuid4()), "name": "reload check", "enabled": True, "from": ["lan"], "to": ["wan"],
               "services": ["reload-stream"], "action": "allow", "ips_profile": prof[0]}] + p["rules"]
json.dump(c, open(sys.argv[3], "w"))
EOF

cleanup() {
  echo "== restoring"
  rsh server "sudo systemctl stop reload-iperf 2>/dev/null; sudo systemctl reset-failed reload-iperf 2>/dev/null" || true
  if commit "$work/base.json" "IDS-03 lab check: original configuration"; then echo "  original configuration committed"; else echo "  RESTORE FAILED: $work/base.json"; fi
  rm -rf "$work"
}
trap cleanup EXIT

echo "== server: iperf3 on 5301; appliance: lan -> wan udp 5301 through the Prevent profile"
rsh server "sudo systemd-run --quiet --collect --unit=reload-iperf iperf3 -s -p 5301" || exit 1
commit "$work/reload.json" "IDS-03 lab check: reload without loss" || exit 1
# The commit's own reload must end before the baseline.
sleep 25
rules0=$(sc ruleset-stats | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["message"][0]["rules_loaded"])')
echo "  Suricata has $rules0 rules"

stream() { # stream <name>: iperf3 UDP from the client, JSON to $work/<name>.json, end time to <name>.end
  rsh client "iperf3 -c $IP_WAN_server -p 5301 -u -b $RATE -l 1200 -t $DURATION --json" >"$work/$1.json"
  date +%s.%N >"$work/$1.end"
}
summary() { # summary <name>: "sent lost percent jitter_ms"
  python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1]))
if "error" in d:
    sys.exit("iperf3: " + d["error"])
s = d["end"]["sum"]
print(s["packets"], s["lost_packets"], "%.4f" % s["lost_percent"], "%.3f" % s["jitter_ms"])' "$work/$1.json"
}

rcvbuf() { rsh server "awk '/^Udp:/ {getline; print \$6}' /proc/net/snmp"; } # the server's UDP RcvbufErrors

for run in baseline reloads; do
  echo "== $run: $RATE UDP for $DURATION s"
  read -r r0 x0 d0 < <(counters)
  b0=$(rcvbuf)
  start=$(date +%s.%N)
  stream "$run" &
  ps=$!
  if [ "$run" = reloads ]; then
    sleep 5
    for i in $(seq 1 "$RELOADS"); do
      t0=$(date +%s.%N)
      r=$(sc ruleset-reload-rules)
      t1=$(date +%s.%N)
      printf '  reload %d: %.1f-%.1f s into the stream: %s\n' "$i" "$(echo "$t0 - $start" | bc)" "$(echo "$t1 - $start" | bc)" "$r"
      grep -q '"return":"OK"' <<<"$r" || bad "reload $i: $r"
    done
    last=$(echo "$t1 - $start" | bc)
  fi
  wait $ps
  end=$(echo "$(cat "$work/$run.end") - $start" | bc)
  sleep 10
  read -r r1 x1 d1 < <(counters)
  b1=$(rcvbuf)
  summary "$run" >"$work/sum" || exit 1
  read -r sent lost pct jit <"$work/sum"
  sock=$((b1 - b0)); [ "$sock" -gt "$lost" ] && sock=$lost
  apct=$(python3 -I -c 'import sys; s, l, k = map(int, sys.argv[1:]); print("%.4f" % (100 * (l - k) / s))' "$sent" "$lost" "$sock")
  echo "  $run: sent $sent, lost $lost ($pct %; $sock in the server's socket, appliance $apct %), jitter $jit ms;"
  echo "    gsteer released $((r1 - r0)), dropped $((x1 - x0)); Suricata capture drops $((d1 - d0))"
  eval "${run}_pct=$apct ${run}_rel=$((r1 - r0)) ${run}_sent=$sent ${run}_dropped=$((x1 - x0)) ${run}_drops=$((d1 - d0))"
done

python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) < float(sys.argv[2]) else 1)' "$last" "$end" &&
  ok "the reloads ended $last s into a stream of $end s" || bad "the last reload ended at $last s, after the stream ($end s): raise DURATION"
for run in baseline reloads; do
  rel=${run}_rel sent=${run}_sent dropped=${run}_dropped
  [ "$((${!rel} * 100))" -ge "$((${!sent} * 99))" ] && [ "${!dropped}" = 0 ] && ok "$run: the stream went through Suricata (${!rel} released for ${!sent} sent, ${!dropped} dropped)" ||
    bad "$run: gsteer released ${!rel} and dropped ${!dropped} for ${!sent} sent"
done
python3 -I -c 'import sys; b, r = map(float, sys.argv[1:]); sys.exit(0 if r <= b + 0.1 else 1)' "$baseline_pct" "$reloads_pct" &&
  ok "the appliance's loss with $RELOADS reloads $reloads_pct % (baseline $baseline_pct %)" || bad "the appliance's loss with $RELOADS reloads $reloads_pct %, baseline $baseline_pct %"
[ "$reloads_drops" -le "$baseline_drops" ] && ok "no capture drops during the reloads ($reloads_drops, baseline $baseline_drops)" || bad "capture drops during the reloads: $reloads_drops (baseline $baseline_drops)"
rules1=$(sc ruleset-stats | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["message"][0]["rules_loaded"])')
[ "$rules1" = "$rules0" ] && ok "the same $rules1 rules after the reloads" || bad "rules: $rules0 before, $rules1 after"

[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
