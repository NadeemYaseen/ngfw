#!/usr/bin/env bash
# FW-15 lab check (ADR-0112, ADR-0169): a revoked device's established connections end, while
# its traffic with the appliance continues and other commits leave connections alone. Run on
# the lab host:
#   tools/lab/access-cut-check.sh [install.conf]
# Network access control on the lan (approval mode); the client is approved. A 20 s stream
# (cut-probe.py, a line every 10 ms) runs from the server to the client; a ping to the
# appliance and one to the server run beside it for 25 s.
#   - at 4 s an unrelated commit (a deny rule for tcp 6999): the stream must go on;
#   - at about 10 s the client is revoked: the stream must end within 2 s, the ping to the
#     appliance must go on, the ping to the server must stop, a new connection is refused;
#   - about 6 s later the client is approved again: the same ping to the server (one ICMP flow
#     from before the revocation) must get replies again, and a new connection passes.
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
}
PORT=8088

api GET /api/v1/config/running >"$work/running.json"
python3 -I - "$work" <<'EOF'
import copy, json, sys, uuid
w = sys.argv[1]
c = json.load(open(w + "/running.json"))["config"]
json.dump(c, open(w + "/base.json", "w"))
c.setdefault("identity", {})["access_control"] = {"zones": ["lan"], "mode": "approval"}
json.dump(c, open(w + "/ac.json", "w"))
d = copy.deepcopy(c)
d["policy"].setdefault("service_objects", []).append({"name": "acc-6999", "protocol": "tcp", "ports": "6999"})
d["policy"]["rules"].insert(0, {"id": str(uuid.uuid4()), "name": "acc unrelated", "enabled": True, "from": ["lan"],
                               "to": ["wan"], "services": ["acc-6999"], "action": "deny"})
json.dump(d, open(w + "/ac2.json", "w"))
EOF

cleanup() {
  echo "== restoring"
  rsh server "sudo systemctl stop acc-stream 2>/dev/null" || true
  if commit "$work/base.json" "FW-15 cut lab check: original configuration"; then echo "  original configuration committed"; else echo "  RESTORE FAILED: $work/base.json"; fi
  rm -rf "$work"
}
trap cleanup EXIT

rcp server "$here/cut-probe.py" /tmp/cut-probe.py
rcp client "$here/cut-probe.py" /tmp/cut-probe.py
rsh server "sudo systemd-run --quiet --unit=acc-stream python3 /tmp/cut-probe.py server $PORT" || exit 1
echo "== access control on the lan; the client approved"
commit "$work/ac.json" "FW-15 cut lab check: access control" || exit 1
sleep 5
dev=$(rsh client "ip -o route get $IP_WAN_server" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
mac=$(rsh client "cat /sys/class/net/$dev/address")
api POST "/api/v1/access/devices/$mac/approve" >/dev/null
sleep 2
conn() { rsh client "timeout 8 python3 /tmp/cut-probe.py client $IP_WAN_server $PORT clean 1" 2>/dev/null | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print("ok" if d["lines"] > 50 else "no")' 2>/dev/null || echo no; }
# The approval applies once the agent knows the device's address (its MAC tracker).
for _ in $(seq 1 10); do [ "$(conn)" = ok ] && break; sleep 1; done
[ "$(conn)" = ok ] && ok "approved: a new connection passes" || { bad "approved: no connection"; api GET /api/v1/access; echo; exit 1; }

t0=$(date +%s.%N)
rsh client "python3 /tmp/cut-probe.py client $IP_WAN_server $PORT clean 20" >"$work/stream.json" &
sp=$!
rsh client "ping -n -i 0.2 -c 125 -W 1 $IP_LAN_appliance" >"$work/ping.txt" 2>&1 &
pp=$!
rsh client "ping -n -i 0.2 -c 125 -W 1 $IP_WAN_server" >"$work/ping-server.txt" 2>&1 &
ps=$!
since() { python3 -I -c 'import sys,time; print(round(time.time()-float(sys.argv[1]),2))' "$t0"; }
sleep 4
echo "== $(date +%T) unrelated commit"
commit "$work/ac2.json" "FW-15 cut lab check: unrelated rule" || bad "unrelated commit refused"
sleep 6
echo "== $(date +%T) revoke"
api DELETE "/api/v1/access/devices/$mac" >/dev/null
trev=$(since)
[ "$(conn)" = no ] && ok "revoked: a new connection is refused" || bad "revoked: a new connection passed"
echo "== $(date +%T) approve again"
api POST "/api/v1/access/devices/$mac/approve" >/dev/null
tapp=$(since)
echo "  revoked at ${trev} s, approved again at ${tapp} s"
wait $sp
wait $pp
wait $ps
python3 -I - "$work/stream.json" <<'EOF' || fail=1
import json, sys
d = json.load(open(sys.argv[1]))
last = d["last_data_s"] or 0
print(f"  stream: {d['lines']} lines, last data at {round(last, 2)} s, cut {d['cut']}, {d['error']}")
good = [last > 5.0, d["cut"] and 9.5 <= last <= 12.0]
print(("\033[1;32m  PASS\033[0m" if good[0] else "\033[1;31m  FAIL\033[0m") + " the stream went on through the unrelated commit at 4 s")
print(("\033[1;32m  PASS\033[0m" if good[1] else "\033[1;31m  FAIL\033[0m") + " the stream ended within 2 s of the revocation at 10 s")
sys.exit(0 if all(good) else 1)
EOF
loss=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' "$work/ping.txt")
python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1] or 100) <= 5 else 1)' "${loss:-100}" && ok "ping to the appliance $IP_LAN_appliance went on across the revocation (${loss}% loss)" || bad "ping to the appliance: ${loss:-?}% loss"
python3 -I - "$work/ping-server.txt" "$trev" "$tapp" <<'EOF' || fail=1
import re, sys
trev, tapp = float(sys.argv[2]), float(sys.argv[3])
t = [int(m) * 0.2 for m in re.findall(r"icmp_seq=(\d+) ", open(sys.argv[1]).read())]
before = [x for x in t if x < trev - 1]
during = [x for x in t if trev + 1.5 < x < tapp - 0.5]
after = [x for x in t if x > tapp + 2]
print(f"  ping to the server: {len(before)} replies before the revocation, {len(during)} while revoked, {len(after)} after the new approval")
checks = [(len(before) > 10, "the ping to the server had replies before the revocation"),
          (not during, "no replies while revoked (its ICMP flow is cut)"),
          (len(after) > 5, "replies again on the same ICMP flow once approved again")]
for good, what in checks:
    print(("\033[1;32m  PASS\033[0m " if good else "\033[1;31m  FAIL\033[0m ") + what)
sys.exit(0 if all(g for g, _ in checks) else 1)
EOF
rsh appliance "sudo vppctl show gdpi" | grep -E "cut \(" | sed 's/^/  /'
[ "$(conn)" = ok ] && ok "approved again: a new connection passes" || bad "approved again: no connection"

[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
