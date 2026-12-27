#!/usr/bin/env bash
# IDS-12 lab check (ADR-0054): in copy mode (IDS), an alert cuts its connection within 1 s, and
# unrelated traffic is unaffected. Run on the lab host:
#   tools/lab/ids-cut-check.sh [install.conf]
# A rule lan -> wan tcp 8084 and 8087 gets a Detect profile that blocks the flow of alerts with
# severity <= 3 (no address block). cut-probe.py streams a line every 10 ms from the server; on
# 8084 the line after 2 s is an attack response. Each of five trials runs an attack stream and a
# clean one at once. The client times, on its own clock, the attack line's arrival and the last
# data (cut_s, an upper bound of alert-to-block plus one tick). Pass: every attack stream cut
# within 1 s; every clean stream runs to its end.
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
  sleep 5
}
TRIALS=5

api GET /api/v1/config/running >"$work/running.json"
python3 -I - "$work/running.json" "$work/base.json" "$work/cut.json" <<'EOF'
import json, sys, uuid
c = json.load(open(sys.argv[1]))["config"]
json.dump(c, open(sys.argv[2], "w"))
p, sec = c["policy"], c.setdefault("security", {})
p.setdefault("service_objects", []).extend([{"name": "cut-attack", "protocol": "tcp", "ports": "8084"},
                                            {"name": "cut-clean", "protocol": "tcp", "ports": "8087"}])
sec.setdefault("ips_profiles", []).append({"name": "cut-detect", "mode": "ids", "block": {"on_severity": 3, "address": "none"}})
p["rules"] = [{"id": str(uuid.uuid4()), "name": "cut detect", "enabled": True, "from": ["lan"], "to": ["wan"],
               "services": ["cut-attack", "cut-clean"], "action": "allow", "ips_profile": "cut-detect"}] + p["rules"]
json.dump(c, open(sys.argv[3], "w"))
EOF

cleanup() {
  echo "== restoring"
  rsh server "sudo systemctl stop cut-a cut-c 2>/dev/null" || true
  if commit "$work/base.json" "IDS-12 lab check: original configuration"; then echo "  original configuration committed"; else echo "  RESTORE FAILED: $work/base.json"; fi
  rm -rf "$work"
}
trap cleanup EXIT

echo "== server: the stream on 8084 and 8087; appliance: the Detect profile that blocks flows"
rcp server "$here/cut-probe.py" /tmp/cut-probe.py
rcp client "$here/cut-probe.py" /tmp/cut-probe.py
rsh server "sudo systemd-run --quiet --unit=cut-a python3 /tmp/cut-probe.py server 8084 && sudo systemd-run --quiet --unit=cut-c python3 /tmp/cut-probe.py server 8087" || exit 1
commit "$work/cut.json" "IDS-12 lab check: alert-driven blocking" || exit 1
# Suricata reloads its rules after the commit; wait until a test alert gets through.
sleep 20

for i in $(seq 1 $TRIALS); do
  rsh client "python3 /tmp/cut-probe.py client $IP_WAN_server 8084 attack" >"$work/a$i.json" &
  pa=$!
  rsh client "python3 /tmp/cut-probe.py client $IP_WAN_server 8087 clean" >"$work/c$i.json" &
  pc=$!
  wait $pa $pc
  python3 -I - "$work/a$i.json" "$work/c$i.json" "$i" <<'EOF' || fail=1
import json, sys
a, c, i = json.load(open(sys.argv[1])), json.load(open(sys.argv[2])), sys.argv[3]
good_a = a["cut"] and a["cut_s"] is not None and a["cut_s"] < 1.0
good_c = not c["cut"] and c["error"] is None
print(f"  trial {i}: attack line at {a['attack_at_s'] and round(a['attack_at_s'], 2)} s, last data {a['last_data_s'] and round(a['last_data_s'], 2)} s,"
      f" cut after {a['cut_s']} s ({a['lines']} lines); clean stream {c['lines']} lines to {c['last_data_s'] and round(c['last_data_s'], 2)} s")
print(("\033[1;32m  PASS\033[0m" if good_a else "\033[1;31m  FAIL\033[0m") + f" trial {i}: attack stream cut within 1 s of its alert line")
print(("\033[1;32m  PASS\033[0m" if good_c else "\033[1;31m  FAIL\033[0m") + f" trial {i}: the clean stream beside it ran to its end")
sys.exit(0 if good_a and good_c else 1)
EOF
done
python3 -I - "$work" "$TRIALS" <<'EOF'
import json, sys
cuts = [json.load(open(f"{sys.argv[1]}/a{i}.json"))["cut_s"] for i in range(1, int(sys.argv[2]) + 1)]
cuts = [c for c in cuts if c is not None]
if cuts:
    print(f"  cut times: {sorted(cuts)}; median {sorted(cuts)[len(cuts)//2]} s, max {max(cuts)} s")
EOF
[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
