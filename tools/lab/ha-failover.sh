#!/usr/bin/env bash
# HA failover test on the lab (AGT-11; ADR-0122, ADR-0141, ADR-0146): two appliances as an
# active-passive pair, connections through the pair's source NAT, and the active node's power cut
# while they run. The connections must go on through the other node with the same translation.
# Then the first node is started again and takes its groups back (preempt), and the same is
# checked across the failback.
#
#   tools/lab/ha-failover.sh <bundle.tar.gz> <install.conf>
#
# The install.conf is the lab's (fresh-install.sh); the test derives one per node from it:
#   node A (appliance, primary):    lan 10.1.0.2, wan 10.2.0.2
#   node B (appliance2, secondary): lan 10.1.0.3, wan 10.2.0.3
#   virtual addresses: 10.1.0.1 (lan, VRID 11) and 10.2.0.1 (wan, VRID 12), the addresses the
#   lab's client and server route through; the sync link is the lan segment.
# Each node runs without IDS and without ClickHouse, so that two fit on the lab host
# (APPLIANCE_MEM_MB, from lab.env.local: 2048 each fits 2100 host hugepages), and with 256
# hugepages (VPP's small buffer pool): the default 512 left a 2 GB node out of memory.
#
# HA_SKIP_INSTALL=1 keeps the installed pair and only configures and tests it.
# HA_FAILBACK=0 skips the failback part.
#
# Exit status: 0 passed, 1 a check failed, other: the setup failed.
# shellcheck disable=SC2029,SC2154 # commands for the VMs are built here; lab.env and api.sh set the variables
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bundle=${1:?usage: ha-failover.sh <bundle.tar.gz> <install.conf>}
conf=${2:?usage: ha-failover.sh <bundle.tar.gz> <install.conf>}
# shellcheck disable=SC1091
source "$here/lab.env"
# shellcheck disable=SC1091
[ -f "$here/lab.env.local" ] && source "$here/lab.env.local"
export LAB_HA=1
SSH_OPTS=${SSH_OPTS:-"-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"}
# shellcheck disable=SC2086
rsh() { local vm=$1; shift; local ipvar="IP_MGMT_$vm"; ssh $SSH_OPTS "gencore@${!ipvar}" "$@"; }
# shellcheck disable=SC1091
source "$here/api.sh"
log() { printf '\e[1;34m[ha]\e[0m %s\n' "$*"; }
fails=0
ok() { printf '  \e[32mok\e[0m   %s\n' "$*"; }
bad() { printf '  \e[31mFAIL\e[0m %s\n' "$*"; fails=$((fails + 1)); }

work=$(mktemp -d /tmp/ha-failover.XXXXXX)
probe_port=7777
server=$IP_WAN_server
A=appliance B=appliance2

# --- per-node answers ----------------------------------------------------------------------
node_conf() { # node_conf <out> <name> <host octet>
  sed -e "/^HOSTNAME_FW=/d" -e "/^LAN_ADDRESS=/d" -e "/^WAN_ADDRESS=/d" -e "/^IPS_MODE=/d" \
      -e "/^ET_OPEN=/d" -e "/^CLICKHOUSE=/d" -e "/^HUGEPAGES=/d" "$conf" >"$1"
  cat >>"$1" <<EOF
HOSTNAME_FW=gencore-fw-$2
LAN_ADDRESS=10.1.0.$3/24
WAN_ADDRESS=10.2.0.$3/24
IPS_MODE=off
ET_OPEN=no
CLICKHOUSE=none
HUGEPAGES=256
EOF
}
node_conf "$work/install-a.conf" a 2
node_conf "$work/install-b.conf" b 3
declare -A nconf=([$A]="$work/install-a.conf" [$B]="$work/install-b.conf")
declare -A lanip=([$A]=10.1.0.2 [$B]=10.1.0.3)
declare -A role=([$A]=primary [$B]=secondary)
declare -A peer=([$A]=$B [$B]=$A)

if [ "${HA_SKIP_INSTALL:-0}" != 1 ]; then
  for n in $A $B; do
    log "installing $n (${role[$n]}, lan ${lanip[$n]})"
    LAB_NODE=$n LAB_SKIP_SMOKE=1 "$here/fresh-install.sh" "$bundle" "${nconf[$n]}" >"$work/install-$n.log" 2>&1 ||
      { tail -30 "$work/install-$n.log"; echo "installing $n failed (log: $work/install-$n.log)" >&2; exit 3; }
  done
fi
for n in $A $B; do virsh start "${LAB_PREFIX}-$n" >/dev/null 2>&1 || true; done

# --- the API of each node ------------------------------------------------------------------
declare -A tok base
for n in $A $B; do
  for _ in $(seq 60); do rsh "$n" true 2>/dev/null && break; sleep 5; done
  API_NODE=$n api_login "${nconf[$n]}" || exit 3
  tok[$n]=$api_token base[$n]=$api_base
done
napi() { local n=$1; shift; API_NODE=$n api_token=${tok[$n]} api_base=${base[$n]} api "$@"; }
commit() { # commit <node> <config file> <message>
  local r
  r=$(napi "$1" PUT /api/v1/config/candidate "$2")
  if grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r"; then echo "$1: candidate refused: $r" >&2; return 1; fi
  printf '{"message":"%s"}' "$3" >"$work/commit.json"
  r=$(napi "$1" POST /api/v1/config/commit "$work/commit.json")
  if grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r"; then echo "$1: commit refused: $r" >&2; return 1; fi
}
ha_field() { # ha_field <node> <python expression on h, the HA status>
  napi "$1" GET /api/v1/ha 2>/dev/null | python3 -I -c 'import json,sys
try: h=json.load(sys.stdin)
except Exception: sys.exit(0)
print(eval(sys.argv[1]))' "$2" 2>/dev/null || true
}
wait_state() { # wait_state <node> <state> <seconds>: prints the seconds it took
  local t0=$SECONDS
  while [ $((SECONDS - t0)) -lt "$3" ]; do
    [ "$(ha_field "$1" 'h.get("state")')" = "$2" ] && { echo $((SECONDS - t0)); return 0; }
    sleep 1
  done
  return 1
}

# --- pair the nodes ------------------------------------------------------------------------
log "pairing the nodes (gfw v2 enforcing, VRRP on lan and wan, session sync)"
key=$(head -c 32 /dev/urandom | base64)
python3 -I -c 'import json,sys; print(json.dumps({"value": sys.argv[1]}))' "$key" >"$work/key.json"
# Secondary first: it is ready when the primary starts pushing.
for n in $B $A; do
  napi "$n" PUT /api/v1/secrets/ha-pair-key "$work/key.json" >/dev/null
  napi "$n" GET /api/v1/config/running >"$work/running-$n.json"
  python3 -I - "$work/running-$n.json" "$work/ha-$n.json" "${role[$n]}" "${lanip[${peer[$n]}]}" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))["config"]
c.setdefault("security", {})["firewall_engine"] = "v2"
c["ha"] = {
    "mode": "active-passive", "role": sys.argv[3], "peer_addr": sys.argv[4],
    "pair_key": "secret://ha-pair-key",
    "vrrp": [
        {"interface": "lan", "vrid": 11, "vips": ["10.1.0.1/24"], "track": [{"interface": "wan"}]},
        {"interface": "wan", "vrid": 12, "vips": ["10.2.0.1/24"], "track": [{"interface": "lan"}]},
    ],
}
json.dump(c, open(sys.argv[2], "w"))
EOF
  commit "$n" "$work/ha-$n.json" "ha-failover: ${role[$n]}" || exit 3
done
s=$(wait_state $A active 60) || { napi $A GET /api/v1/ha; echo "$A did not become active" >&2; exit 3; }
log "$A active after ${s}s"
s=$(wait_state $B standby 60) || { napi $B GET /api/v1/ha; echo "$B did not become standby" >&2; exit 3; }
log "$B standby after ${s}s"

# --- traffic -------------------------------------------------------------------------------
cp "$here/ha-probe.py" "$work/"
# shellcheck disable=SC2086
scp -q $SSH_OPTS "$work/ha-probe.py" "gencore@$IP_MGMT_server:/tmp/ha-probe.py"
# shellcheck disable=SC2086
scp -q $SSH_OPTS "$work/ha-probe.py" "gencore@$IP_MGMT_client:/tmp/ha-probe.py"
rsh server "pkill -x iperf3; pkill -f '^python3 /tmp/ha-probe.py server'; iperf3 -s -D; setsid -f python3 /tmp/ha-probe.py server $probe_port </dev/null >/dev/null 2>&1" || true
sleep 1
rsh client "ping -c 3 -W 2 $server" >/dev/null || { echo "the client cannot reach the server through the pair" >&2; exit 3; }

start_traffic() { # start_traffic <tag> <seconds>
  rsh client "rm -f /tmp/probe-$1.json /tmp/iperf-$1.json
    setsid -f sh -c 'python3 /tmp/ha-probe.py client $server $probe_port $2 0.2 > /tmp/probe-$1.json 2>&1' </dev/null >/dev/null 2>&1
    setsid -f sh -c 'iperf3 -c $server -t $(($2 - 10)) -b 100M -i 1 -J > /tmp/iperf-$1.json 2>&1' </dev/null >/dev/null 2>&1"
}
wait_traffic() { # wait_traffic <tag> <seconds>
  for _ in $(seq "$(($2 + 60))"); do
    rsh client "test -s /tmp/probe-$1.json && ! pgrep -x iperf3 >/dev/null" && return 0
    sleep 1
  done
  return 1
}
check_traffic() { # check_traffic <tag> <what>
  rsh client "cat /tmp/probe-$1.json" >"$work/probe-$1.json" || true
  rsh client "cat /tmp/iperf-$1.json" >"$work/iperf-$1.json" || true
  python3 -I - "$work/probe-$1.json" "$work/iperf-$1.json" "$2" <<'EOF' || fails=$((fails + 1))
import json, sys
what, bad = sys.argv[3], 0
def say(good, msg):
    global bad
    print("  \033[%sm%s\033[0m %s" % ((("32", "ok  ") if good else ("31", "FAIL")) + (msg,)))
    bad += not good
try:
    p = json.load(open(sys.argv[1]))
except Exception as e:
    say(False, "%s: no probe result (%s)" % (what, e)); sys.exit(1)
t, u = p["tcp"], p["udp"]
say(not t.get("error"), "%s: TCP connection kept (%s)" % (what, t.get("error") or "no error"))
say(t["received"] == t["sent"], "%s: TCP replies %d of %d" % (what, t["received"], t["sent"]))
say(len(t["seen"]) == 1, "%s: TCP source NAT unchanged (server saw %s)" % (what, ", ".join(t["seen"])))
say(len(u["seen"]) == 1, "%s: UDP source NAT unchanged (server saw %s)" % (what, ", ".join(u["seen"])))
say(u["received"] >= u["sent"] * 0.8, "%s: UDP replies %d of %d" % (what, u["received"], u["sent"]))
print("       longest gap: TCP %.1fs, UDP %.1fs" % (t["max_gap_s"], u["max_gap_s"]))
try:
    j = json.load(open(sys.argv[2]))
    if j.get("error"):
        say(False, "%s: iperf3 TCP stream: %s" % (what, j["error"]))
    else:
        iv = [i["sum"]["bits_per_second"] for i in j["intervals"]]
        zero = sum(1 for b in iv if b < 1e6)
        say(iv[-1] > 1e6, "%s: iperf3 TCP stream kept, %d of %d seconds under 1 Mbit/s, last %.0f Mbit/s"
            % (what, zero, len(iv), iv[-1] / 1e6))
except Exception as e:
    say(False, "%s: no iperf3 result (%s)" % (what, e))
sys.exit(1 if bad else 0)
EOF
}
show_sync() { # show_sync <node>
  napi "$1" GET /api/v1/ha | python3 -I -c 'import json,sys
h=json.load(sys.stdin); s=h.get("sessions") or {}; n=s.get("nat") or {}
print("       %s: state %s; connections known %s sent %s received %s imported %s refreshed %s refused %s; NAT sent %s received %s imported %s refused %s %s" % (
  sys.argv[1], h.get("state"), s.get("known"), s.get("sent"), s.get("received"), s.get("imported"), s.get("refreshed"),
  s.get("refused"), n.get("sent"), n.get("received"), n.get("imported"), n.get("refused"), s.get("error") or n.get("error") or ""))' "$1" || true
  rsh "$1" "curl -s http://127.0.0.1:9090/metrics | grep -E '^gencore_gfw_v2_.*(import|adopt|took|refresh|refus)' | sed 's/^/       /'" || true
}

# --- failover: the active node loses power -------------------------------------------------
dur=90
log "failover: traffic for ${dur}s, power cut on $A after 25s"
start_traffic failover $dur
sleep 25
show_sync $A
show_sync $B
r=$(ha_field $B '(h.get("sessions") or {}).get("received", 0)')
if [ "${r:-0}" -gt 0 ]; then ok "$B received the active node's connections ($r)"; else bad "$B received no connections from $A"; fi
r=$(ha_field $B '((h.get("sessions") or {}).get("nat") or {}).get("imported", 0)')
if [ "${r:-0}" -gt 0 ]; then ok "$B imported the active node's NAT sessions ($r)"; else bad "$B imported no NAT session from $A"; fi
virsh destroy "${LAB_PREFIX}-$A" >/dev/null
if s=$(wait_state $B active 30); then ok "$B active ${s}s after the power cut"; else bad "$B did not become active within 30s"; fi
wait_traffic failover $dur || bad "the failover traffic did not finish"
check_traffic failover "failover"
show_sync $B

# --- failback: the first node comes back and preempts --------------------------------------
if [ "${HA_FAILBACK:-1}" = 1 ]; then
  dur=240
  log "failback: traffic for ${dur}s, $A started after 15s"
  start_traffic failback $dur
  sleep 15
  virsh start "${LAB_PREFIX}-$A" >/dev/null
  for _ in $(seq 60); do rsh $A true 2>/dev/null && break; sleep 5; done
  API_NODE=$A api_login "${nconf[$A]}" || true
  tok[$A]=$api_token base[$A]=$api_base
  if s=$(wait_state $A active 180); then ok "$A took its groups back (${s}s after its API answered)"; else bad "$A did not become active again"; fi
  wait_traffic failback $dur || bad "the failback traffic did not finish"
  check_traffic failback "failback"
  show_sync $A
  show_sync $B
fi

rsh server "pkill -x iperf3; pkill -f '^python3 /tmp/ha-probe.py server'" >/dev/null 2>&1 || true
echo
if [ "$fails" = 0 ]; then log "HA failover test PASSED (details: $work)"; else log "HA failover test FAILED: $fails check(s) (details: $work)"; exit 1; fi
