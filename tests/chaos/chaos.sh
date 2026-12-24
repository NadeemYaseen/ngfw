#!/usr/bin/env bash
# Chaos tests of the installed lab appliance (QA-05). Run on the lab host, from a copy of
# tests/chaos next to tools/lab (lab.sh chaos does it):
#
#   chaos.sh <install.conf> [case ...]       default: every case, in the order below
#   chaos.sh --list
#
# Each case breaks one thing and states what must happen (README.md in this directory has the
# table). The suite commits a chaos configuration first (the running one plus a DHCP server and
# resolver on lan, a WAN link monitor and an inline IPS rule for ICMP to the server: chaoslib.py
# config), so that every service runs and one probe crosses Suricata, and commits the original
# configuration again at the end, also after a failure.
#
# What every case measures:
#   - two pings from the client every 200 ms: to the server's first address (inline IPS rule)
#     and to a second address on the server (no inspection), for loss and the longest outage;
#   - observe.py on the lab host: the health endpoint every second and the event stream;
#   - the unit's new main PID and when systemd started it;
#   - the running configuration's hash before and after (no lost configuration);
#   - a fingerprint of VPP's programmed state (interface addresses, NAT interfaces, ACLs)
#     before and after (the agent reprogrammed what VPP lost).
# Results: results/chaos-<time>/ on the lab host, summary.tsv and one JSON per case.
# Exit non-zero when a case fails.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
labdir=${LAB_TOOLS:-}
for d in "$labdir" "$here/.." "$here/../../tools/lab"; do
  [ -n "$d" ] && [ -f "$d/lab.env" ] && { labdir=$(cd "$d" && pwd); break; }
done
# shellcheck disable=SC1091
source "$labdir/lab.env"
# shellcheck disable=SC1091
[ -f "$labdir/lab.env.local" ] && source "$labdir/lab.env.local"

ALL_CASES=(kill-agent kill-vpp kill-suricata kill-suricata-closed kill-capd kill-kea kill-unbound
  link-lan link-wan disk-full clock-forward clock-back reboot-commit)
if [ "${1:-}" = --list ]; then printf '%s\n' "${ALL_CASES[@]}"; exit 0; fi
conf=${1:?usage: chaos.sh <install.conf> [case ...] | --list}
shift
cases=("$@")
[ ${#cases[@]} -eq 0 ] && cases=("${ALL_CASES[@]}")

# A VM that is reset or loses its link must not leave an ssh session hanging.
SSH_OPTS="$SSH_OPTS -o ServerAliveInterval=2 -o ServerAliveCountMax=3"
res=${CHAOS_RESULTS:-$labdir/results/chaos-$(date -u +%Y%m%dT%H%M%SZ)}
mkdir -p "$res"
APPLIANCE_VM=${APPLIANCE_VM:-${LAB_PREFIX}-appliance}
SERVER2=${SERVER2:-10.2.0.11}   # second server address: the uninspected probe
fails=0
log()  { printf '\e[1;34m[chaos]\e[0m %s\n' "$*"; }
ok()   { printf '\e[1;32m  PASS\e[0m %s\n' "$*"; echo "PASS $*" >>"$res/$case.checks"; }
bad()  { printf '\e[1;31m  FAIL\e[0m %s\n' "$*"; echo "FAIL $*" >>"$res/$case.checks"; case_failed=1; }
info() { printf '  INFO %s\n' "$*"; echo "INFO $*" >>"$res/$case.checks"; }
# shellcheck disable=SC2086
rsh() { local vm=$1; shift; local ipvar="IP_MGMT_$vm"; ssh $SSH_OPTS "gencore@${!ipvar}" "$@"; }
now() { date +%s.%N | cut -c1-14; }
lib() { python3 -I "$here/chaoslib.py" "$@"; }
jq1() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {"d": d}))' "$1"; }

# shellcheck disable=SC1091
source "$labdir/api.sh"
api_login "$conf" || exit 1
password=$(sed -n 's/^ADMIN_PASSWORD=//p' "$conf" | tail -1); password=${password#[\"\']}; password=${password%[\"\']}

commit() { # commit <config file> <message>: 0 when applied. Errors are problem+json (a
  # "status" of 4xx/5xx) or problems of severity error; a commit that applied says so.
  local r
  r=$(api PUT /api/v1/config/candidate "$1")
  echo "$r" >"$res/last-candidate.json"
  if grep -qE '"status": ?[45][0-9][0-9]|"severity": ?"error"' <<<"$r" || ! grep -q '"config"' <<<"$r"; then
    echo "candidate refused: $(head -c 400 <<<"$r")" >&2; return 1
  fi
  printf '{"message":"%s"}' "$2" >"$res/commit.json"
  r=$(api POST /api/v1/config/commit "$res/commit.json")
  echo "$r" >"$res/last-commit.json"
  if ! grep -q '"result": \?"applied"' <<<"$r"; then echo "commit refused: $(head -c 400 <<<"$r")" >&2; return 1; fi
}
running() { # sessions do not survive an agent restart (auth/sessions.go): log in again when refused
  api GET /api/v1/config/running >"$1"
  grep -q '"config"' "$1" || { api_login "$conf" && api GET /api/v1/config/running >"$1"; }
}
confighash() { running "$res/run.json" && lib confighash "$res/run.json"; }
dpfp() { # VPP's programmed state, without counters and interface indexes
  rsh appliance "sudo vppctl show int addr | awk '/^[a-z]/{n=\$1} /L3/{print n, \$2}' | grep -v '^tap' | sort;
    sudo vppctl show nat44 interfaces; sudo vppctl show acl-plugin acl" 2>/dev/null | sha256sum | cut -c1-16
}
unit_pid() { rsh appliance "systemctl show -p MainPID --value $1"; }
wait_ready() { # wait_ready <seconds>: the API answers and health is ready. It logs in again
  # only when the session is refused (an agent restart ends sessions), at most every 5 s: the
  # login endpoint rate-limits each address.
  local i r last=0
  for i in $(seq 1 "$1"); do
    r=$(api GET /api/v1/system/health 2>/dev/null)
    if grep -q '"status":401' <<<"$r" || [ -z "$api_token" ]; then
      if [ $((i - last)) -ge 5 ] || [ "$last" = 0 ]; then last=$i; api_login "$conf" 2>/dev/null; fi
    elif [ "$(jq1 'd.get("status")' <<<"$r" 2>/dev/null)" = ready ]; then return 0; fi
    sleep 1
  done
  return 1
}

# --- probes --------------------------------------------------------------------------------
probe_start() { # probe_start <seconds>
  rsh client "sudo timeout -s INT $1 ping -D -n -i 0.2 -W 1 $IP_WAN_server" >"$res/$case.ping-ips" 2>&1 &
  p_ips=$!
  rsh client "sudo timeout -s INT $1 ping -D -n -i 0.2 -W 1 $SERVER2" >"$res/$case.ping-plain" 2>&1 &
  p_plain=$!
  sleep 3 # the probes have a baseline before the fault
}
probe_wait() { wait "$p_ips" "$p_plain" 2>/dev/null; }
# probe_check <which> <max outage s> [<label>]: ips|plain; "-" for no limit (recorded only)
probe_check() {
  local p r out
  p=$res/$case.ping-$1
  r=$(lib ping "$p" "$t0")
  echo "$r" >"$res/$case.ping-$1.json"
  out=$(jq1 'd.get("longest_outage_s", "none")' <<<"$r")
  if [ "$(jq1 'd.get("down_at_end", True)' <<<"$r")" = True ]; then
    bad "probe $1 (${3:-}): still down at the end ($r)"
  elif [ "$2" = - ]; then info "probe $1 (${3:-}): longest outage ${out} s, $(jq1 'd["lost"]' <<<"$r")/$(jq1 'd["sent"]' <<<"$r") lost"
  elif python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) <= float(sys.argv[2]) else 1)' "$out" "$2"; then
    ok "probe $1 (${3:-}): longest outage ${out} s (limit $2 s), $(jq1 'd["lost"]' <<<"$r")/$(jq1 'd["sent"]' <<<"$r") lost"
  else
    bad "probe $1 (${3:-}): longest outage ${out} s, over the limit of $2 s ($r)"
  fi
}

# --- observer ------------------------------------------------------------------------------
observer_start() {
  python3 -I "$here/observe.py" "https://$IP_MGMT_appliance" "$res/observe.jsonl" <<<"$password" &
  obs=$!
  sleep 3
}
observer_stop() { [ -n "${obs:-}" ] || return 0; kill "$obs" 2>/dev/null; wait "$obs" 2>/dev/null; }
# window_check <t1> <expect: fault|quiet> [event type ...]: the health endpoint and the event
# stream between t0 and t1. fault: health must leave ready (or the API must stop answering)
# and come back; quiet: health may leave ready only briefly (recorded); any: recorded only.
# In every mode health must be ready at the end. The event types given must have been seen.
window_check() {
  local t1=$1 want=$2 w ty; shift 2
  w=$(lib window "$res/observe.jsonl" "$t0" "$t1")
  echo "$w" >"$res/$case.window.json"
  info "health: $(jq1 '"; ".join("%s %s %s" % (h["at"], h["status"], h["failing"]) for h in d["health"]) or "no change"' <<<"$w")"
  info "events: $(jq1 '"; ".join("%s %s" % (e["at"], e["type"]) for e in d["events"]) or "none"' <<<"$w")"
  if [ "$want" = fault ]; then
    if [ "$(jq1 '"first_not_ready_s" in d' <<<"$w")" = True ]; then
      ok "health reported the fault at +$(jq1 'd["first_not_ready_s"]' <<<"$w") s"
    else bad "health stayed ready: the fault was not reported"; fi
  elif [ "$(jq1 '"first_not_ready_s" in d' <<<"$w")" = True ]; then
    info "health left ready at +$(jq1 'd["first_not_ready_s"]' <<<"$w") s"
  fi
  if [ "$(jq1 'd["ends_ready"]' <<<"$w")" = True ]; then ok "health ready at the end"
  else bad "health not ready at the end of the case"; fi
  for ty in "$@"; do
    if [ "$(jq1 "any(e['type'].startswith('$ty') for e in d['events'])" <<<"$w")" = True ]; then ok "event $ty seen"
    else bad "no $ty event"; fi
  done
}

before_case() {
  case_failed=0
  : >"$res/$case.checks"
  log "case $case"
  h0=$(confighash); fp0=$(dpfp)
}
after_case() { # after_case: configuration and VPP state as before; record the result
  local h1 fp1 i
  h1=$(confighash)
  if [ -n "$h0" ] && [ "$h1" = "$h0" ]; then ok "running configuration unchanged (${h1:0:12})"
  else bad "running configuration changed: ${h0:0:12} -> ${h1:0:12}"; fi
  # The agent may still be reprogramming VPP: give it up to 60 s.
  for i in $(seq 1 12); do fp1=$(dpfp); [ "$fp1" = "$fp0" ] && break; sleep 5; done
  if [ "$fp1" = "$fp0" ]; then ok "VPP programmed state as before ($fp1)"
  else bad "VPP programmed state differs: $fp0 -> $fp1"; fi
  if [ "$case_failed" = 0 ]; then printf '%s\tpass\n' "$case" >>"$res/summary.tsv"
  else printf '%s\tFAIL\n' "$case" >>"$res/summary.tsv"; fails=$((fails + 1)); fi
}

# --- cases ---------------------------------------------------------------------------------
# kill_case <unit> <restart limit s> <ips outage limit|-> <plain outage limit|-> <fault|quiet> [events]
kill_case() {
  local unit=$1 rlimit=$2 lips=$3 lplain=$4 want=$5; shift 5
  local pid out t1 newpid started
  pid=$(unit_pid "$unit")
  if [ -z "$pid" ] || [ "$pid" = 0 ]; then bad "$unit is not running"; return; fi
  probe_start 70
  t0=$(now)
  # Kill and poll on the appliance, so the restart time does not include ssh round trips.
  out=$(rsh appliance "sudo kill -9 $pid; s=\$(date +%s.%N); for i in \$(seq 1 $((rlimit * 10))); do
      p=\$(systemctl show -p MainPID --value $unit); a=\$(systemctl is-active $unit)
      if [ \"\$a\" = active ] && [ \"\$p\" != 0 ] && [ \"\$p\" != $pid ]; then echo \$p \$(awk \"BEGIN{print \$(date +%s.%N) - \$s}\"); exit 0; fi
      sleep 0.1; done; echo none")
  read -r newpid started <<<"$out"
  if [ "$newpid" != none ] && [ -n "$started" ]; then ok "$unit restarted by systemd in ${started} s (pid $pid -> $newpid)"
  else bad "$unit not running again within $rlimit s"; fi
  probe_wait
  t1=$(now)
  probe_check ips "$lips" "inline IPS rule"
  probe_check plain "$lplain" "no inspection"
  window_check "$t1" "$want" "$@"
}

case_kill-agent()     { kill_case gencore-agent 15 0.6 0.6 fault; }
case_kill-vpp()       { kill_case vpp 30 30 30 fault vpp.state; }
case_kill-suricata()  { kill_case gencore-suricata 30 1 0.6 fault; }
case_kill-capd()      { kill_case gencore-capd 10 0.6 0.6 fault; }
case_kill-kea()       { kill_case kea-dhcp4-server 15 0.6 0.6 fault; dhcp_check; }
case_kill-unbound()   { kill_case unbound 15 0.6 0.6 fault; dns_check; }
case_kill-suricata-closed() {
  # The same kill with security.ips_fail_closed: inspected traffic stops until Suricata is back,
  # uninspected traffic goes on (ADR-0035).
  lib config "$res/base.json" "$res/chaos-closed.json" --fail-closed
  commit "$res/chaos-closed.json" "chaos: fail-closed" || { bad "fail-closed configuration refused"; return; }
  sleep 10; h0=$(confighash); fp0=$(dpfp)
  kill_case gencore-suricata 30 - 0.6 fault
  local r; r=$(cat "$res/$case.ping-ips.json")
  if [ "$(jq1 'd["lost"] > 0' <<<"$r")" = True ]; then ok "fail-closed: inspected probe dropped while Suricata was down ($(jq1 'd["longest_outage_s"]' <<<"$r") s)"
  else bad "fail-closed: the inspected probe never stopped"; fi
}
dhcp_check() { # a lease from the restarted server
  local r
  # The client VM has one LAN port: a lease is asked from the client itself on a macvlan.
  r=$(rsh client "sudo ip netns del chaosdhcp 2>/dev/null;
    sudo ip netns add chaosdhcp && sudo ip link add link lan name chmv type macvlan mode bridge &&
    sudo ip link set chmv netns chaosdhcp && sudo ip netns exec chaosdhcp ip link set chmv up &&
    sudo ip netns exec chaosdhcp timeout 20 dhclient -1 -v -pf /run/chaos-dhclient.pid -lf /tmp/chaos.leases chmv 2>&1 | grep -E 'bound to|DHCPACK' | head -2;
    sudo ip netns exec chaosdhcp dhclient -r -pf /run/chaos-dhclient.pid -lf /tmp/chaos.leases chmv >/dev/null 2>&1;
    sudo ip netns del chaosdhcp")
  if grep -q 'bound to' <<<"$r"; then ok "DHCP lease after the restart: $(grep -o 'bound to [0-9.]*' <<<"$r")"
  else bad "no DHCP lease after the restart: $r"; fi
}
dns_check() { # the resolver answers (localhost is local data: the lab has no Internet to recurse to)
  local r
  r=$(rsh client "dig +time=2 +tries=2 +short @$IP_LAN_appliance localhost. A")
  if [ "$r" = 127.0.0.1 ]; then ok "resolver answers after the restart (localhost. A $r)"
  else bad "resolver does not answer after the restart: $r"; fi
}

# link_case <lan|wan> <seconds down>: the NIC's link goes down on the host side (virsh
# domif-setlink), as a pulled cable. While down, the probes through it stop; after up, they must
# come back within 5 s, VPP must have seen the link go down and up, and (WAN) the link monitor
# must report the link down and up.
link_case() {
  local nic=$1 down=$2 mac t1 st
  case $nic in lan) mac=$(printf '%s:02:02' "$MAC_BASE");; wan) mac=$(printf '%s:02:03' "$MAC_BASE");; esac
  probe_start $((down + 45))
  t0=$(now)
  virsh -c "$LIBVIRT_URI" domif-setlink "$APPLIANCE_VM" "$mac" down >/dev/null || { bad "domif-setlink down failed"; return; }
  # VPP's DPDK plugin polls the link state: give it up to 5 s.
  st=$(rsh appliance "for i in \$(seq 1 25); do s=\$(sudo vppctl show hardware-interfaces $nic | sed -n 2p); echo \"\$s\" | grep -qw down && break; sleep 0.2; done; echo \"\$s\"")
  info "VPP while down: $st"
  grep -qw down <<<"$st" && ok "VPP sees $nic down" || bad "VPP does not see $nic down within 5 s: $st"
  python3 -I -c 'import sys,time; time.sleep(max(0.5, float(sys.argv[1]) + float(sys.argv[2]) - time.time()))' "$t0" "$down"
  virsh -c "$LIBVIRT_URI" domif-setlink "$APPLIANCE_VM" "$mac" up >/dev/null
  local tup; tup=$(now)
  probe_wait
  t1=$(now)
  # Recovery after link up: the probe's outage minus the time the link was down (both
  # durations, so the clocks of the client and the lab host need not agree).
  for p in ips plain; do
    local r rec
    r=$(lib ping "$res/$case.ping-$p" "$t0"); echo "$r" >"$res/$case.ping-$p.json"
    rec=$(python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); print(round(d.get("outage_s_exact", 0) - (float(sys.argv[2]) - float(sys.argv[3])), 1))' "$r" "$tup" "$t0")
    if [ "$(jq1 'd["down_at_end"]' <<<"$r")" = True ]; then bad "probe $p still down at the end"
    elif python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) <= 5 else 1)' "$rec"; then
      ok "probe $p: forwarding again ${rec} s after link up (outage $(jq1 'd["longest_outage_s"]' <<<"$r") s, link down $(python3 -I -c 'import sys; print(round(float(sys.argv[1]) - float(sys.argv[2]), 1))' "$tup" "$t0") s)"
    else bad "probe $p: not forwarding within 5 s of link up (${rec} s; $r)"; fi
  done
  st=$(rsh appliance "sudo vppctl show hardware-interfaces $nic | sed -n 2p")
  grep -qw up <<<"$st" && ok "VPP sees $nic up again" || bad "VPP: $st"
  if [ "$nic" = wan ]; then window_check "$t1" quiet interface.link_down interface.link_up wan.link_down wan.link_up
  else window_check "$t1" quiet interface.link_down interface.link_up; fi
}
case_link-lan() { link_case lan 10; }
case_link-wan() { link_case wan 10; }

# disk-full: the root file system (the data directory's) filled to 100 % by root. Must: the disk
# health check fails, forwarding goes on, a commit is refused cleanly and the running
# configuration stays intact, the agent survives a kill -9 while the disk is full and comes back
# with its configuration; after the space is freed, health is ready and a commit applies.
case_disk-full() {
  local t1 r
  probe_start 200
  t0=$(now)
  rsh appliance 'sudo sh -c "fallocate -l \$(( \$(stat -f -c %f /) * \$(stat -f -c %S /) )) /chaos-fill;
    dd if=/dev/zero of=/chaos-fill2 bs=64k status=none 2>/dev/null; sync; df -h / | tail -1"' | sed 's/^/  df: /'
  sleep 20
  lib config "$res/base.json" "$res/disk.json"
  python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1])); c["policy"]["address_objects"].append({"name":"chaos-disk","type":"prefix","values":["192.0.2.1/32"]}); json.dump(c,open(sys.argv[1],"w"))' "$res/disk.json"
  if commit "$res/disk.json" "chaos: commit on a full disk" 2>"$res/$case.commit-err"; then
    bad "commit on a full disk reported success"
  else ok "commit on a full disk refused: $(head -c 300 "$res/$case.commit-err")"; fi
  r=$(confighash); [ "$r" = "$h0" ] && ok "running configuration intact on the full disk" || bad "running configuration changed on the full disk"
  local pid; pid=$(unit_pid gencore-agent)
  rsh appliance "sudo kill -9 $pid"
  if wait_ready 60; then ok "agent back after kill -9 on the full disk"
  else
    r=$(api GET /api/v1/system/health)
    if [ -n "$r" ]; then info "agent answers after kill -9 on the full disk, not ready: $(head -c 300 <<<"$r")"; ok "agent back after kill -9 on the full disk (degraded)"
    else bad "agent not back within 60 s of kill -9 on the full disk"; fi
  fi
  r=$(confighash); [ "$r" = "$h0" ] && ok "running configuration intact after the agent restart" || bad "running configuration changed after the restart on the full disk"
  rsh appliance 'sudo rm -f /chaos-fill /chaos-fill2; df -h / | tail -1' | sed 's/^/  df: /'
  wait_ready 90 && ok "health ready after the space was freed" || bad "health not ready 90 s after the space was freed"
  if commit "$res/disk.json" "chaos: commit after freeing the disk"; then ok "commit applies after the space was freed"
  else bad "commit after freeing the disk failed: $(cat "$res/last-commit.json")"; fi
  commit "$res/chaos.json" "chaos: back to the chaos configuration" >/dev/null || bad "chaos configuration not restored"
  h0=$(confighash)
  probe_wait
  t1=$(now)
  probe_check ips 1 "inline IPS rule"
  probe_check plain 1 "no inspection"
  window_check "$t1" fault
  if grep -q '"disk"' "$res/$case.window.json"; then ok "the disk check named the fault"; else bad "no disk check failure reported"; fi
}

# clock_case <+3600|-3600>: the wall clock jumps (NTP off meanwhile). Must: forwarding goes on,
# the API keeps answering (sessions and tokens survive), health stays ready, a commit applies,
# and after the clock is set right again everything is as before.
clock_case() {
  local d=$1 t1 ntp
  ntp=$(rsh appliance "timedatectl show -p NTP --value")
  rsh appliance "sudo timedatectl set-ntp false"
  probe_start 110
  t0=$(now)
  rsh appliance "sudo date -s @\$(( \$(date +%s) + ($d) )) >/dev/null; date -u"| sed 's/^/  appliance clock: /'
  sleep 40
  if api GET /api/v1/system/health | grep -q '"status"'; then ok "API answers with the clock moved $d s (same token)"
  else bad "API does not answer with the old token after the jump"; fi
  if api_login "$conf"; then ok "login works with the clock moved"; else bad "no login with the clock moved"; fi
  lib config "$res/base.json" "$res/clock.json"
  python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1])); c["policy"]["address_objects"].append({"name":"chaos-clock","type":"prefix","values":["192.0.2.2/32"]}); json.dump(c,open(sys.argv[1],"w"))' "$res/clock.json"
  commit "$res/clock.json" "chaos: commit with the clock moved" && ok "commit applies with the clock moved" || bad "commit with the clock moved failed: $(cat "$res/last-commit.json")"
  commit "$res/chaos.json" "chaos: back to the chaos configuration" >/dev/null || bad "chaos configuration not restored"
  h0=$(confighash)
  # Set the clock right from the lab host (NTP is off).
  rsh appliance "sudo date -s @$(date +%s) >/dev/null"
  [ "$ntp" = yes ] && rsh appliance "sudo timedatectl set-ntp true"
  sleep 20
  probe_wait
  t1=$(now)
  probe_check ips 0.6 "inline IPS rule"
  probe_check plain 0.6 "no inspection"
  # NTP is off for the case: the services check reports systemd-timesyncd stopped meanwhile.
  window_check "$t1" any
}
case_clock-forward() { clock_case 3600; }
case_clock-back()    { clock_case -3600; }

# reboot-commit: the VM is reset (power cut, virsh reset) while a commit is being applied, at
# 0.3 s and 1.5 s after it is sent. Must: the appliance boots, the agent is ready, the running
# configuration is either the one before or the committed one (never a mix or none), and
# forwarding works.
case_reboot-commit() {
  local delay h1 hnew
  lib config "$res/base.json" "$res/reboot.json"
  python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1])); c["policy"]["address_objects"].extend({"name":"chaos-r%d" % i,"type":"prefix","values":["198.51.100.%d/32" % i]} for i in range(1,50)); json.dump(c,open(sys.argv[1],"w"))' "$res/reboot.json"
  for delay in 0.3 1.5; do
    local n0 v1 m1
    running "$res/$case.before-$delay.json"
    n0=$(jq1 'd["version"]["n"]' <"$res/$case.before-$delay.json")
    api PUT /api/v1/config/candidate "$res/reboot.json" >/dev/null
    printf '{"message":"chaos: commit cut by a reset"}' >"$res/commit.json"
    api POST /api/v1/config/commit "$res/commit.json" >"$res/$case.commit-$delay.json" 2>&1 &
    local cpid=$!
    sleep "$delay"
    t0=$(now)
    virsh -c "$LIBVIRT_URI" reset "$APPLIANCE_VM" >/dev/null
    wait "$cpid" 2>/dev/null
    info "reset $delay s after the commit was sent; the commit request got: $(head -c 120 "$res/$case.commit-$delay.json")"
    local i; for i in $(seq 1 60); do sleep 5; rsh appliance true 2>/dev/null && break; done
    if wait_ready 240; then ok "ready $(python3 -I -c 'import sys,time; print(round(time.time()-float(sys.argv[1])))' "$t0") s after the reset ($delay s)"
    else bad "not ready within 5 min of the reset ($delay s): $(api GET /api/v1/system/health | head -c 400)"; continue; fi
    # Old or new, never a mix: the running version is the one before (n0) with the same
    # content, or the commit (n0 + 1, its message) with the content the commit stored.
    running "$res/$case.running-$delay.json"
    h1=$(lib confighash "$res/$case.running-$delay.json")
    v1=$(jq1 'd["version"]["n"]' <"$res/$case.running-$delay.json")
    m1=$(jq1 'd["version"].get("message", "")' <"$res/$case.running-$delay.json")
    if [ "$v1" = "$n0" ] && [ "$h1" = "$h0" ]; then ok "running configuration: the one before the commit (version $v1)"
    elif [ "$v1" = $((n0 + 1)) ] && [ "$m1" = "chaos: commit cut by a reset" ] &&
      [ "$(jq1 'len(d["config"]["policy"]["address_objects"])' <"$res/$case.running-$delay.json")" = 50 ]; then
      ok "running configuration: the committed one (version $v1, all 49 new objects)"
    else bad "running configuration is neither the old nor the new one (version $v1 \"$m1\", ${h1:0:12})"; fi
    # The data plane runs what the store says (the startup apply and VPP's reconcile).
    rsh appliance "sudo vppctl show acl-plugin acl" >"$res/$case.acl-$delay.txt" 2>/dev/null
    r=$(rsh client "ping -c 5 -i 0.2 -W 1 $SERVER2 | grep -o '[0-9]* received'")
    [ "$r" != "0 received" ] && [ -n "$r" ] && ok "forwarding after the reset ($r)" || bad "no forwarding after the reset"
    # Back to the chaos configuration for the next round.
    commit "$res/chaos.json" "chaos: back to the chaos configuration" >/dev/null || bad "chaos configuration not restored after the reset"
    h0=$(confighash); fp0=$(dpfp)
    api GET /api/v1/audit/verify >"$res/$case.audit-$delay.json"
    grep -q '"ok":true' "$res/$case.audit-$delay.json" && ok "audit chain verifies" || bad "audit chain: $(cat "$res/$case.audit-$delay.json")"
  done
}

# --- run -----------------------------------------------------------------------------------
running "$res/base.json"
lib confighash "$res/base.json" >/dev/null || { echo "no running configuration" >&2; exit 1; }
restore() {
  log "restoring the original configuration"
  rsh appliance "sudo rm -f /chaos-fill /chaos-fill2" 2>/dev/null
  rsh server "sudo ip addr del $SERVER2/24 dev \$(ip -o route get $IP_LAN_client | sed -n 's/.* dev \([^ ]*\).*/\1/p')" 2>/dev/null
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); json.dump(d["config"], open(sys.argv[2],"w"))' "$res/base.json" "$res/base-config.json"
  api_login "$conf" && commit "$res/base-config.json" "chaos: original configuration" && log "original configuration committed" ||
    echo "ORIGINAL CONFIGURATION NOT RESTORED: commit $res/base-config.json by hand" >&2
  observer_stop
}
trap restore EXIT
rsh server "sudo ip addr add $SERVER2/24 dev \$(ip -o route get $IP_LAN_client | sed -n 's/.* dev \([^ ]*\).*/\1/p')" 2>/dev/null
lib config "$res/base.json" "$res/chaos.json"
commit "$res/chaos.json" "chaos: test configuration" || { echo "chaos configuration refused" >&2; exit 1; }
log "chaos configuration committed; waiting for the services"
sleep 20
wait_ready 120 || log "WARNING: health not ready before the cases: $(api GET /api/v1/system/health)"
observer_start
printf 'case\tresult\n' >"$res/summary.tsv"
for case in "${cases[@]}"; do
  if ! declare -F "case_$case" >/dev/null; then echo "unknown case $case" >&2; fails=$((fails + 1)); continue; fi
  wait_ready 120 || log "WARNING: not ready before $case"
  before_case
  "case_$case"
  [ "$case" = reboot-commit ] || after_case
  if [ "$case" = reboot-commit ]; then
    if [ "$case_failed" = 0 ]; then printf '%s\tpass\n' "$case" >>"$res/summary.tsv"; else printf '%s\tFAIL\n' "$case" >>"$res/summary.tsv"; fails=$((fails + 1)); fi
  fi
  # Cases that changed the configuration on purpose put the chaos configuration back.
  [ "$case" = kill-suricata-closed ] && commit "$res/chaos.json" "chaos: fail-open again" >/dev/null
  sleep 10
done
log "results in $res"
column -t "$res/summary.tsv"
[ "$fails" = 0 ]
