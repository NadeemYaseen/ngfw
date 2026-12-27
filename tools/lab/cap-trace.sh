#!/usr/bin/env bash
# Capability trace of gencore-agent (OS-06 step A, ADR-0069): which Linux capabilities the agent
# and every command it runs (ip, nft, vppctl, suricata -T, ...) ask the kernel for, while the
# lab exercises its features. The bounding set of gencore-agent.service is chosen from this
# measurement, not by guessing; run it again when the agent gains a feature that touches the
# system.
#
#   tools/lab/cap-trace.sh [install.conf]
#   CAPTRACE_UNIT=gencore-suricata.service tools/lab/cap-trace.sh [install.conf]
#      another unit's cgroups (SEC-08: Suricata's profile); the same checks exercise it
#
# Run on the lab host from tools/lab after fresh-install.sh. On the appliance it installs
# bpftrace (lab only, not part of the product), counts every cap_capable() call by cgroup,
# command and capability, restarts the agent (its start-up is traced too), then runs the smoke
# test, the feature checks and the operations they do not reach (backup, inspect and restore as
# candidate, support bundle, ping, traceroute, packet capture, WireGuard key pair, update check,
# password change). It prints the capabilities of the agent's cgroups, by command.
# Exit status: 0 traced (the checks' own failures are reported, not fatal), 1 the trace failed.
# shellcheck disable=SC1091
# shellcheck disable=SC2086,SC2029,SC2154
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$here/lab.env"
[ -f "$here/lab.env.local" ] && source "$here/lab.env.local"
conf=${1:-}
unit=${CAPTRACE_UNIT:-gencore-agent.service}
case "$unit" in *[!A-Za-z0-9@._-]*) echo "bad unit name $unit" >&2; exit 1 ;; esac
rsh() { local vm=$1; shift; local ipvar="IP_MGMT_$vm"; ssh $SSH_OPTS "gencore@${!ipvar}" "$@"; }
log() { printf '\e[1;34m[cap-trace]\e[0m %s\n' "$*"; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

log "installing bpftrace on the appliance (lab only)"
rsh appliance "command -v bpftrace >/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq bpftrace >/dev/null" ||
  { echo "cannot install bpftrace" >&2; exit 1; }
# The agent's cgroup id changes when it restarts: a loop notes every id it has.
rsh appliance "sudo tee /root/captrace.sh >/dev/null" <<EOF
#!/bin/bash
: > /root/captrace.ids
( while :; do stat -c %i /sys/fs/cgroup/system.slice/$unit 2>/dev/null >> /root/captrace.ids; sleep 0.2; done ) &
echo \$! > /root/captrace.loop
exec bpftrace -q -e 'kprobe:cap_capable { @caps[cgroup, comm, arg2] = count(); }' > /root/captrace.out 2>&1
EOF
rsh appliance "sudo chmod +x /root/captrace.sh && sudo systemd-run --unit=gc-captrace --collect /root/captrace.sh" >/dev/null ||
  { echo "cannot start the trace" >&2; exit 1; }
sleep 5
rsh appliance "systemctl is-active -q gc-captrace" || { echo "the trace did not start" >&2; exit 1; }

log "restarting $unit (start-up)"
t0=$(rsh appliance "date '+%Y-%m-%d %H:%M:%S'")
rsh appliance "sudo systemctl restart $unit"
if [ "$unit" = gencore-agent.service ]; then
  for _ in $(seq 60); do rsh appliance "curl -sk -o /dev/null https://127.0.0.1/api/v1/auth/setup || curl -s -o /dev/null http://127.0.0.1:8443/api/v1/auth/setup" && break; sleep 2; done
  # The restarted agent rebuilds the ruleset and has Suricata reload it before the checks.
  log "waiting for the agent's ruleset rebuild"
  for _ in $(seq 60); do rsh appliance "sudo journalctl -u gencore-agent --since '$t0' -o cat | grep -q 'ruleset installed'" && break; sleep 5; done
else
  for _ in $(seq 60); do rsh appliance "systemctl is-active -q $unit" && break; sleep 2; done
  sleep 30 # the ruleset load
fi

log "smoke test"
"$here/smoke-test.sh" $conf >"$work/smoke.log" 2>&1 || log "the smoke test reported failures (see below)"
grep -E 'FAIL|SMOKE TEST' "$work/smoke.log" | sed 's/^/    /'
log "feature checks"
"$here/feature-checks.sh" $conf >"$work/features.log" 2>&1 || log "the feature checks reported failures (see below)"
grep -E 'FAIL' "$work/features.log" | sed 's/^/    /'

log "other operations"
source "$here/api.sh"
api_login "$conf" || exit 1
call() { # call <label> <method> <path> [json]
  local r
  if [ -n "${4:-}" ]; then printf '%s' "$4" >"$work/body.json"; r=$(api "$2" "$3" "$work/body.json" | head -c 300)
  else r=$(api "$2" "$3" | head -c 300); fi
  if grep -qE '"status":[45][0-9][0-9]' <<<"$r"; then printf '    %-22s refused: %s\n' "$1" "$r"; else printf '    %-22s done\n' "$1"; fi
}
call ping POST /api/v1/diagnostics/ping '{"host":"10.2.0.10","count":2}'
call traceroute POST /api/v1/diagnostics/traceroute '{"host":"10.2.0.10"}'
call capture POST /api/v1/diagnostics/capture '{"interface":"wan","seconds":3}'
call wireguard-keypair POST /api/v1/vpn/wireguard/keypair
call updates-check POST /api/v1/system/updates/check
call support-bundle POST /api/v1/system/support-bundle
# A backup, inspected and restored as the candidate (nothing is committed).
printf '{}' >"$work/b.json"
api POST /api/v1/system/backup "$work/b.json" >"$work/backup.bin"
if [ -s "$work/backup.bin" ]; then
  rsh appliance "cat > /tmp/captrace-backup.bin" <"$work/backup.bin"
  for p in /api/v1/system/backup/inspect /api/v1/system/restore; do
    r=$(rsh appliance "curl -sk -X POST -H 'Authorization: Bearer $api_token' -H 'Content-Type: application/octet-stream' --data-binary @/tmp/captrace-backup.bin $api_base$p" | head -c 300)
    if grep -qE '"status":[45][0-9][0-9]' <<<"$r"; then printf '    %-22s refused: %s\n' "${p##*/}" "$r"; else printf '    %-22s done\n' "${p##*/}"; fi
  done
  call discard-candidate DELETE /api/v1/config/candidate
else
  printf '    %-22s refused\n' backup
fi
if [ -n "$conf" ]; then
  pw=$(sed -n 's/^ADMIN_PASSWORD=//p' "$conf" | tail -1); pw=${pw#[\"\']}; pw=${pw%[\"\']}
  python3 -I -c 'import json,sys; p=sys.stdin.read().rstrip("\n"); print(json.dumps({"current_password":p,"new_password":p}))' <<<"$pw" >"$work/pw.json"
  r=$(api PUT /api/v1/auth/password "$work/pw.json" | head -c 300)
  printf '    %-22s %s\n' password "$(grep -qE '"status":[45][0-9][0-9]' <<<"$r" && echo "refused: $r" || echo "done")"
fi

log "stopping the trace"
rsh appliance "sudo kill \$(sudo cat /root/captrace.loop) 2>/dev/null; sudo systemctl kill -s INT gc-captrace; sleep 3; sudo sort -u /root/captrace.ids > /tmp/captrace.ids; sudo cp /root/captrace.out /tmp/captrace.out; sudo chmod a+r /tmp/captrace.ids /tmp/captrace.out"
rsh appliance "cat /tmp/captrace.ids" >"$work/ids"
rsh appliance "cat /tmp/captrace.out" >"$work/out"
[ -s "$work/ids" ] && [ -s "$work/out" ] || { echo "no trace output" >&2; exit 1; }
cp "$work/out" "${CAPTRACE_OUT:-/root/captrace.out}"
log "capabilities of $unit's cgroups ($(wc -l <"$work/ids") ids; raw: ${CAPTRACE_OUT:-/root/captrace.out})"
python3 -I - "$work/ids" "$work/out" <<'PY'
import re, sys
names = ["chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid",
         "setpcap", "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw",
         "ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
         "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time", "sys_tty_config", "mknod",
         "lease", "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog",
         "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore"]
ids = {l.strip() for l in open(sys.argv[1]) if l.strip()}
caps = {}
for l in open(sys.argv[2]):
    m = re.match(r'@caps\[(\d+), (.*), (\d+)\]: (\d+)', l.strip())
    if m and m.group(1) in ids:
        c = int(m.group(3))
        caps.setdefault("CAP_" + (names[c] if c < len(names) else str(c)).upper(), {})[m.group(2)] = int(m.group(4))
for cap in sorted(caps):
    by = caps[cap]
    print(f"  {cap:24s} {sum(by.values()):8d}  " + ", ".join(f"{k} {v}" for k, v in sorted(by.items(), key=lambda kv: -kv[1])[:8]))
PY
