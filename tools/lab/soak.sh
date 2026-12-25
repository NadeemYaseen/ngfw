#!/usr/bin/env bash
# Soak test in the virtual lab (PERF-05): connection churn through the appliance for hours or
# days while the appliance is sampled every minute; the report finds crashes, restarts,
# readiness gaps, connection errors and leaks.
#
#   tools/lab/soak.sh start <churn binary> [duration, default 72h] [churn load flags...]
#   tools/lab/soak.sh status
#   tools/lab/soak.sh stop
#   tools/lab/soak.sh report             fetch the data, write results/soak-<start>/report.md
#
# Build the generator on the dev box: CGO_ENABLED=0 go build -o churn ./tools/soak/churn
# Run it on a bundle install (fresh-install.sh): `start` refuses an appliance that is not ready.
# Run on the lab host from tools/lab, with tools/soak beside it (../soak). Everything runs as
# transient systemd units on the VMs (gencore-soak-*), so the test survives the lab host's SSH
# sessions; `report` can run at any time, also during the run.
#
# Default load: 200 new TCP connections a second (one in ten reset), 100 new UDP flows a second
# and 200 long-lived connections, client -> server through NAT, firewall, DPI and IDS: about
# 80 000 NAT sessions in steady state, well inside the 262 144 the agent configures.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
soak=$here/../soak
[ -d "$soak" ] || soak=$here/soak
# shellcheck disable=SC1091
source "$here/lab.env"
# shellcheck disable=SC1091
[ -f "$here/lab.env.local" ] && source "$here/lab.env.local"
SSH_OPTS=${SSH_OPTS:-"-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10"}
log() { printf '\e[1;34m[soak]\e[0m %s\n' "$*"; }
# shellcheck disable=SC2086
rsh() { local vm=$1; shift; local ipvar="IP_MGMT_$vm"; ssh $SSH_OPTS "gencore@${!ipvar}" "$@"; }
# shellcheck disable=SC2086
rcp() { local vm=$1 dst=$2; shift 2; local ipvar="IP_MGMT_$vm"; scp -q $SSH_OPTS "$@" "gencore@${!ipvar}:$dst"; }
dir=/var/tmp/gencore-soak
state=$here/results/soak-current

case "${1:-}" in
start)
  bin=${2:?usage: soak.sh start <churn binary> [duration] [load flags...]}
  duration=${3:-72h}
  shift 3 2>/dev/null || shift $#
  [ ! -e "$state" ] || { echo "a soak is recorded as running ($state): soak.sh stop first" >&2; exit 1; }
  # A soak judges the product as installed: every readiness check must pass before the load
  # starts. The 2026-12-05 run had no history database (the lab provisioning installs none), so
  # it measured the agent with its sink down. Install with fresh-install.sh (the bundle sets up
  # ClickHouse), or set SOAK_ALLOW_NOT_READY=1 to measure such a case on purpose.
  rz=$(rsh appliance "curl -s http://127.0.0.1:9090/readyz" || true)
  if ! python3 -I -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("status")=="ready" else 1)' <<<"$rz" 2>/dev/null; then
    if [ "${SOAK_ALLOW_NOT_READY:-0}" = 1 ]; then
      log "WARNING: the appliance is not ready ($rz); starting anyway (SOAK_ALLOW_NOT_READY=1)"
    else
      echo "the appliance is not ready: $rz" >&2
      echo "install the bundle with fresh-install.sh (it sets up the history database), or SOAK_ALLOW_NOT_READY=1" >&2
      exit 1
    fi
  fi
  for vm in client server appliance; do
    rsh "$vm" "sudo systemctl stop gencore-soak-load gencore-soak-serve gencore-soak-sample 2>/dev/null; sudo rm -rf $dir; mkdir -p $dir" || true
  done
  # Inline IPS (PERF-05 measures the product's heaviest path): every IPS profile a rule uses runs
  # as Prevent, dropping severity-1 alerts, as the lab provisioning sets it up. A bundle install
  # starts in Detect. SOAK_IPS=asis keeps the configuration as it is.
  ips=${SOAK_IPS:-prevent}
  if [ "$ips" = prevent ]; then
    # shellcheck disable=SC1091
    source "$here/api.sh"
    api_login "${SOAK_INSTALL_CONF:-}" || { echo "no API login (SOAK_INSTALL_CONF=<install.conf> for a bundle install)" >&2; exit 1; }
    tmp=$(mktemp -d)
    api GET /api/v1/config/running >"$tmp/running.json"
    out=$(python3 -I - "$tmp/running.json" "$tmp/cand.json" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))["config"]
used = {r.get("ips_profile") for r in c.get("policy", {}).get("rules", []) if r.get("enabled") and r.get("ips_profile")}
changed = []
for p in c.get("security", {}).get("ips_profiles", []):
    if p["name"] in used and (p.get("mode") != "ips" or not p.get("drop_on_severity")):
        p["mode"], p["drop_on_severity"] = "ips", p.get("drop_on_severity") or 1
        changed.append(p["name"])
json.dump(c, open(sys.argv[2], "w"))
print("none" if not used else ",".join(changed) or "unchanged")
PY
)
    case $out in
      none) echo "no rule uses an IPS profile: the soak would not inspect anything (SOAK_IPS=asis to go on)" >&2; exit 1 ;;
      unchanged) log "IPS profiles already inline" ;;
      *) r=$(api PUT /api/v1/config/candidate "$tmp/cand.json")
         grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r" && { echo "candidate refused: $r" >&2; exit 1; }
         echo '{"message":"soak: IPS profiles inline (Prevent, severity 1)"}' >"$tmp/commit.json"
         r=$(api POST /api/v1/config/commit "$tmp/commit.json")
         grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r" && { echo "commit refused: $r" >&2; exit 1; }
         log "IPS profiles set to Prevent, severity 1: $out"
         sleep 30 ;; # Suricata restarts in IPS mode
    esac
    rm -rf "$tmp"
    gst=$(rsh appliance "sudo vppctl show gsteer" 2>&1 || true)
    grep -q "(fallback inline)" <<<"$gst" || { echo "gsteer does not steer inline: $gst" >&2; exit 1; }
  fi
  rcp server "$dir/" "$bin"
  rcp client "$dir/" "$bin"
  rcp appliance "$dir/" "$soak/sample.py"
  version=$(rsh appliance "/usr/local/bin/gencore-agent -version" | awk '{print $2}')
  rsh server "sudo systemd-run --unit gencore-soak-serve -p LimitNOFILE=1048576 $dir/churn serve" >/dev/null
  rsh appliance "sudo systemd-run --unit gencore-soak-sample python3 $dir/sample.py -out $dir/samples.jsonl" >/dev/null
  sleep 2
  rsh client "sudo systemd-run --unit gencore-soak-load -p LimitNOFILE=1048576 -p StandardOutput=append:$dir/load.jsonl \
    -p StandardError=append:$dir/load.err $dir/churn load -target $IP_WAN_server -duration $duration $*" >/dev/null
  start=$(date -u +%Y%m%dT%H%M%SZ)
  mkdir -p "$here/results/soak-$start"
  printf 'start=%s\nduration=%s\nversion=%s\nflags=%s\nnot_ready_allowed=%s\nips=%s\n' "$start" "$duration" "$version" "$*" "${SOAK_ALLOW_NOT_READY:-0}" "$ips" > "$here/results/soak-$start/run.env"
  ln -sfn "soak-$start" "$state"
  log "started: $duration of churn against $version (results: results/soak-$start)"
  ;;
status)
  [ -e "$state" ] || { echo "no soak recorded as running"; exit 0; }
  cat "$state/run.env"
  for u in "client gencore-soak-load" "server gencore-soak-serve" "appliance gencore-soak-sample"; do
    set -- $u
    printf '%-10s %-20s %s\n' "$1" "$2" "$(rsh "$1" "systemctl is-active $2" 2>/dev/null || true)"
  done
  echo "last load report:"; rsh client "tail -1 $dir/load.jsonl" 2>/dev/null || true
  echo "last sample:"; rsh appliance "tail -1 $dir/samples.jsonl" 2>/dev/null | cut -c1-400 || true
  ;;
stop)
  for u in "client gencore-soak-load" "server gencore-soak-serve" "appliance gencore-soak-sample"; do
    set -- $u
    rsh "$1" "sudo systemctl stop $2" 2>/dev/null || true
  done
  log "stopped; run soak.sh report for the results"
  ;;
report)
  [ -e "$state" ] || { echo "no soak recorded (results/soak-current)" >&2; exit 1; }
  out=$(cd "$state" && pwd -P)
  rsh appliance "cat $dir/samples.jsonl" > "$out/samples.jsonl"
  rsh client "cat $dir/load.jsonl" > "$out/load.jsonl"
  rsh client "cat $dir/load.err" > "$out/load.err" 2>/dev/null || true
  rc=0
  python3 "$soak/report.py" "$out/samples.jsonl" "$out/load.jsonl" > "$out/report.md" || rc=$?
  cat "$out/report.md"
  # A finished run is no longer current.
  if ! rsh client "systemctl is-active -q gencore-soak-load" 2>/dev/null; then
    rsh appliance "sudo systemctl stop gencore-soak-sample" 2>/dev/null || true
    rsh server "sudo systemctl stop gencore-soak-serve" 2>/dev/null || true
    rm -f "$state"
    log "the run has ended; results kept in $out"
  fi
  exit "$rc"
  ;;
*)
  sed -n '2,20p' "$0" >&2
  exit 2
  ;;
esac
