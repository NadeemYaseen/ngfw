#!/usr/bin/env bash
# Upgrade test of a release (OS-11, ADR-0052; docs/plan/09-release-process.md):
#
#   tools/lab/upgrade-test.sh <previous bundle.tar.gz> <new bundle.tar.gz> <install.conf>
#
# 1. The previous release is installed fresh (fresh-install.sh, with its smoke test).
# 2. An upgrade whose health gate fails on purpose must roll back: the previous release runs and
#    is ready, with the same configuration.
# 3. The real upgrade must keep the configuration and the admin password and become ready.
# 4. A second upgrade runs from the settings the installation kept (no install.conf given).
# 5. When the upgrade changed the kernel arguments (CPU isolation), the reboot it asks for: the
#    appliance comes back ready with the same configuration and the worker CPUs isolated.
#    The NAT log's and the sessions' retention, extended before the upgrade, is not shortened by
#    3 and 4 (the installer once reset it, which deleted older records).
# 6. The smoke test passes on the upgraded appliance (its section 11 measures the isolation).
#
# Run on the lab host from tools/lab. The appliance disk is replaced as in fresh-install.sh.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
prev=${1:?usage: upgrade-test.sh <previous bundle.tar.gz> <new bundle.tar.gz> <install.conf>}
new=${2:?usage: upgrade-test.sh <previous bundle.tar.gz> <new bundle.tar.gz> <install.conf>}
conf=${3:?usage: upgrade-test.sh <previous bundle.tar.gz> <new bundle.tar.gz> <install.conf>}
# shellcheck disable=SC1091
source "$here/lab.env"
# shellcheck disable=SC1090
ADMIN_PASSWORD=$(. "$conf"; echo "${ADMIN_PASSWORD:-}")
[ -n "$ADMIN_PASSWORD" ] || { echo "$conf has no ADMIN_PASSWORD" >&2; exit 1; }
SSH_OPTS=${SSH_OPTS:-"-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"}
ip=$IP_MGMT_appliance
log() { printf '\e[1;34m[upgrade]\e[0m %s\n' "$*"; }
# shellcheck disable=SC2086
on() { ssh $SSH_OPTS "gencore@$ip" "$@"; }
fails=0
check() { # check <description> <got> <want>
  if [ "$2" = "$3" ]; then printf '    ok    %s: %s\n' "$1" "$2"; else printf '    FAIL  %s: %s, want %s\n' "$1" "$2" "$3"; fails=$((fails + 1)); fi
}
# run_upgrade <command>: the installer's [gencore] lines, and its exit status.
# The full output of the last run is in $last_log.
last_log=
run_upgrade() {
  local rc=0
  last_log=$(mktemp /tmp/upgrade-installer.XXXXXX.log)
  on "$1" >"$last_log" 2>&1 || rc=$?
  grep -E '\[gencore' "$last_log" | sed 's/^/    /'
  [ "$rc" = 0 ] || echo "    (installer exit status $rc; full output: $last_log)"
  return "$rc"
}
reboot_and_wait() {
  local before now
  before=$(on cat /proc/sys/kernel/random/boot_id)
  on "(sudo systemctl reboot >/dev/null 2>&1 &)" || true
  for _ in $(seq 1 120); do
    sleep 5
    now=$(on cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)
    [ -n "$now" ] && [ "$now" != "$before" ] && return 0
  done
  echo "appliance did not reboot" >&2
  exit 1
}
version() { on "/usr/local/bin/gencore-agent -version" | awk '{print $2}'; }
# ready: whether the appliance becomes ready within two minutes (it restarts services after a
# change); prints the failing checks otherwise.
ready() {
  local r
  for _ in $(seq 24); do
    r=$(on "curl -s http://127.0.0.1:9090/readyz" 2>/dev/null || true)
    grep -q '"status":"ready"' <<<"$r" && { echo ready; return; }
    sleep 5
  done
  echo "not-ready $(python3 -c 'import json,sys; print([c["name"] for c in json.load(sys.stdin)["checks"] if not c["ok"]])' <<<"$r" 2>/dev/null)"
}
# config: the running configuration's version and hash, read through the API with the admin
# password (so it also proves the password still works).
config() {
  on "python3 - '$ADMIN_PASSWORD'" <<'EOF'
import json, ssl, sys, urllib.request
ctx = ssl._create_unverified_context()
def call(path, body=None, tok=None):
    req = urllib.request.Request("https://127.0.0.1" + path, data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json", **({"Authorization": "Bearer " + tok} if tok else {})})
    return json.load(urllib.request.urlopen(req, context=ctx, timeout=20))
try:
    tok = call("/api/v1/auth/login", {"username": "admin", "password": sys.argv[1]})["token"]
    r = call("/api/v1/config/status", tok=tok)["running"]
    print(r["n"], r["hash"][:12])
except Exception as e:
    print("error", type(e).__name__)
EOF
}

log "1. fresh install of $(basename "$prev")"
# The previous release's own defects are not this release's: a failed smoke test of it is
# reported and the test goes on (the upgraded appliance's smoke test, step 6, must pass). A
# failed installation stops the test.
# The repair run after the reboot is checked for the release under test (fresh-install.sh);
# releases up to 0.0.2 fail it by a defect fixed in 0.0.3 (installer counted only the shell's
# CPUs), which is not what this test is about.
rc=0
LAB_REPAIR_RUN=0 "$here/fresh-install.sh" "$prev" "$conf" || rc=$?
case $rc in
  0) ;;
  2) log "WARNING: the smoke test of $(basename "$prev") failed (above); its defects are recorded, the upgrade test goes on"
     baseline_warning=1 ;;
  *) log "the installation of $(basename "$prev") failed"; exit 1 ;;
esac
pname=$(basename "$prev" .tar.gz)
nname=$(basename "$new" .tar.gz)
prev_version=$(version)
want_config=$(config)
log "installed $prev_version, configuration $want_config"

# Both bundles go to the home directory: Debian 13's /tmp is a tmpfs, emptied by the reboot
# fresh-install.sh did.
log "copying and checking both bundles"
# shellcheck disable=SC2086
scp -q $SSH_OPTS "$prev" "$new" "$conf" "gencore@$ip:"
on "tar xzf $pname.tar.gz && tar xzf $nname.tar.gz && (cd $nname && sha256sum -c SHA256SUMS --quiet) && cp $(basename "$conf") $pname/install.conf"
# The previous release's directory is as the administrator left it: with the hand patch
# fresh-install.sh applied (LAB_INSTALLER_SED; the rollback runs that installer).
if [ -n "${LAB_INSTALLER_SED:-}" ]; then
  printf '%s\n' "$LAB_INSTALLER_SED" | on "cat > $pname/hand-patch.sed && sed -i -f $pname/hand-patch.sed $pname/install.sh"
fi
new_version=$(on "$nname/bin/gencore-agent -version" | awk '{print $2}')
# The previous release kept no settings (0.0.1): its install.conf and bundle are named once.
upgrade="cd $nname && sudo ./install.sh --upgrade ../$pname/install.conf --previous ../$pname"

log "2. upgrade to $new_version with the health gate failed on purpose: it must roll back"
if run_upgrade "cd $nname && sudo GENCORE_UPGRADE_FAIL_GATE=1 ./install.sh --upgrade ../$pname/install.conf --previous ../$pname"; then
  check "failed upgrade exit status" 0 "non-zero"
fi
check "the failed upgrade rolled back" "$(grep -c 'is running and ready' "$last_log")" 1
check "version after the rollback" "$(version)" "$prev_version"
check "readiness after the rollback" "$(ready)" ready
check "configuration after the rollback" "$(config)" "$want_config"

# Retention extended by the operator: the tables as the web interface would leave them.
ch_url=$(. "$conf"; echo "${CLICKHOUSE:-local}")
case $ch_url in http*) ;; *) ch_url=http://127.0.0.1:8123 ;; esac
ch() { on "curl -sf $ch_url/ --data-binary @-"; }
set_ttl() { echo "ALTER TABLE gencore.$1 MODIFY TTL toDateTime($2) + INTERVAL $3 DAY" | ch; }
ttls() {
  ch <<'EOF' | paste -sd' '
SELECT toUInt32OrZero(extract(engine_full, 'toIntervalDay\\((\\d+)\\)')) FROM system.tables WHERE database = 'gencore' AND name IN ('nat_events', 'sessions') ORDER BY name
EOF
}
before_ttls=$(ttls)
set_ttl nat_events ts 400
set_ttl sessions start_ts 401
log "3. upgrade to $new_version"
if ! run_upgrade "$upgrade"; then
  check "upgrade exit status" "non-zero" 0
fi
check "version after the upgrade" "$(version)" "$new_version"
check "readiness after the upgrade" "$(ready)" ready
check "configuration and admin password after the upgrade" "$(config)" "$want_config"
check "settings kept for the next upgrade" "$(on 'sudo test -s /etc/gencore/install.conf && echo yes || echo no')" yes
check "installed release kept for the next upgrade" "$(on "ls /var/lib/gencore/releases")" "$new_version"
check "previous release's packages in the snapshot" "$(on "sudo sh -c 'ls \$(ls -1d /var/lib/gencore/upgrade/*-$prev_version | tail -1)/debs/vpp_*.deb 2>/dev/null | wc -l'" | tail -1 | tr -d ' ')" 1

log "4. upgrade again from the kept settings (no install.conf)"
run_upgrade "cd $nname && sudo ./install.sh --upgrade" || check "second upgrade exit status" "non-zero" 0
check "readiness after the second upgrade" "$(ready)" ready
check "configuration after the second upgrade" "$(config)" "$want_config"
check "extended retention after two upgrades (NAT log, sessions)" "$(ttls)" "400 401"
# The lab's history database outlives the VM: back to what it was.
read -r a b <<<"$before_ttls"
set_ttl nat_events ts "${a:-180}"
set_ttl sessions start_ts "${b:-90}"

log "5. reboot for the kernel arguments, if the upgrade asked for it"
if on "test -e /run/reboot-required"; then
  reboot_and_wait
  check "readiness after the reboot" "$(ready)" ready
  check "configuration after the reboot" "$(config)" "$want_config"
  workers=$(on "sed -n 's/^ *corelist-workers //p' /etc/vpp/startup.conf")
  check "worker CPUs isolated" "$(on 'cat /sys/devices/system/cpu/isolated')" "$workers"
else
  echo "    no reboot asked for"
fi

log "6. smoke test"
# A ruleset the previous release could not download is fetched by the new one after its start.
for _ in $(seq 1 120); do
  on "curl -s http://127.0.0.1:9090/readyz >/dev/null && sudo journalctl -u gencore-agent --no-pager | grep -q 'ruleset installed.*feeds=[1-9]'" 2>/dev/null && break
  sleep 5
done
"$here/smoke-test.sh" "$conf" || fails=$((fails + 1))
[ "${baseline_warning:-0}" = 0 ] || log "note: the smoke test of the previous release failed (step 1)"

if [ "$fails" = 0 ]; then log "upgrade test passed"; else log "upgrade test: $fails failure(s)"; exit 1; fi
