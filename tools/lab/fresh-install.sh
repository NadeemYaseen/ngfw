#!/usr/bin/env bash
# Fresh-install test of a customer bundle on the lab (delivery check): the appliance VM is
# re-created from the Debian 13 cloud image as plain Debian (LAB_PLAIN_APPLIANCE: without the
# IOMMU and hugepage kernel arguments the lab otherwise adds), and the bundle is installed as the
# guide describes (section 3), including the reboot the installer asks for. Then the smoke test
# runs.
#
#   tools/lab/fresh-install.sh <bundle.tar.gz> <install.conf>
#
# Exit status: 0 passed, 2 installed but the smoke test failed, other: the installation failed.
#
# Run on the lab host from tools/lab. The current appliance disk is kept as
# <disk>.before-fresh-install, to restore the previous appliance: stop the VM and move it back.
# The appliance's memory comes from lab.env (APPLIANCE_MEM_MB; override it in lab.env.local).
#
# LAB_NODE=appliance2 installs the second appliance of an HA pair (LAB_HA=1, ha-failover.sh)
# instead of the first. LAB_SKIP_SMOKE=1 stops once the appliance is ready: no IDS ruleset wait
# and no smoke test (an HA node's addresses are not the smoke test's).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bundle=${1:?usage: fresh-install.sh <bundle.tar.gz> <install.conf>}
conf=${2:?usage: fresh-install.sh <bundle.tar.gz> <install.conf>}
# shellcheck disable=SC1091
source "$here/lab.env"
SSH_OPTS=${SSH_OPTS:-"-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"}
node=${LAB_NODE:-appliance}
ipvar=IP_MGMT_$node
ip=${!ipvar:?unknown LAB_NODE $node}
vm=${LAB_PREFIX}-$node
log() { printf '\e[1;34m[fresh]\e[0m %s\n' "$*"; }
# shellcheck disable=SC2086
on() { ssh $SSH_OPTS "gencore@$ip" "$@"; }
wait_ssh() {
  local i
  for i in $(seq 1 120); do on true 2>/dev/null && return 0; sleep 5; done
  echo "appliance did not come back on ssh" >&2; exit 1
}
# reboot_and_wait: reboot and wait until the appliance runs a new boot (its boot id changed).
reboot_and_wait() {
  local before now i
  before=$(on cat /proc/sys/kernel/random/boot_id)
  on "(sudo systemctl reboot >/dev/null 2>&1 &)" || true
  for i in $(seq 1 120); do
    sleep 5
    now=$(on cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)
    [ -n "$now" ] && [ "$now" != "$before" ] && return 0
  done
  echo "appliance did not reboot" >&2; exit 1
}

if virsh dominfo "$vm" >/dev/null 2>&1; then
  disk=$(virsh domblklist "$vm" | awk '/vda/{print $2}')
  virsh destroy "$vm" >/dev/null 2>&1 || true
  # An earlier backup is never overwritten (a failed run leaves an empty disk behind).
  if [ -e "$disk.before-fresh-install" ]; then
    log "an earlier backup $disk.before-fresh-install exists; keeping it"
  else
    log "keeping the current appliance disk as $disk.before-fresh-install"
    cp --sparse=always "$disk" "$disk.before-fresh-install"
  fi
  virsh undefine "$vm" >/dev/null
  rm -f "$disk"
fi
log "re-creating the appliance as plain Debian 13 (no lab kernel arguments, as on a customer's machine)"
LAB_PLAIN_APPLIANCE=1 "$here/lab.sh" up >/dev/null
wait_ssh
# The lab's cloud-init installs its test tools from Debian's mirrors and holds the package lock
# meanwhile: 10 minutes on a slow mirror (2026-12-07). Wait for it to finish, or fail saying so.
log "waiting for cloud-init's first-boot setup"
# Exit status 2 is "done with recoverable warnings".
if ! on "timeout 1800 cloud-init status --wait >/dev/null; rc=\$?; [ \$rc = 0 ] || [ \$rc = 2 ]"; then
  echo "cloud-init did not finish within 30 minutes: $(on 'cloud-init status --long' 2>&1 | tr '\n' ' ')" >&2
  exit 1
fi
# Debian's daily apt jobs start soon after the first boot; an installer older than 0.0.2 does not
# wait for them, so the test does.
for i in $(seq 1 120); do
  on "! pgrep -x 'apt|apt-get|dpkg' >/dev/null && ! pgrep -f '^/usr/bin/python3 /usr/bin/unattended-upgrade( |\$)' >/dev/null" && break
  sleep 5
done
on "! grep -q iommu /proc/cmdline" || { echo "the appliance has IOMMU kernel arguments before the installer" >&2; exit 1; }

log "copying the bundle and checking it (guide 3.2)"
name=$(basename "$bundle" .tar.gz)
# shellcheck disable=SC2086
# Into the home directory, as the guide does: Debian 13's /tmp is a tmpfs, emptied by the reboot
# the installer asks for, and the repair run after it needs the bundle.
scp -q $SSH_OPTS "$bundle" "$conf" "gencore@$ip:"
on "rm -rf $name && tar xzf $name.tar.gz && cd $name && sha256sum -c SHA256SUMS --quiet && cp ../$(basename "$conf") install.conf"
# LAB_INSTALLER_SED=<sed script>: an administrator's hand patch to the unpacked installer, after
# the checksum check, as the customer's site ran 0.0.2 (QA-04).
if [ -n "${LAB_INSTALLER_SED:-}" ]; then
  log "hand-patching the installer: $LAB_INSTALLER_SED"
  printf '%s\n' "$LAB_INSTALLER_SED" | on "cat > $name/hand-patch.sed && sed -i -f $name/hand-patch.sed $name/install.sh"
fi

# Installers up to 0.0.1 did not wait for Debian's automatic updates, which start shortly after
# the first boot, also while the installer runs, and hold the apt and dpkg locks. 0.0.2 and later
# wait themselves, and are left to do so. For an older installer, do what an administrator would:
# stop the timers for the install (they start again at the next boot), wait for a run already
# going, and let dpkg wait for its lock.
if ! on "grep -q 90gencore-lock-timeout $name/install.sh"; then
  log "installer without its own wait for Debian's automatic updates: pausing them"
  on "echo 'DPkg::Lock::Timeout \"600\";' | sudo tee /etc/apt/apt.conf.d/90lab-lock-timeout >/dev/null; sudo systemctl stop apt-daily.timer apt-daily-upgrade.timer"
  for _ in $(seq 120); do
    on "pgrep -x 'apt|apt-get|dpkg' || pgrep -f '^/usr/bin/python3 /usr/bin/unattended-upgrade( |$)'" >/dev/null 2>&1 || break
    sleep 5
  done
fi
log "running the installer (guide 3.4)"
# The full output is kept: a failing installer's last lines say why.
ilog=$(mktemp /tmp/fresh-installer.XXXXXX.log)
if ! on "cd $name && sudo ./install.sh install.conf" >"$ilog" 2>&1; then
  # Installers up to 0.0.2 could report a port VPP had: `vppctl | grep -q` under pipefail failed
  # when vppctl wrote into the pipe grep had closed (fixed 2026-12-23). Only that known race is
  # retried for older bundles; with a current bundle it no longer occurs, so it is logged.
  if grep -q "VPP has no port" "$ilog" && on "sudo vppctl show interface" | grep -q '^lan '; then
    log "known race of installers up to 0.0.2 (VPP port check under pipefail): running the installer again"
    on "cd $name && sudo ./install.sh install.conf" >>"$ilog" 2>&1 || { tail -30 "$ilog" | sed 's/^/    /'; exit 1; }
  # Installers up to 0.0.2 could find VPP's start refused: the package's own start, before the
  # hugepages, failed five times and used up systemd's start limit (fixed 2026-12-25). Running
  # the installer again gets past it, as on a site.
  elif grep -q "start of the service was attempted too often" "$ilog"; then
    log "known race of installers up to 0.0.2 (VPP start limit): running the installer again"
    on "cd $name && sudo ./install.sh install.conf" >>"$ilog" 2>&1 || { tail -30 "$ilog" | sed 's/^/    /'; exit 1; }
  else
    tail -30 "$ilog" | sed 's/^/    /'
    echo "the installer failed (full output: $ilog)" >&2
    exit 1
  fi
fi
grep -E '\[gencore\]' "$ilog" | sed 's/^/    /'
if on "test -e /run/reboot-required || { grep -qE 'intel_iommu=on|amd_iommu=on' /etc/default/grub && ! grep -q iommu /proc/cmdline; }"; then
  log "the installer asked for a reboot; rebooting"
  reboot_and_wait
fi

# Customers run the installer again after the reboot it asks for (to repair, or because it
# stopped for the reboot). It must work with the reboot's settings active: isolated CPUs hide
# the data plane's cores from the shell (0.0.2 counted 2 of 4 CPUs and refused to run).
# LAB_REPAIR_RUN=0 skips it for a release from before the check (0.0.2 and older, whose repair
# run is the known defect fixed in 0.0.3).
if [ "${LAB_REPAIR_RUN:-1}" = 1 ]; then
  log "running the installer again after the reboot (repair run)"
  on "cd $name && sudo ./install.sh install.conf" >>"$ilog.rerun" 2>&1 || {
    tail -30 "$ilog.rerun" | sed 's/^/    /'
    echo "the installer failed when run again after the reboot (full output: $ilog.rerun)" >&2
    exit 1
  }
fi

log "waiting for the appliance to be ready"
for i in $(seq 1 90); do
  on "curl -s http://127.0.0.1:9090/readyz" 2>/dev/null | grep -q '"status":"ready"' && break
  sleep 5
done
on "curl -s http://127.0.0.1:9090/readyz" | sed 's/^/    /'; echo
on "curl -sk -o /dev/null -w '    web UI: HTTP %{http_code}\n' https://127.0.0.1/"
[ "${LAB_SKIP_SMOKE:-0}" = 1 ] && { log "ready (LAB_SKIP_SMOKE: no ruleset wait, no smoke test)"; exit 0; }

# The first ET Open download runs after the reboot (a minute or more); the IDS check needs it.
log "waiting for the IDS ruleset (first ET Open download)"
for i in $(seq 1 120); do
  on "sudo journalctl -u gencore-agent -b --no-pager | grep -q 'ruleset installed.*feeds=[1-9]'" 2>/dev/null && break
  sleep 5
done

log "smoke test"
# Exit status 2: installed, but the smoke test failed (upgrade-test.sh tells the two apart).
"$here/smoke-test.sh" "$conf" || exit 2
