#!/usr/bin/env bash
# Fresh-install test of a customer bundle on the lab (delivery check): the appliance VM is
# re-created from the Debian 13 cloud image as plain Debian (LAB_PLAIN_APPLIANCE: without the
# IOMMU and hugepage kernel arguments the lab otherwise adds), and the bundle is installed as the
# guide describes (section 3), including the reboot the installer asks for. Then the smoke test
# runs.
#
#   tools/lab/fresh-install.sh <bundle.tar.gz> <install.conf>
#
# Run on the lab host from tools/lab. The current appliance disk is kept as
# <disk>.before-fresh-install, to restore the previous appliance: stop the VM and move it back.
# The appliance's memory comes from lab.env (APPLIANCE_MEM_MB; override it in lab.env.local).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bundle=${1:?usage: fresh-install.sh <bundle.tar.gz> <install.conf>}
conf=${2:?usage: fresh-install.sh <bundle.tar.gz> <install.conf>}
# shellcheck disable=SC1091
source "$here/lab.env"
SSH_OPTS=${SSH_OPTS:-"-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"}
ip=$IP_MGMT_appliance
vm=gencore-appliance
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
for i in $(seq 1 150); do on 'cloud-init status 2>/dev/null | grep -q done' 2>/dev/null && break; sleep 2; done
on "! grep -q iommu /proc/cmdline" || { echo "the appliance has IOMMU kernel arguments before the installer" >&2; exit 1; }

log "copying the bundle and checking it (guide 3.2)"
name=$(basename "$bundle" .tar.gz)
# shellcheck disable=SC2086
scp -q $SSH_OPTS "$bundle" "$conf" "gencore@$ip:/tmp/"
on "cd /tmp && tar xzf $name.tar.gz && cd $name && sha256sum -c SHA256SUMS --quiet && cp /tmp/$(basename "$conf") install.conf"

log "running the installer (guide 3.4)"
on "cd /tmp/$name && sudo ./install.sh install.conf" 2>&1 | grep -E '\[gencore\]' | sed 's/^/    /'
if on "grep -qE 'intel_iommu=on|amd_iommu=on' /etc/default/grub && ! grep -q iommu /proc/cmdline"; then
  log "the installer asked for a reboot; rebooting"
  reboot_and_wait
fi

log "waiting for the appliance to be ready"
for i in $(seq 1 90); do
  on "curl -s http://127.0.0.1:9090/readyz" 2>/dev/null | grep -q '"status":"ready"' && break
  sleep 5
done
on "curl -s http://127.0.0.1:9090/readyz" | sed 's/^/    /'; echo
on "curl -sk -o /dev/null -w '    web UI: HTTP %{http_code}\n' https://127.0.0.1/"

# The first ET Open download runs after the reboot (about a minute); the IDS check needs it.
log "waiting for the IDS ruleset (first ET Open download)"
for i in $(seq 1 60); do
  on "sudo journalctl -u gencore-agent -b --no-pager | grep -q 'ruleset installed.*feeds=[1-9]'" 2>/dev/null && break
  sleep 5
done

log "smoke test"
"$here/smoke-test.sh"
