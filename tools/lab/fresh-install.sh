#!/usr/bin/env bash
# Fresh-install test of a customer bundle on the lab (delivery check): the appliance VM is
# re-created from the Debian 13 cloud image, its kernel command line is returned to Debian's
# default (the lab's cloud-init adds IOMMU and hugepage arguments a customer's machine does not
# have), and the bundle is installed as the guide describes (section 3), including the reboot
# the installer asks for. Then the smoke test runs.
#
#   tools/lab/fresh-install.sh <bundle.tar.gz> <install.conf>
#
# Run on the lab host from tools/lab. The current appliance disk is kept as
# <disk>.before-fresh-install, to restore the previous appliance: stop the VM and move it back.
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

disk=$(virsh domblklist "$vm" | awk '/vda/{print $2}')
log "keeping the current appliance disk as $disk.before-fresh-install"
virsh destroy "$vm" >/dev/null 2>&1 || true
cp --sparse=always "$disk" "$disk.before-fresh-install"
virsh undefine "$vm" >/dev/null
rm -f "$disk"
log "re-creating the appliance from the Debian 13 cloud image"
"$here/lab.sh" up >/dev/null
wait_ssh

log "returning the kernel command line to Debian's default, as on a customer's machine"
on "sudo sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT=.*/GRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"/' /etc/default/grub && sudo update-grub >/dev/null 2>&1 && sudo rm -f /etc/sysctl.d/*hugepages* && (sudo reboot >/dev/null 2>&1 &)" || true
sleep 15; wait_ssh
on "! grep -q iommu /proc/cmdline" || { echo "kernel arguments still set" >&2; exit 1; }

log "copying the bundle and checking it (guide 3.2)"
name=$(basename "$bundle" .tar.gz)
# shellcheck disable=SC2086
scp -q $SSH_OPTS "$bundle" "$conf" "gencore@$ip:/tmp/"
on "cd /tmp && tar xzf $name.tar.gz && cd $name && sha256sum -c SHA256SUMS --quiet && cp /tmp/$(basename "$conf") install.conf"

log "running the installer (guide 3.4)"
on "cd /tmp/$name && sudo ./install.sh install.conf" 2>&1 | grep -E '\[gencore\]' | sed 's/^/    /'
if on "grep -qE 'intel_iommu=on|amd_iommu=on' /etc/default/grub && ! grep -q iommu /proc/cmdline"; then
  log "the installer asked for a reboot; rebooting"
  on "(sudo reboot >/dev/null 2>&1 &)" || true
  sleep 15; wait_ssh
fi

log "waiting for the appliance to be ready"
for i in $(seq 1 90); do
  on "curl -s http://127.0.0.1:9090/readyz" 2>/dev/null | grep -q '"status":"ready"' && break
  sleep 5
done
on "curl -s http://127.0.0.1:9090/readyz" | sed 's/^/    /'; echo
on "curl -sk -o /dev/null -w '    web UI: HTTP %{http_code}\n' https://127.0.0.1/"

log "smoke test"
"$here/smoke-test.sh"
