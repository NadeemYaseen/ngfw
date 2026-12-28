#!/usr/bin/env bash
# Boot tests of a GencoreOS image (OS-01, OS-03; ADR-0062, ADR-0081) in QEMU with UEFI. The disk
# image is copied onto a 16 GB disk; the dev profile's self-test prints the layout on the serial
# console and powers off.
#
#   os/test-image.sh [--vmware] [--product] <gencoreos-ab.raw> [work dir]
#   os/test-image.sh --ab <gencoreos-ab.raw> <bundle.raucb> [work dir]
#
# Default: boots twice; the second boot must keep /etc and /var (same machine-id, boot count 2).
# --product: an image with a release bundle (build-image.sh --bundle, with --profile dev for the
# self-test): a VM with 4 CPUs, 5 GB and three NICs; first boot (ADR-0063) must give the second
# and third NIC to VPP as WAN and LAN, make the agent ready, leave the admin password to the web
# UI's setup, and restart once with the machine's kernel arguments; the agent marks the slot good.
# --ab: updates and rollbacks (ADR-0081): install the bundle into slot B and boot it; leave B
# unmarked and run the boot deadline, which must return to A; install again and break B, which
# GRUB must give up after three attempts.
# --iso: install from the installer ISO (os/make-iso.sh with --answers, unattended, with
# INSTALL_DONE=poweroff, a static MGMT_ADDRESS=10.0.2.15/24 and CLICKHOUSE=local) onto an empty
# 16 GB disk of the --product VM (8 GB of memory), then run the --product boots from that disk:
# test-image.sh --iso <gencoreos-<version>.iso> [work dir]
# --vmware: the OVA's hardware (paravirtual SCSI disk, VMXNET3 NICs) instead of virtio.
# --cloud: the --product boots as an EC2 instance (ADR-0172): DMI vendor "Amazon EC2", no
# IOMMU (data ports on AF_XDP), and a fake IMDSv2 (os/fake-imds.py) on 169.254.169.254 through
# the management NIC. First boot must take the ports by MAC and the WAN and LAN addresses from
# the metadata, the user data's IPS_MODE, and the instance ID as the admin password.
# Runs QEMU from the build container (gencore-os-build), with KVM when /dev/kvm exists.
set -euo pipefail
mode=dev
vmware=0
cloud=0
case "${1:-}" in --vmware) vmware=1; shift ;; esac
case "${1:-}" in --product) mode=product; shift ;; --ab) mode=ab; shift ;; --iso) mode=iso; shift ;;
  --cloud) mode=product; cloud=1; shift ;; esac
vm="-m 2048 -smp 2 -nic user,model=virtio-net-pci"
disk="-drive file=/w/disk.raw,format=raw,if=virtio"
nic() { echo "-device pcie-root-port,id=rp$1,chassis=$1 -netdev user,id=n$1 -device virtio-net-pci,netdev=n$1,bus=rp$1,iommu_platform=on,ats=on"; }
if [ $vmware = 1 ]; then
  # --vmware: the OVA's virtual hardware (os/export-image.sh): VMware's paravirtual SCSI
  # controller and VMXNET3 NICs, which QEMU emulates.
  disk="-device pvscsi,id=pvscsi0 -drive file=/w/disk.raw,format=raw,if=none,id=d0 -device scsi-hd,drive=d0,bus=pvscsi0.0"
  nic() { echo "-device pcie-root-port,id=rp$1,chassis=$1 -netdev user,id=n$1 -device vmxnet3,netdev=n$1,bus=rp$1"; }
  [ $mode = dev ] && vm="-m 2048 -smp 2 $(nic 1)"
fi
if [ $mode = product ] || [ $mode = iso ]; then
  # As the lab's appliance VM (tools/lab/domains/appliance.xml.tmpl): an Intel vIOMMU, and NICs
  # on PCIe root ports that translate their DMA through it (iommu_platform, ats), or DPDK's
  # virtio driver hangs.
  vm="-m 5120 -smp 4 -machine kernel-irqchip=split -device intel-iommu,intremap=on,caching-mode=on,aw-bits=48"
  for i in 1 2 3; do vm="$vm $(nic $i)"; done
  # --iso: room for the ClickHouse the test's answers ask for (ADR-0087).
  [ $mode = iso ] && vm=${vm/-m 5120/-m 8192}
fi
imds=
if [ $cloud = 1 ]; then
  # EC2-like: no virtual IOMMU; the NICs' MACs and subnets as os/fake-imds.py has them. The
  # management network is 169.254.169.0/24, so QEMU can forward the metadata address.
  vm="-m 5120 -smp 4 -smbios type=1,manufacturer=Amazon\\ EC2,product=c6i.xlarge"
  vm="$vm -netdev user,id=n1,net=169.254.169.0/24,host=169.254.169.2,dns=169.254.169.3,dhcpstart=169.254.169.15,guestfwd=tcp:169.254.169.254:80-cmd:/w/imds.sh"
  vm="$vm -netdev user,id=n2,net=10.0.1.0/24,host=10.0.1.1 -netdev user,id=n3,net=10.0.2.0/24,host=10.0.2.2"
  for i in 1 2 3; do vm="$vm -device virtio-net-pci,netdev=n$i,mac=52:54:00:c1:00:0$((i - 1))"; done
  # QEMU runs the service once per guest connection on its stdin/stdout (a single forwarded
  # TCP connection would carry one request only).
  imds="printf '#!/bin/sh\nexec python3 /w/fake-imds.py --stdio 2>>/w/imds.log\n' >/w/imds.sh && chmod +x /w/imds.sh"
fi
img=$(realpath "${1:?usage: test-image.sh [--product|--ab] <gencoreos-ab.raw> [bundle] [work dir]}")
bundle=
if [ $mode = ab ]; then bundle=$(realpath "${2:?--ab needs the bundle}"); shift; fi
work=$(realpath "${2:-$(dirname "$img")/test}")
mkdir -p "$work"
rm -f "$work"/boot*.log "$work/imds.log"
[ $cloud = 1 ] && cp "$(dirname "$0")/fake-imds.py" "$work/"
if [ $mode = iso ]; then
  # An empty disk; the ISO is the CD.
  rm -f "$work/disk.raw"
  cp "$img" "$work/install.iso"
else
  cp --sparse=always "$img" "$work/disk.raw"
fi
truncate -s 16G "$work/disk.raw"
rm -f "$work/vars.fd"
kvm=(); [ -e /dev/kvm ] && kvm=(--device /dev/kvm)
extra=
if [ $mode = ab ]; then
  # The test disk: the bundle and the plan for each boot.
  size=$(( $(stat -c %s "$bundle") / 1048576 + 64 ))
  cp "$bundle" "$work/bundle.raucb"
  docker run --rm -v "$work:/w" --entrypoint sh gencore-os-build -c "
    rm -f /w/test.img && mkfs.vfat -C -n GCTEST /w/test.img $((size * 1024)) >/dev/null && mcopy -i /w/test.img /w/bundle.raucb ::/bundle.raucb"
  extra="-drive file=/w/test.img,format=raw,if=virtio"
fi
plan() { printf '%s\n' "$*" >"$work/plan" && docker run --rm -v "$work:/w" --entrypoint mcopy gencore-os-build -o -i /w/test.img /w/plan ::/plan; }

# One power-on: QEMU exits when the machine powers off or restarts (-no-reboot).
power_on() {
  docker run --rm "${kvm[@]}" -v "$work:/w" --entrypoint sh gencore-os-build -c '
    [ -s /w/vars.fd ] || cp /usr/share/OVMF/OVMF_VARS_4M.fd /w/vars.fd
    '"$imds"'
    timeout 1200 qemu-system-x86_64 -machine q35 '"${kvm:+-enable-kvm -cpu host}"' '"$vm"' -nographic -no-reboot \
      -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
      -drive if=pflash,format=raw,file=/w/vars.fd \
      '"$disk $extra"'' 2>&1 | tr -d '\r' >"$work/$1.log" || true
}
# A boot that reaches the self-test, after at most <restarts> restarts on the way (first boot's
# restart for the kernel arguments, failed boots of a broken slot).
boot() { # <name> [restarts]
  local i
  for i in $(seq 0 "${2:-0}"); do
    power_on "$1.$i"
    if grep -q '^SELFTEST done' "$work/$1.$i.log"; then
      cp "$work/$1.$i.log" "$work/$1.log"
      echo "  ($1: self-test on power-on $((i + 1)))"
      return 0
    fi
  done
  echo "$1: no self-test output; console log $work/$1.$i.log" >&2
  tail -30 "$work/$1.$i.log" >&2
  exit 1
}
fails=0
check() { if grep -q -- "$2" "$work/$1.log"; then echo "  ok   $3"; else echo "  FAIL $3"; fails=$((fails + 1)); fi; }

if [ $mode = ab ]; then
  echo "== slot A: install the bundle into slot B"
  plan install
  boot ab1
  check ab1 "SELFTEST slot booted=A" "booted from slot A"
  check ab1 "SELFTEST verity data .*gc-root-A\|SELFTEST verity data /dev/[sv]da3" "root from gc-root-A, verified"
  check ab1 "SELFTEST boot-good by selftest yes" "slot A marked good"
  check ab1 "SELFTEST install ok" "bundle installed"
  check ab1 "SELFTEST grubenv .*ORDER=B A" "slot B first in the boot order"
  check ab1 "SELFTEST grubenv .*B_OK=1" "slot B marked bootable"
  echo "== slot B: not marked good; the boot deadline must return to A"
  plan nogood deadline
  power_on ab2
  cp "$work/ab2.log" "$work/ab2.full.log"
  check ab2 "SELFTEST slot booted=B" "booted from slot B"
  check ab2 "SELFTEST verity data .*gc-root-B\|SELFTEST verity data /dev/[sv]da6" "root from gc-root-B, verified"
  check ab2 "SELFTEST slot version" "slot B's version reported"
  check ab2 "marking it bad and restarting into slot A" "deadline marked B bad"
  echo "== back on slot A; install again, then break slot B"
  plan install break-other
  boot ab3
  check ab3 "SELFTEST slot booted=A" "rolled back to slot A"
  check ab3 "SELFTEST install ok" "bundle installed again"
  check ab3 "SELFTEST broke slot B" "slot B's root overwritten"
  echo "== broken slot B: three attempts, then slot A"
  plan
  boot ab4 4
  check ab4 "SELFTEST slot booted=A" "back on slot A by itself"
  check ab4 "SELFTEST grubenv .*B_TRY=3" "three attempts counted for slot B"
  n=$(cat "$work"/ab4.*.log | grep -c "GencoreOS: the system could not start" || true)
  [ "$n" -ge 3 ] && echo "  ok   slot B failed $n times, each restarted by the initrd" || { echo "  FAIL slot B failed $n times (want 3)"; fails=$((fails + 1)); }
  check ab4 "SELFTEST failed units: *$" "no failed units"
  [ "$fails" = 0 ] && echo "A/B test passed" || { echo "A/B test: $fails failure(s)"; exit 1; }
  exit 0
fi

if [ $mode = iso ]; then
  echo "== install from the ISO (unattended)"
  extra="-drive file=/w/install.iso,media=cdrom,readonly=on"
  power_on install
  extra=
  if grep -q '^INSTALLER done' "$work/install.log"; then
    echo "  ok   installed ($(grep -o 'written and verified in [0-9a-z]*' "$work/install.log"))"
  else
    echo "install: no INSTALLER done; console log $work/install.log" >&2
    tail -30 "$work/install.log" >&2
    exit 1
  fi
  check install "Unattended installation" "answers from gencore/auto.conf"
  check install "answers written for first boot" "answers left on the new ESP"
  mode=product
  iso=1
fi
echo "== boot 1"
if [ $mode = product ]; then boot boot1 1; else boot boot1; fi
check boot1 "SELFTEST ok /usr read-only" "root read-only"
check boot1 "SELFTEST ok /etc writable" "/etc writable (overlay)"
check boot1 "SELFTEST ok /var writable" "/var writable"
check boot1 "SELFTEST verity.*verified" "root verified by dm-verity"
check boot1 "SELFTEST slot booted=A" "booted from slot A through GRUB"
check boot1 "SELFTEST mount /var .*gencore-var ext4\\|SELFTEST mount /var .*[sv]da8 ext4" "/var on the data partition"
check boot1 "SELFTEST mount /etc overlay" "/etc is an overlay"
check boot1 "gencore-var" "data partition created by repart"
if [ $mode = product ]; then
  check boot1 "SELFTEST firstboot .* done=yes" "first boot completed"
  check boot1 "SELFTEST units vpp=active agent=active" "VPP and the agent running"
  check boot1 "SELFTEST vpp port wan up" "WAN port in VPP"
  check boot1 "SELFTEST vpp port lan up" "LAN port in VPP"
  check boot1 'SELFTEST readyz .*"status":"ready"' "agent ready"
  if [ $cloud = 1 ]; then
    check boot1 "SELFTEST cloud fb answers=cloud" "answers from the EC2 metadata"
    check boot1 "SELFTEST cloud conf WAN_ADDRESS='\?10.0.1.10/24'\?" "WAN address from the metadata"
    check boot1 "SELFTEST cloud conf WAN_GATEWAY='\?10.0.1.1'\?" "WAN gateway: the subnet's router"
    check boot1 "SELFTEST cloud conf LAN_ADDRESS='\?10.0.2.10/24'\?" "LAN address from the metadata"
    check boot1 "SELFTEST cloud conf HOSTNAME_FW='\?ip-10-0-1-10'\?" "host name from the metadata"
    check boot1 "SELFTEST cloud conf NTP_SERVERS='\?169.254.169.123'\?" "Amazon Time Sync"
    check boot1 "SELFTEST cloud conf IPS_MODE='\?off'\?" "user data's answer"
    check boot1 "SELFTEST cloud vpp addr 10.0.2.10/24" "LAN address in VPP"
    check boot1 "SELFTEST cloud vpp addr 10.0.1.10/24" "WAN address in VPP"
    check boot1 "SELFTEST cloud port wan af_xdp " "WAN port on AF_XDP (no IOMMU)"
    check boot1 "SELFTEST cloud port lan af_xdp " "LAN port on AF_XDP"
    check boot1 'SELFTEST setup .*"required": *false' "admin password set (no open setup page)"
    check boot1 "SELFTEST cloud login with the instance ID i-0gencoretest0001: 200" "login with the instance ID"
  else
    check boot1 'SELFTEST setup .*"required": *true' "admin password left to the setup page"
  fi
  check boot1 "SELFTEST cmdline file: .*isolcpus=" "isolation arguments recorded on the ESP"
  check boot1 "SELFTEST cmdline .*isolcpus=" "isolation arguments applied by GRUB"
  check boot1 "SELFTEST cmdline .*intel_iommu=on iommu=pt" "IOMMU on from the slot's command line"
  check boot1 "SELFTEST boot-good by agent yes" "agent marked the slot good"
fi
if [ "${iso:-0}" = 1 ]; then
  check boot1 "SELFTEST mgmt static 10.0.2.15/24" "static management address from the installer"
  check boot1 "SELFTEST addr .* 10.0.2.15/24" "management port configured with it"
  # The test ISO's answers set CLICKHOUSE=local (os/make-iso.sh --answers).
  check boot1 "SELFTEST clickhouse enabled active tables=[1-9]" "ClickHouse from the image, with the Gencore schema"
  check boot1 "SELFTEST clickhouse owner clickhouse" "ClickHouse's data directory on /var"
fi
id1=$(sed -n 's/^SELFTEST machine-id //p' "$work/boot1.log")
echo "== boot 2"; boot boot2
check boot2 "SELFTEST boot .* count [23]" "state kept across a reboot"
id2=$(sed -n 's/^SELFTEST machine-id //p' "$work/boot2.log")
if [ -n "$id1" ] && [ "$id1" = "$id2" ]; then echo "  ok   machine-id kept ($id1)"; else echo "  FAIL machine-id $id1 -> $id2"; fails=$((fails + 1)); fi
check boot2 "SELFTEST failed units: *$" "no failed units"
check boot2 "SELFTEST grubenv .*A_TRY=0" "slot A's attempts reset by mark-good"
if [ $mode = product ]; then
  check boot2 "SELFTEST firstboot inactive done=yes" "first boot not run again"
  check boot2 'SELFTEST readyz .*"status":"ready"' "agent ready after a reboot"
  check boot2 'SELFTEST issue file: *Gencore web UI: https://\\4{' "web UI address on the login prompt after a reboot"
fi
[ "$fails" = 0 ] && echo "image test passed" || { echo "image test: $fails failure(s)"; exit 1; }
