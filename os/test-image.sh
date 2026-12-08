#!/usr/bin/env bash
# Boot test of a GencoreOS development image (OS-01, ADR-0062) in QEMU with UEFI: the image is
# copied onto an 8 GB disk, booted twice; the dev profile's self-test prints the layout on the
# serial console and powers off. The second boot must keep /etc and /var (same machine-id,
# boot count 2).
#
#   os/test-image.sh [--product] <gencoreos.raw> [work dir]
#
# --product: an image with a release bundle (build-image.sh --bundle): a VM with 4 CPUs, 5 GB
# and three NICs; first boot (ADR-0063) must give the second and third NIC to VPP as WAN and LAN,
# make the agent ready and leave the admin password to the web UI's setup.
# Runs QEMU from the build container (gencore-os-build), with KVM when /dev/kvm exists.
set -euo pipefail
product=0; [ "${1:-}" = --product ] && { product=1; shift; }
vm="-m 2048 -smp 2 -nic user,model=virtio-net-pci"
if [ $product = 1 ]; then
  # As the lab's appliance VM (tools/lab/domains/appliance.xml.tmpl): an Intel vIOMMU, and NICs
  # on PCIe root ports that translate their DMA through it (iommu_platform, ats), or DPDK's
  # virtio driver hangs.
  vm="-m 5120 -smp 4 -machine kernel-irqchip=split -device intel-iommu,intremap=on,caching-mode=on,aw-bits=48"
  for i in 1 2 3; do
    vm="$vm -device pcie-root-port,id=rp$i,chassis=$i -netdev user,id=n$i -device virtio-net-pci,netdev=n$i,bus=rp$i,iommu_platform=on,ats=on"
  done
fi
img=$(realpath "${1:?usage: test-image.sh <gencoreos.raw> [work dir]}")
work=$(realpath "${2:-$(dirname "$img")/test}")
mkdir -p "$work"
cp --sparse=always "$img" "$work/disk.raw"
truncate -s 8G "$work/disk.raw"
cp /dev/null "$work/vars.fd" 2>/dev/null || true
kvm=(); [ -e /dev/kvm ] && kvm=(--device /dev/kvm)
boot() {
  docker run --rm "${kvm[@]}" -v "$work:/w" --entrypoint sh gencore-os-build -c '
    [ -s /w/vars.fd ] || cp /usr/share/OVMF/OVMF_VARS_4M.fd /w/vars.fd
    timeout 1200 qemu-system-x86_64 -machine q35 '"${kvm:+-enable-kvm -cpu host}"' '"$vm"' -nographic -no-reboot \
      -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
      -drive if=pflash,format=raw,file=/w/vars.fd \
      -drive file=/w/disk.raw,format=raw,if=virtio' 2>&1 | tr -d '\r' >"$work/boot$1.log" || true
  grep '^SELFTEST' "$work/boot$1.log" || { echo "boot $1: no self-test output; console log $work/boot$1.log" >&2; tail -30 "$work/boot$1.log" >&2; exit 1; }
}
fails=0
check() { if grep -q -- "$2" "$work/boot$1.log"; then echo "  ok   $3"; else echo "  FAIL $3"; fails=$((fails + 1)); fi; }
echo "== boot 1"; boot 1
check 1 "SELFTEST ok /usr read-only" "root read-only"
check 1 "SELFTEST ok /etc writable" "/etc writable (overlay)"
check 1 "SELFTEST ok /var writable" "/var writable"
check 1 "SELFTEST verity.*verified" "root verified by dm-verity"
check 1 "SELFTEST mount /var .*gencore-var ext4\\|SELFTEST mount /var .*vda4 ext4" "/var on the data partition"
check 1 "SELFTEST mount /etc overlay" "/etc is an overlay"
check 1 "gencore-var" "data partition created by repart"
if [ $product = 1 ]; then
  check 1 "SELFTEST firstboot active done=yes" "first boot completed"
  check 1 "SELFTEST units vpp=active agent=active" "VPP and the agent running"
  check 1 "SELFTEST vpp port wan up" "WAN port in VPP"
  check 1 "SELFTEST vpp port lan up" "LAN port in VPP"
  check 1 'SELFTEST readyz .*"status":"ready"' "agent ready"
  check 1 'SELFTEST setup .*"required": *true' "admin password left to the setup page"
  check 1 "SELFTEST cmdline file: .*isolcpus=" "isolation arguments recorded on the boot partition"
  check 1 "SELFTEST cmdline .*intel_iommu=on iommu=pt" "IOMMU on from the image's command line"
fi
id1=$(sed -n 's/^SELFTEST machine-id //p' "$work/boot1.log")
echo "== boot 2"; boot 2
check 2 "SELFTEST boot .* count 2" "state kept across a reboot"
id2=$(sed -n 's/^SELFTEST machine-id //p' "$work/boot2.log")
if [ -n "$id1" ] && [ "$id1" = "$id2" ]; then echo "  ok   machine-id kept ($id1)"; else echo "  FAIL machine-id $id1 -> $id2"; fails=$((fails + 1)); fi
check 2 "SELFTEST failed units: *$" "no failed units"
if [ $product = 1 ]; then
  check 2 "SELFTEST firstboot inactive done=yes" "first boot not run again"
  check 2 'SELFTEST readyz .*"status":"ready"' "agent ready after a reboot"
fi
[ "$fails" = 0 ] && echo "image test passed" || { echo "image test: $fails failure(s)"; exit 1; }
