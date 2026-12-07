#!/usr/bin/env bash
# Boot test of a GencoreOS development image (OS-01, ADR-0062) in QEMU with UEFI: the image is
# copied onto an 8 GB disk, booted twice; the dev profile's self-test prints the layout on the
# serial console and powers off. The second boot must keep /etc and /var (same machine-id,
# boot count 2).
#
#   os/test-image.sh <gencoreos.raw> [work dir]
# Runs QEMU from the build container (gencore-os-build), with KVM when /dev/kvm exists.
set -euo pipefail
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
    timeout 600 qemu-system-x86_64 -machine q35 '"${kvm:+-enable-kvm -cpu host}"' -m 2048 -smp 2 -nographic -no-reboot \
      -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
      -drive if=pflash,format=raw,file=/w/vars.fd \
      -drive file=/w/disk.raw,format=raw,if=virtio -nic user,model=virtio-net-pci' 2>&1 | tr -d '\r' >"$work/boot$1.log" || true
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
id1=$(sed -n 's/^SELFTEST machine-id //p' "$work/boot1.log")
echo "== boot 2"; boot 2
check 2 "SELFTEST boot .* count 2" "state kept across a reboot"
id2=$(sed -n 's/^SELFTEST machine-id //p' "$work/boot2.log")
if [ -n "$id1" ] && [ "$id1" = "$id2" ]; then echo "  ok   machine-id kept ($id1)"; else echo "  FAIL machine-id $id1 -> $id2"; fails=$((fails + 1)); fi
check 2 "SELFTEST failed units: *$" "no failed units"
[ "$fails" = 0 ] && echo "image test passed" || { echo "image test: $fails failure(s)"; exit 1; }
