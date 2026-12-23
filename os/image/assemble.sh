#!/usr/bin/env bash
# Assemble the GencoreOS A/B disk image and its RAUC update bundle (ADR-0081) from slot A's parts
# that mkosi split out. Runs in the build container (os/Dockerfile.build), from os/build-image.sh.
#
#   assemble.sh <out dir> <version> <signing cert> <signing key>
#
# In <out dir>: gencoreos.vmlinuz, gencoreos.initrd, gencoreos.root.raw, gencoreos.root-verity.raw
# and mkosi's disk gencoreos.raw (for the root hash). Writes:
#   gencoreos-ab.raw            the disk: ESP, slot A, empty slot B (data partition on first boot)
#   gencoreos-<version>.raucb   the update bundle: slot A's three partitions, signed
#                               (.unsigned.raucb with BUNDLE_SUFFIX: to be re-signed offline)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: assemble.sh <out dir> <version> <cert> <key>}
version=${2:?version}
cert=${3:?signing certificate}
key=${4:?signing key}
# BUNDLE_SUFFIX=.unsigned: signed with the development key only, to be re-signed offline.
raucb=$out/gencoreos-$version${BUNDLE_SUFFIX:-}.raucb
work=$out/assemble
rm -rf "$work"
mkdir -p "$work"

# Sizes of ADR-0081 §1. The boot and ESP images are made at their partition's size.
esp_mb=256
boot_mb=512
root_size=4G
verity_size=128M
# The boot-slot partition type (ADR-0081 §1).
boot_type=2bb5d4a5-7c2a-4c2b-9a0c-6f1b9d0e8a61
# Kernel arguments of every slot. The slot's root and its hash, rauc.slot= and the machine's own
# arguments (gc_device_args, from first boot) are added in slot.cfg.
# - console: the serial line for tests and headless servers; tty0 last, so it is /dev/console.
# - intel_iommu, iommu=pt: the data plane's ports need the IOMMU (vfio-pci); Debian's kernel
#   leaves the Intel one off.
# - panic=10: a kernel panic restarts, so GRUB's attempt count can move to the other slot.
base_args="console=ttyS0,115200 console=tty0 intel_iommu=on iommu=pt panic=10"

for f in gencoreos.vmlinuz gencoreos.initrd gencoreos.root.raw gencoreos.root-verity.raw gencoreos.raw; do
  [ -s "$out/$f" ] || { echo "assemble: $out/$f missing (mkosi with SplitArtifacts=kernel,initrd,partitions)" >&2; exit 1; }
done

# The root hash: systemd-repart gives the root partition the first 128 bits as its UUID and the
# verity partition the last 128 (Discoverable Partitions Specification).
uuid_of() { # <gpt type>
  sfdisk -d "$out/gencoreos.raw" | grep -i "type=$1" | sed -n 's/.*uuid=\([0-9A-Fa-f-]*\).*/\1/p' | tr -d '-' | tr 'A-F' 'a-f'
}
roothash=$(uuid_of 4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709)$(uuid_of 2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5)
[[ "$roothash" =~ ^[0-9a-f]{64}$ ]] || { echo "assemble: no root hash from the partition UUIDs ($roothash)" >&2; exit 1; }
veritysetup verify "$out/gencoreos.root.raw" "$out/gencoreos.root-verity.raw" "$roothash"
# The hash tree's superblock records the data size, so the root may sit in a larger partition.
veritysetup dump "$out/gencoreos.root-verity.raw" | grep -q '^Data blocks:' ||
  { echo "assemble: the verity partition has no superblock" >&2; exit 1; }
echo "root hash $roothash"

# The slot's boot partition: kernel, initrd and the GRUB fragment that boots them.
cat >"$work/slot.cfg" <<EOF
# GencoreOS $version: boots the slot this partition belongs to (ADR-0081 §2, §3). grub.cfg on the
# ESP sets gc_slot (A or B), gc_bootdev (this partition) and gc_device_args (the machine's own).
echo "GencoreOS $version, slot \$gc_slot"
linux \$gc_bootdev/vmlinuz root=/dev/mapper/root ro roothash=$roothash systemd.verity_root_data=PARTLABEL=gc-root-\$gc_slot systemd.verity_root_hash=PARTLABEL=gc-verity-\$gc_slot rauc.slot=\$gc_slot $base_args \$gc_device_args
initrd \$gc_bootdev/initrd
EOF
printf '%s\n' "$version" >"$work/version"
mkfs.vfat -C -n GCBOOT "$work/boot.img" $((boot_mb * 1024)) >/dev/null
mcopy -i "$work/boot.img" "$out/gencoreos.vmlinuz" ::/vmlinuz
mcopy -i "$work/boot.img" "$out/gencoreos.initrd" ::/initrd
mcopy -i "$work/boot.img" "$work/slot.cfg" ::/slot.cfg
mcopy -i "$work/boot.img" "$work/version" ::/version

# The ESP: GRUB with its modules built in, the slot selector and its environment.
grub-mkimage -O x86_64-efi -p /EFI/gencore -o "$work/BOOTX64.EFI" \
  part_gpt fat normal configfile linux echo test regexp loadenv sleep reboot halt serial \
  terminal efi_gop all_video cat ls true minicmd
grub-editenv "$work/grubenv" create
grub-editenv "$work/grubenv" set "ORDER=A B" A_OK=1 A_TRY=0 B_OK=0 B_TRY=0
mkfs.vfat -C -F 32 -n GCESP "$work/esp.img" $((esp_mb * 1024)) >/dev/null
mmd -i "$work/esp.img" ::/EFI ::/EFI/BOOT ::/EFI/gencore ::/gencore
mcopy -i "$work/esp.img" "$work/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$work/esp.img" "$here/grub.cfg" ::/EFI/gencore/grub.cfg
mcopy -i "$work/esp.img" "$work/grubenv" ::/EFI/gencore/grubenv

# The disk: partition numbers are fixed (grub.cfg boots gpt2 and gpt5).
defs=$work/repart.d
mkdir -p "$defs"
part() { # <file> <type> <label> <size> [image]
  {
    printf '[Partition]\nType=%s\nLabel=%s\nSizeMinBytes=%s\nSizeMaxBytes=%s\n' "$2" "$3" "$4" "$4"
    if [ -n "${5:-}" ]; then printf 'CopyBlocks=%s\n' "$5"; fi
  } >"$defs/$1.conf"
}
part 10-esp esp gc-esp ${esp_mb}M "$work/esp.img"
part 20-boot-a $boot_type gc-boot-A ${boot_mb}M "$work/boot.img"
part 21-root-a root gc-root-A $root_size "$out/gencoreos.root.raw"
part 22-verity-a root-verity gc-verity-A $verity_size "$out/gencoreos.root-verity.raw"
part 30-boot-b $boot_type gc-boot-B ${boot_mb}M
part 31-root-b root gc-root-B $root_size
part 32-verity-b root-verity gc-verity-B $verity_size
rm -f "$out/gencoreos-ab.raw"
systemd-repart --empty=create --size=auto --dry-run=no --definitions="$defs" --seed=random \
  "$out/gencoreos-ab.raw" >"$work/repart.log" 2>&1 || { tail -30 "$work/repart.log" >&2; exit 1; }
sfdisk -d "$out/gencoreos-ab.raw" | grep -E '^/' | sed 's/^/  /'

# The update bundle: the same three partitions, for whichever slot group is not booted.
bundle=$work/bundle
mkdir -p "$bundle"
cp --sparse=always "$out/gencoreos.root.raw" "$bundle/root.img"
cp --sparse=always "$out/gencoreos.root-verity.raw" "$bundle/verity.img"
cp --sparse=always "$work/boot.img" "$bundle/boot.img"
cat >"$bundle/manifest.raucm" <<EOF
[update]
compatible=gencore-ngfw-x86_64
version=$version
description=GencoreOS $version

[bundle]
format=verity

[image.rootfs]
filename=root.img

[image.verity]
filename=verity.img

[image.boot]
filename=boot.img
EOF
rm -f "$raucb"
rauc bundle --cert="$cert" --key="$key" "$bundle" "$raucb" >/dev/null
rauc info --no-verify "$raucb" 2>/dev/null | grep -E "Compatible|Version|Bundle Format" | sed 's/^/  /' || true
rm -rf "$bundle"
ls -la "$out/gencoreos-ab.raw" "$raucb"
