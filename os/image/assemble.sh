#!/usr/bin/env bash
# Assemble the GencoreOS A/B disk image and its RAUC update bundle (ADR-0081) from slot A's parts
# that mkosi split out. Runs in the build container (os/Dockerfile.build), from os/build-image.sh.
#
#   assemble.sh <out dir> <version> <signing cert> <signing key> <secure boot key dir>
#
# In <out dir>: gencoreos.vmlinuz, gencoreos.initrd, gencoreos.root.raw, gencoreos.root-verity.raw
# and mkosi's disk gencoreos.raw (for the root hash). The key dir (os/image/secureboot-keys.sh) holds
# db.key and db.crt, which sign GRUB and the kernel images, and pcr.key and pcr.pub.pem, which sign
# the expected PCR 11 values (ADR-0131). Writes:
#   gencoreos-ab.raw            the disk: ESP, slot A, empty slot B (data partition on first boot)
#   gencoreos-<version>.raucb   the update bundle: slot A's three partitions, signed
#                               (.unsigned.raucb with BUNDLE_SUFFIX: to be re-signed offline)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: assemble.sh <out dir> <version> <cert> <key> <secure boot key dir>}
version=${2:?version}
cert=${3:?signing certificate}
key=${4:?signing key}
sb=${5:?secure boot key dir}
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
for f in db.key db.crt pcr.key pcr.pub.pem; do
  [ -s "$sb/$f" ] || { echo "assemble: $sb/$f missing (os/image/secureboot-keys.sh)" >&2; exit 1; }
done

# The slot's boot partition (ADR-0131 §2): one signed unified kernel image per slot, each with its
# slot's command line built in (RAUC writes the same partition image into either slot), and the
# GRUB fragment that starts it. Under Secure Boot the image's own command line is the only one
# used (systemd-stub ignores the loader's), so the root hash and the slot cannot be changed at the
# GRUB prompt. Without Secure Boot the stub takes GRUB's line, which adds the machine's arguments
# (gc_device_args) as before.
# .osrel: the root's os-release, with this image's name and version.
{
  dump.erofs --cat --path=/usr/lib/os-release "$out/gencoreos.root.raw"
  printf 'IMAGE_ID=gencoreos\nIMAGE_VERSION=%s\n' "$version"
} >"$work/os-release"
grep -q '^ID=' "$work/os-release" || { echo "assemble: no os-release in the root image" >&2; exit 1; }
slot_args() { # <slot>
  echo "root=/dev/mapper/root ro roothash=$roothash systemd.verity_root_data=PARTLABEL=gc-root-$1 systemd.verity_root_hash=PARTLABEL=gc-verity-$1 rauc.slot=$1 $base_args"
}
# shim's verifier (through GRUB) refuses kernel images above about 60 MB: measured, 54 MB passed and
# 64 MB did not (ADR-0131 §2). Stay below what passed.
uki_max=54000000
for s in A B; do
  ukify build --linux="$out/gencoreos.vmlinuz" --initrd="$out/gencoreos.initrd" \
    --cmdline="$(slot_args $s)" --os-release="@$work/os-release" \
    --signtool=sbsign --secureboot-private-key="$sb/db.key" --secureboot-certificate="$sb/db.crt" \
    --pcr-private-key="$sb/pcr.key" --pcr-public-key="$sb/pcr.pub.pem" --phases=enter-initrd \
    --output="$work/uki-$s.efi" >"$work/ukify-$s.log" 2>&1 || { tail -20 "$work/ukify-$s.log" >&2; exit 1; }
  sbverify --cert "$sb/db.crt" "$work/uki-$s.efi" >/dev/null 2>&1 ||
    { echo "assemble: uki-$s.efi: the signature does not verify" >&2; exit 1; }
  size=$(stat -c %s "$work/uki-$s.efi")
  [ "$size" -le $uki_max ] ||
    { echo "assemble: uki-$s.efi is $size bytes, more than shim verifies ($uki_max): make the initrd smaller" >&2; exit 1; }
done
echo "kernel images: $(stat -c %s "$work/uki-A.efi") bytes, signed by $(openssl x509 -in "$sb/db.crt" -noout -subject)"
{
  echo "# GencoreOS $version: boots the slot this partition belongs to (ADR-0081 §2, ADR-0131 §2). grub.cfg"
  echo "# on the ESP sets gc_slot (A or B), gc_bootdev (this partition) and gc_device_args (the"
  echo "# machine's own). An ESP from this release on (gc_uki=1: shim and a GRUB with the chain"
  echo "# loader) starts the signed kernel image; under Secure Boot shim verifies it and its own"
  echo "# command line is used. An older ESP's GRUB cannot, and boots the kernel and initrd as before."
  echo "echo \"GencoreOS $version, slot \$gc_slot\""
  echo "if [ \"\$gc_uki\" = 1 ]; then"
  echo "  chainloader \$gc_bootdev/uki-\$gc_slot.efi $(slot_args '$gc_slot') \$gc_device_args"
  echo "else"
  echo "  linux \$gc_bootdev/vmlinuz $(slot_args '$gc_slot') \$gc_device_args"
  echo "  initrd \$gc_bootdev/initrd"
  echo "fi"
} >"$work/slot.cfg"
printf '%s\n' "$version" >"$work/version"
mkfs.vfat -C -n GCBOOT "$work/boot.img" $((boot_mb * 1024)) >/dev/null
mcopy -i "$work/boot.img" "$work/uki-A.efi" ::/uki-A.efi
mcopy -i "$work/boot.img" "$work/uki-B.efi" ::/uki-B.efi
mcopy -i "$work/boot.img" "$out/gencoreos.vmlinuz" ::/vmlinuz
mcopy -i "$work/boot.img" "$out/gencoreos.initrd" ::/initrd
mcopy -i "$work/boot.img" "$work/slot.cfg" ::/slot.cfg
mcopy -i "$work/boot.img" "$work/version" ::/version

# The ESP (ADR-0131 §1): Debian's shim, signed by Microsoft, is the removable-media loader. Under
# Secure Boot it verifies GRUB, and GRUB has it verify the kernel images, against the firmware's db
# and the machine owner keys (MOK). MokManager enrols our certificate (gencore/secureboot.der; the
# image has it for mokutil too). Without Secure Boot nothing is verified and the chain is the same.
# GRUB: Debian's build, assembled with its modules built in (ADR-0081 §4) and signed with our key.
# Its SBAT metadata is that of Debian's signed GRUB of the same version, plus our own line.
grub_ver=$(dpkg-query -W -f '${Version}' grub-efi-amd64-bin)
objcopy -O binary --only-section=.sbat /usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed "$work/sbat.debian"
tr -d '\0' <"$work/sbat.debian" >"$work/sbat.csv"
grep -q "^grub.debian,[0-9]*,Debian,grub2,$grub_ver," "$work/sbat.csv" ||
  { echo "assemble: Debian's signed GRUB is not version $grub_ver (grub-efi-amd64-bin): its SBAT would not describe our GRUB" >&2; exit 1; }
printf 'grub.gencore,1,Gencore,grub2,%s,https://www.gnu.org/software/grub/\n' "$grub_ver" >>"$work/sbat.csv"
grub-mkimage -O x86_64-efi -p /EFI/gencore -o "$work/grubx64.unsigned.efi" --sbat "$work/sbat.csv" \
  part_gpt fat normal configfile linux chain peimage echo test regexp loadenv sleep reboot halt serial \
  terminal efi_gop all_video cat ls true minicmd
sbsign --key "$sb/db.key" --cert "$sb/db.crt" --output "$work/grubx64.efi" "$work/grubx64.unsigned.efi" >/dev/null 2>&1
openssl x509 -in "$sb/db.crt" -outform DER -out "$work/secureboot.der"
grub-editenv "$work/grubenv" create
grub-editenv "$work/grubenv" set "ORDER=A B" A_OK=1 A_TRY=0 B_OK=0 B_TRY=0
mkfs.vfat -C -F 32 -n GCESP "$work/esp.img" $((esp_mb * 1024)) >/dev/null
mmd -i "$work/esp.img" ::/EFI ::/EFI/BOOT ::/EFI/gencore ::/gencore
mcopy -i "$work/esp.img" /usr/lib/shim/shimx64.efi.signed ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$work/esp.img" /usr/lib/shim/mmx64.efi.signed ::/EFI/BOOT/mmx64.efi
mcopy -i "$work/esp.img" "$work/grubx64.efi" ::/EFI/BOOT/grubx64.efi
mcopy -i "$work/esp.img" "$here/grub.cfg" ::/EFI/gencore/grub.cfg
mcopy -i "$work/esp.img" "$work/grubenv" ::/EFI/gencore/grubenv
mcopy -i "$work/esp.img" "$work/secureboot.der" ::/gencore/secureboot.der
# The same loaders in the slot's boot partition: an appliance installed before this release has an
# ESP without shim, which no update changes; the administrator replaces its loaders from the
# booted slot's copy when turning Secure Boot on (gencore-os-esp-update, ADR-0131 §8).
mmd -i "$work/boot.img" ::/esp
mcopy -i "$work/boot.img" /usr/lib/shim/shimx64.efi.signed ::/esp/BOOTX64.EFI
mcopy -i "$work/boot.img" /usr/lib/shim/mmx64.efi.signed ::/esp/mmx64.efi
mcopy -i "$work/boot.img" "$work/grubx64.efi" ::/esp/grubx64.efi
mcopy -i "$work/boot.img" "$here/grub.cfg" ::/esp/grub.cfg
mcopy -i "$work/boot.img" "$work/secureboot.der" ::/esp/secureboot.der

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

# ADR-0131 §7: this release boots signed kernel images and opens an encrypted data partition. On an
# appliance whose data partition is encrypted the agent refuses a bundle without these.
[meta.gencore]
boot=uki
data-encryption=luks2-tpm2
EOF
rm -f "$raucb"
rauc bundle --cert="$cert" --key="$key" "$bundle" "$raucb" >/dev/null
rauc info --no-verify "$raucb" 2>/dev/null | grep -E "Compatible|Version|Bundle Format" | sed 's/^/  /' || true
rm -rf "$bundle"
ls -la "$out/gencoreos-ab.raw" "$raucb"
