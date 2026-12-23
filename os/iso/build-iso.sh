#!/usr/bin/env bash
# Builds the installer ISO inside the build container (os/Dockerfile.build); called by
# os/make-iso.sh, which builds gencore-installer first (ADR-0086).
#
#   build-iso.sh <image dir> <version> <default entry: 0 VGA, 1 serial> [auto.conf]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?image dir}
version=${2:?version}
default=${3:?default entry}
answers=${4:-}
w=$out/iso-work
root=$w/root
rm -rf "$root" "$w/overlay"
mkdir -p "$root/gencore" "$w/overlay/usr/bin" "$w/overlay/usr/lib/systemd/system"

# The initrd: the image's own, with the installer appended as one more cpio archive (the kernel
# unpacks them in order).
install -m 0755 "$w/gencore-installer" "$w/overlay/usr/bin/gencore-installer"
install -m 0644 "$here/gencore-installer.target" "$here/gencore-installer.service" "$w/overlay/usr/lib/systemd/system/"
(cd "$w/overlay" && find . -mindepth 1 | LC_ALL=C sort | cpio -o -H newc --quiet --owner=0:0 | gzip -9) >"$w/overlay.cpio.gz"
cat "$out/gencoreos.initrd" "$w/overlay.cpio.gz" >"$root/gencore/initrd"
cp "$out/gencoreos.vmlinuz" "$root/gencore/vmlinuz"

# The disk image, compressed (most of it is the empty slot B), and its checksum.
pigz -6 -c "$out/gencoreos-ab.raw" >"$root/gencore/gencoreos-ab.raw.gz"
printf '%s\n' "$version" >"$root/gencore/version"
if [ -n "$answers" ]; then install -m 0644 "$answers" "$root/gencore/auto.conf"; fi
(cd "$root/gencore" && sha256sum gencoreos-ab.raw.gz >SHA256SUMS)

# UEFI boot: GRUB with its configuration built in, on a small FAT image that is both the El Torito
# boot image (CD) and a GPT partition (USB stick).
sed -e "s/@VERSION@/$version/g" -e "s/@DEFAULT@/$default/" "$here/grub.cfg" >"$w/grub.cfg"
grub-mkstandalone -O x86_64-efi --locales= --fonts= --themes= \
  --modules="part_gpt part_msdos iso9660 fat search search_label linux normal configfile echo serial terminal all_video efi_gop gzio" \
  -o "$w/BOOTX64.EFI" "boot/grub/grub.cfg=$w/grub.cfg"
rm -f "$w/efiboot.img"
mkfs.vfat -C -n GCISOEFI "$w/efiboot.img" 8192 >/dev/null
mmd -i "$w/efiboot.img" ::/EFI ::/EFI/BOOT
mcopy -i "$w/efiboot.img" "$w/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI

iso=$out/gencoreos-$version.iso
rm -f "$iso"
xorriso -as mkisofs -iso-level 3 -full-iso9660-filenames -joliet -rational-rock -volid GENCOREOS \
  -appended_part_as_gpt -append_partition 2 C12A7328-F81F-11D2-BA4B-00A0C93EC93B "$w/efiboot.img" \
  -e --interval:appended_partition_2:all:: -no-emul-boot \
  -o "$iso" "$root" 2>"$w/xorriso.log" || { tail -20 "$w/xorriso.log" >&2; exit 1; }
rm -rf "$root"
ls -la "$iso"
