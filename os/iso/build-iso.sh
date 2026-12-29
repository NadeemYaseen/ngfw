#!/usr/bin/env bash
# Builds the installer ISO inside the build container (os/Dockerfile.build); called by
# os/make-iso.sh, which builds gencore-installer first (ADR-0086).
#
#   build-iso.sh <image dir> <version> <default entry: 0 VGA, 1 serial> <Secure Boot key dir> [auto.conf]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?image dir}
version=${2:?version}
default=${3:?default entry}
sb=${4:?Secure Boot key dir (db.key, db.crt)}
answers=${5:-}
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

# UEFI boot, also under Secure Boot (OS-10, ADR-0131 §1): Debian's shim (signed by Microsoft) is
# the removable-media loader. It verifies our GRUB (Debian's build with its modules built in, the
# image's SBAT, signed with the image signing key) against the firmware's db and the machine owner
# keys. GRUB finds the media by its label (an embedded early configuration: booted from a CD's
# El Torito image, GRUB cannot name the device it was loaded from), reads /EFI/BOOT/grub.cfg from
# the ISO's file tree and has shim verify the kernel: the image's own,
# Debian's signed kernel. As with Debian's installer, the initrd is not verified. With Secure Boot
# on and our certificate not yet enrolled, shim starts MokManager: "Enroll key from disk",
# gencore/secureboot.der on this boot image. The installed appliance then needs no enrolment.
# All of it on a small FAT image that is both the El Torito boot image (CD) and a GPT partition
# (USB stick).
for f in /usr/lib/shim/shimx64.efi.signed /usr/lib/shim/mmx64.efi.signed "$out/assemble/sbat.csv" "$out/assemble/secureboot.der" "$sb/db.key" "$sb/db.crt"; do
  [ -s "$f" ] || { echo "build-iso: $f missing" >&2; exit 1; }
done
sed -e "s/@VERSION@/$version/g" -e "s/@DEFAULT@/$default/" "$here/grub.cfg" >"$w/grub.cfg"
cat >"$w/early.cfg" <<'EOF'
search --no-floppy --label --set=root GENCOREOS
set prefix=($root)/EFI/BOOT
configfile ($root)/EFI/BOOT/grub.cfg
EOF
mkdir -p "$root/EFI/BOOT"
cp "$w/grub.cfg" "$root/EFI/BOOT/grub.cfg"
grub-mkimage -O x86_64-efi -c "$w/early.cfg" -p /EFI/BOOT --sbat "$out/assemble/sbat.csv" -o "$w/grubx64.unsigned.efi" \
  part_gpt part_msdos iso9660 fat search search_label linux normal configfile echo test serial terminal \
  all_video efi_gop gzio reboot halt
sbsign --key "$sb/db.key" --cert "$sb/db.crt" --output "$w/grubx64.efi" "$w/grubx64.unsigned.efi" >/dev/null 2>&1
sbverify --cert "$sb/db.crt" "$w/grubx64.efi" >/dev/null 2>&1 || { echo "build-iso: GRUB's signature does not verify" >&2; exit 1; }
rm -f "$w/efiboot.img"
mkfs.vfat -C -n GCISOEFI "$w/efiboot.img" 8192 >/dev/null
mmd -i "$w/efiboot.img" ::/EFI ::/EFI/BOOT ::/gencore
mcopy -i "$w/efiboot.img" /usr/lib/shim/shimx64.efi.signed ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$w/efiboot.img" /usr/lib/shim/mmx64.efi.signed ::/EFI/BOOT/mmx64.efi
mcopy -i "$w/efiboot.img" "$w/grubx64.efi" ::/EFI/BOOT/grubx64.efi
mcopy -i "$w/efiboot.img" "$w/grub.cfg" ::/EFI/BOOT/grub.cfg
mcopy -i "$w/efiboot.img" "$out/assemble/secureboot.der" ::/gencore/secureboot.der
cp "$out/assemble/secureboot.der" "$root/gencore/secureboot.der"

iso=$out/gencoreos-$version.iso
rm -f "$iso"
xorriso -as mkisofs -iso-level 3 -full-iso9660-filenames -joliet -rational-rock -volid GENCOREOS \
  -appended_part_as_gpt -append_partition 2 C12A7328-F81F-11D2-BA4B-00A0C93EC93B "$w/efiboot.img" \
  -e --interval:appended_partition_2:all:: -no-emul-boot \
  -o "$iso" "$root" 2>"$w/xorriso.log" || { tail -20 "$w/xorriso.log" >&2; exit 1; }
rm -rf "$root"
ls -la "$iso"
