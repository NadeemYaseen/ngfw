#!/usr/bin/env bash
# Builds the GencoreOS installer ISO (OS-04, ADR-0086) from build-image.sh's output: the image's
# kernel and initrd with the installer appended, and the disk image. UEFI-bootable from a CD and,
# written with dd, from a USB stick.
#
#   os/make-iso.sh <image dir> [--answers <auto.conf>] [--serial] [--secureboot <dir>]
#
# --answers: an unattended installation (gencore/auto.conf on the media: INSTALL_DISK=first or a
#   device, INSTALL_DONE=reboot|poweroff, and install.conf keys; see the administrator guide).
# --serial: the serial-console entry is the default (headless servers, tests).
# --secureboot: the image signing key (db.key, db.crt) the image was built with, which signs the
#   media's GRUB (ADR-0131); default: the development keys in <image dir>/secureboot-dev.
# Output: <image dir>/gencoreos-<version>.iso
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "${1:?usage: make-iso.sh <image dir> [--answers file] [--serial]}" && pwd)
shift
answers=
default=0
sbkeys=$out/secureboot-dev
while [ $# -gt 0 ]; do
  case "$1" in
    --answers) answers=$(realpath "${2:?--answers needs a file}"); shift 2 ;;
    --serial) default=1; shift ;;
    --secureboot) sbkeys=$(realpath "${2:?--secureboot needs a directory}"); shift 2 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
for f in gencoreos-ab.raw gencoreos.vmlinuz gencoreos.initrd assemble/version; do
  [ -s "$out/$f" ] || { echo "make-iso: $out/$f missing (run os/build-image.sh first)" >&2; exit 1; }
done
version=$(cat "$out/assemble/version")
go=$(command -v go || echo "$HOME/.local/go/bin/go")
mkdir -p "$out/iso-work"
(cd "$here/.." && CGO_ENABLED=0 "$go" build -trimpath -ldflags "-s -w" -o "$out/iso-work/gencore-installer" ./os/installer)
. "$here/build-env.sh"
img=$(os_build_image)
mounts=(-v "$here:/os:ro" -v "$out:/out" -v "$sbkeys:/sb:ro")
args=()
if [ -n "$answers" ]; then mounts+=(-v "$answers:/answers.conf:ro"); args=(/answers.conf); fi
docker run --rm "${mounts[@]}" --entrypoint bash "$img" /os/iso/build-iso.sh /out "$version" "$default" /sb "${args[@]}"
