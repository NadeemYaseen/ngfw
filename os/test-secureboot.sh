#!/usr/bin/env bash
# Secure Boot and TPM tests of a GencoreOS image (OS-10, ADR-0131), in QEMU with OVMF and a
# software TPM (swtpm), from the build container. The image must be the development profile
# (os/build-image.sh <dir> --profile dev): its self-test reports on the serial line and powers off.
#
#   os/test-secureboot.sh <gencoreos-ab.raw> [work dir]
#
# The VM's firmware has Microsoft's keys, as VMware's, KVM's with OVMF's "ms" variables and most
# servers; the image's certificate (gencore/secureboot.der on its ESP) is a machine owner key.
#   0. Secure Boot on, certificate not enrolled: shim refuses GRUB and starts MokManager.
#   1. Secure Boot on, enrolled: GRUB and the slot's kernel image verified, kernel locked down;
#      first boot makes the data partition a LUKS2 volume sealed to the TPM, with a recovery key.
#   2. Reboot: the TPM opens the data partition by itself; the state is kept.
#   3. A tampered kernel image (one byte changed) is refused; the image is then put back.
#   4. Secure Boot off (PCR 7 changes): the TPM refuses; the recovery key from boot 1 is typed
#      at the prompt on the serial line; the key is sealed again for the new measurements.
#   5. Secure Boot still off: the TPM opens the partition again by itself.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
img=$(realpath "${1:?usage: test-secureboot.sh <gencoreos-ab.raw> [work dir]}")
work=$(realpath "${2:-$(dirname "$img")/test-secureboot}")
. "$here/build-env.sh"
bimg=$(os_build_image)
mkdir -p "$work"
rm -rf "$work"/boot*.log "$work/tpm" "$work"/*.sock
cp --sparse=always "$img" "$work/disk.raw"
truncate -s 16G "$work/disk.raw"
cp "$here/test-console.py" "$work/test-console.py"
kvm=(); [ -e /dev/kvm ] && kvm=(--device /dev/kvm)

# Variable stores: Microsoft's keys with Secure Boot on, with and without our certificate as a
# MOK; and OVMF's default store (Secure Boot off).
docker run --rm -v "$work:/w" --entrypoint sh "$bimg" -c '
  set -e
  mcopy -o -i /w/disk.raw@@1M ::/gencore/secureboot.der /w/secureboot.der
  openssl x509 -inform DER -in /w/secureboot.der -out /w/secureboot.pem
  cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd /w/vars-nomok.fd
  virt-fw-vars -i /usr/share/OVMF/OVMF_VARS_4M.ms.fd --add-mok 605dab50-e046-4300-abb6-3dd810dd8b23 /w/secureboot.pem -o /w/vars-sb.fd >/dev/null 2>&1
  cp /usr/share/OVMF/OVMF_VARS_4M.fd /w/vars-off.fd'

# One power-on. <firmware>: sb (Secure Boot code, Microsoft keys) or off. The TPM's state stays in
# <work>/tpm across power-ons, like the machine's. With <prompt> <answer>, the answer is typed on
# the serial line when the prompt appears.
power_on() { # <name> <firmware> <vars file> <timeout> [prompt answer]
  local code=/usr/share/OVMF/OVMF_CODE_4M.ms.fd
  [ "$2" = off ] && code=/usr/share/OVMF/OVMF_CODE_4M.fd
  cp "$work/$3" "$work/run-vars.fd"
  rm -f "$work/$1.log"
  docker run --rm "${kvm[@]}" -v "$work:/w" -e PROMPT="${5:-}" -e ANSWER="${6:-}" --entrypoint sh "$bimg" -c '
    mkdir -p /w/tpm
    swtpm socket --tpm2 --tpmstate dir=/w/tpm --ctrl type=unixio,path=/w/tpm/sock --terminate &
    for _ in $(seq 50); do [ -S /w/tpm/sock ] && break; sleep 0.1; done
    if [ -n "$PROMPT" ]; then python3 -I /w/test-console.py /w/serial.sock /w/'"$1"'.raw.log "$PROMPT" "$ANSWER" '"$4"' & fi
    timeout '"$4"' qemu-system-x86_64 -machine q35,smm=on '"${kvm:+-enable-kvm -cpu host}"' -m 2048 -smp 2 \
      -global driver=cfi.pflash01,property=secure,value=on -display none -monitor none -no-reboot \
      -drive if=pflash,format=raw,unit=0,readonly=on,file='"$code"' \
      -drive if=pflash,format=raw,unit=1,file=/w/run-vars.fd \
      -chardev socket,id=s0,path=/w/serial.sock,server=on,wait=off,logfile=/w/'"$1"'.raw.log -serial chardev:s0 \
      -chardev socket,id=chrtpm,path=/w/tpm/sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0 \
      -drive file=/w/disk.raw,format=raw,if=virtio -nic user,model=virtio-net-pci >/dev/null 2>&1 || true
    wait' >/dev/null 2>&1 || true
  tr -d '\r' <"$work/$1.raw.log" >"$work/$1.log" 2>/dev/null || touch "$work/$1.log"
}
fails=0
check() { if grep -qa -- "$2" "$work/$1.log"; then echo "  ok   $3"; else echo "  FAIL $3"; fails=$((fails + 1)); fi; }
absent() { if grep -qa -- "$2" "$work/$1.log"; then echo "  FAIL $3"; fails=$((fails + 1)); else echo "  ok   $3"; fi; }
done_or_die() {
  grep -qa '^SELFTEST done' "$work/$1.log" && return 0
  echo "$1: no self-test output; console log $work/$1.log" >&2
  tail -40 "$work/$1.log" >&2
  exit 1
}

echo "== boot 0: Secure Boot on, the image's certificate not enrolled"
power_on boot0 sb vars-nomok.fd 60
check boot0 "Verification failed\|Shim UEFI key management\|MokManager" "shim refuses GRUB and offers MokManager"
absent boot0 "Linux version" "no kernel started"

echo "== boot 1: Secure Boot on, certificate enrolled as a MOK (first boot)"
power_on boot1 sb vars-sb.fd 600
done_or_die boot1
check boot1 "SELFTEST secureboot SecureBoot enabled" "Secure Boot enforced"
check boot1 "SELFTEST lockdown .*\[integrity\]" "kernel locked down (integrity)"
check boot1 "SELFTEST slot booted=A" "booted slot A"
check boot1 "SELFTEST cmdline .*roothash=" "root hash from the image's own command line"
check boot1 "SELFTEST tpm version 2" "TPM 2.0 present"
check boot1 "SELFTEST data STATE=encrypted" "data partition encrypted"
check boot1 "SELFTEST data UNLOCK=tpm2" "opened by the TPM"
check boot1 "SELFTEST data CREATED=yes" "made on first boot"
check boot1 "SELFTEST data RECOVERY_KEY=new" "recovery key enrolled"
check boot1 "SELFTEST data source .* crypt" "/var on the LUKS2 volume"
check boot1 "SELFTEST data keyslots .*tpm2" "TPM2 key slot"
check boot1 "SELFTEST data keyslots .*recovery" "recovery key slot"
check boot1 "SELFTEST ok /var writable" "/var writable"
check boot1 "SELFTEST failed units: *$" "no failed units"
key=$(sed -n 's/^SELFTEST recovery-key //p' "$work/boot1.log" | tr -d ' ')
[ -n "$key" ] && echo "  ok   recovery key handed to the running system" || { echo "  FAIL no recovery key in /var/lib/gencore-os"; fails=$((fails + 1)); }

echo "== boot 2: reboot, Secure Boot on"
power_on boot2 sb vars-sb.fd 600
done_or_die boot2
check boot2 "SELFTEST data UNLOCK=tpm2" "opened by the TPM, unattended"
check boot2 "SELFTEST data CREATED=no" "same partition"
check boot2 "SELFTEST boot .* count 2" "state kept"
check boot2 "SELFTEST grubenv .*A_TRY=0" "GRUB's attempt count reset (grubenv written under Secure Boot)"
check boot2 "SELFTEST failed units: *$" "no failed units"

echo "== boot 3: slot A's kernel image tampered with"
docker run --rm -v "$work:/w" --entrypoint sh "$bimg" -c '
  set -e
  off=$(( $(sfdisk -d /w/disk.raw | sed -n "s/.*disk.raw2 : start= *\([0-9]*\),.*/\1/p") * 512 ))
  mcopy -o -i /w/disk.raw@@$off ::/uki-A.efi /w/uki-A.orig.efi
  cp /w/uki-A.orig.efi /w/uki-A.bad.efi
  size=$(stat -c %s /w/uki-A.bad.efi)
  printf "\377" | dd of=/w/uki-A.bad.efi bs=1 seek=$((size / 2)) conv=notrunc status=none
  cmp -s /w/uki-A.orig.efi /w/uki-A.bad.efi && exit 1
  mcopy -o -i /w/disk.raw@@$off /w/uki-A.bad.efi ::/uki-A.efi'
power_on boot3 sb vars-sb.fd 60
check boot3 "bad shim signature" "GRUB (through shim) refuses the image"
absent boot3 "Linux version" "no kernel started"
docker run --rm -v "$work:/w" --entrypoint sh "$bimg" -c '
  off=$(( $(sfdisk -d /w/disk.raw | sed -n "s/.*disk.raw2 : start= *\([0-9]*\),.*/\1/p") * 512 ))
  mcopy -o -i /w/disk.raw@@$off /w/uki-A.orig.efi ::/uki-A.efi'

echo "== boot 4: Secure Boot off: PCR 7 changes, the recovery key is needed"
power_on boot4 off vars-off.fd 600 "recovery key (or ERASE)" "$key"
done_or_die boot4
check boot4 "the TPM did not release the data partition's key" "TPM refused, recovery prompt shown"
check boot4 "data partition opened with the recovery key" "opened with the recovery key"
check boot4 "sealed to the TPM again" "key sealed to the TPM again"
check boot4 "SELFTEST secureboot SecureBoot disabled\|SELFTEST secureboot This system doesn.t support Secure Boot" "Secure Boot off"
check boot4 "SELFTEST data UNLOCK=recovery-key" "reported: recovery key"
check boot4 "SELFTEST data RESEALED=yes" "reported: resealed"
check boot4 "SELFTEST boot .* count 3" "same data"

echo "== boot 5: Secure Boot still off: unattended again"
power_on boot5 off vars-off.fd 600
done_or_die boot5
check boot5 "SELFTEST data UNLOCK=tpm2" "opened by the TPM after resealing"
check boot5 "SELFTEST boot .* count 4" "same data"
check boot5 "SELFTEST failed units: *$" "no failed units"

[ "$fails" = 0 ] && echo "Secure Boot and TPM test passed" || { echo "Secure Boot and TPM test: $fails failure(s)"; exit 1; }
