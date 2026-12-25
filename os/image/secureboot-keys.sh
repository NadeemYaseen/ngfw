#!/usr/bin/env bash
# Development Secure Boot and TPM policy keys for GencoreOS (OS-10, ADR-0131). Run in the build
# container (os/build-image.sh does it when no --secureboot directory is given):
#
#   secureboot-keys.sh <dir>
#
# Writes into <dir> (kept between builds, never in the repository; keys are 0600):
#   db.key, db.crt, db.der   the image signing key: signs GRUB and the unified kernel images.
#                            db.der is what an administrator enrols as a machine owner key
#                            (MOK) or adds to the firmware's db.
#   pcr.key, pcr.pub.pem     the TPM policy key: signs the expected PCR 11 values of each unified
#                            kernel image; the data partition is sealed to its public half.
#   PK.*, KEK.*              a platform key and key exchange key, for test VMs whose firmware
#                            trusts only our keys (os/test-image.sh). Never used for a customer.
# Release keys come from the key ceremony (docs/security/release-key-ceremony.md), not from here.
set -euo pipefail
dir=${1:?usage: secureboot-keys.sh <dir>}
mkdir -p "$dir"
cd "$dir"
umask 077
if [ -s db.key ] && [ -s pcr.key ]; then
  echo "Secure Boot keys already in $dir"
  exit 0
fi
# RSA-2048 with SHA-256: the one key type every UEFI firmware (VMware's and OVMF included) and
# every TPM 2.0 is required to support.
for n in db PK KEK; do
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -sha256 -keyout "$n.key" -out "$n.crt" \
    -subj "/O=Gencore/CN=GencoreOS development Secure Boot $n (not for customers)" \
    -addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=codeSigning 2>/dev/null
done
openssl x509 -in db.crt -outform DER -out db.der
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out pcr.key 2>/dev/null
openssl rsa -in pcr.key -pubout -out pcr.pub.pem 2>/dev/null
chmod 0644 db.crt db.der PK.crt KEK.crt pcr.pub.pem
echo "development Secure Boot keys made in $dir (not for customers)"
