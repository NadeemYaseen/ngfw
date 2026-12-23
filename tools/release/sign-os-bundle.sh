#!/usr/bin/env bash
# Signs a GencoreOS update bundle with the release update authority (ADR-0081 §6), on the offline
# signing machine (docs/security/release-key-ceremony.md, part 5):
#
#   tools/release/sign-os-bundle.sh <signing cert> <signing key> gencoreos-X.Y.Z.unsigned.raucb
#
# Replaces the development signature of a customer build (os/build-image.sh --keyring) with the
# release signature (`rauc resign`), writes gencoreos-X.Y.Z.raucb, and checks it against
# os/release/rauc-keyring.pem, the authority the customer images trust, so a bundle the
# appliances would refuse is caught here. Needs RAUC 1.13 (Debian's rauc package).
set -euo pipefail
cert=${1:?usage: sign-os-bundle.sh <signing cert> <signing key> <bundle.unsigned.raucb>}
key=${2:?signing key}
in=${3:?bundle}
here=$(cd "$(dirname "$0")" && pwd)
keyring=${KEYRING:-$here/../../os/release/rauc-keyring.pem}
[ -s "$keyring" ] || { echo "sign-os-bundle: no release keyring at $keyring (ceremony part 5)" >&2; exit 1; }
out=${in%.unsigned.raucb}.raucb
[ "$out" != "$in" ] || out=${in%.raucb}.signed.raucb
rm -f "$out"
# --no-verify: the input carries the development signature, which the release keyring rejects.
rauc resign --no-verify --cert="$cert" --key="$key" --keyring="$keyring" "$in" "$out"
rauc info --keyring="$keyring" "$out" | grep -E "Compatible|Version|Signature|Bundle Format"
sha256sum "$in" "$out"
