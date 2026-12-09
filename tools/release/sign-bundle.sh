#!/usr/bin/env bash
# Signs a release bundle with the Gencore release key (ADR-0071), on the offline signing machine
# (docs/security/release-key-ceremony.md):
#
#   tools/release/sign-bundle.sh <release key file> gencore-ngfw-vX.Y.Z.tar.gz
#
# Writes gencore-ngfw-vX.Y.Z.tar.gz.sig and checks it against os/release/release-signers, the
# keys the installed appliances trust, so a bundle signed with a key they do not know is caught
# here and not at the customer's site.
set -euo pipefail
key=${1:?usage: sign-bundle.sh <release key> <bundle.tar.gz>}
bundle=${2:?usage: sign-bundle.sh <release key> <bundle.tar.gz>}
here=$(cd "$(dirname "$0")" && pwd)
signers=${SIGNERS:-$here/../../os/release/release-signers}
rm -f "$bundle.sig"
ssh-keygen -Y sign -f "$key" -n gencore-bundle "$bundle"
principal=$(ssh-keygen -Y find-principals -f "$signers" -s "$bundle.sig") ||
  { echo "sign-bundle: the key is not in $signers: appliances would refuse this bundle" >&2; exit 1; }
ssh-keygen -Y verify -f "$signers" -I "$principal" -n gencore-bundle -s "$bundle.sig" < "$bundle"
sha256sum "$bundle" "$bundle.sig"
