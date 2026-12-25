#!/usr/bin/env bash
# Build the GencoreOS image (OS-01, OS-03; ADR-0007, ADR-0062, ADR-0081) with mkosi in its build
# container, then assemble the A/B disk and the RAUC update bundle.
#
#   os/build-image.sh <output dir> [--bundle <release bundle .tar.gz>] [--rauc <dir>] [mkosi options, e.g. --profile dev]
#
# --bundle: the image carries that release's packages, agent and units (profile product).
# --rauc <dir>: the update signing material: ca.cert.pem (the keyring the image trusts),
#   signing.cert.pem and signing.key.pem (signed by that authority).
# --keyring <file>: a customer build: the image trusts only this authority (the release
#   authority, os/release/rauc-keyring.pem). The bundle is written as
#   gencoreos-<version>.unsigned.raucb, signed later on the offline machine
#   (tools/release/sign-os-bundle.sh, docs/security/release-key-ceremony.md).
# --secureboot <dir>: the Secure Boot image signing key and the TPM policy key (ADR-0131): db.key,
#   db.crt, db.der, pcr.key, pcr.pub.pem. Without it, development keys are made in
#   <output dir>/secureboot-dev (os/image/secureboot-keys.sh; kept between builds, never in the
#   repository), and the version is marked -dev.
# Without --rauc or --keyring, a development authority is made in <output dir>/rauc-dev (kept between builds,
#   never in the repository), and the version is marked -dev: such images and bundles must not
#   reach a customer.
#
# The container (os/Dockerfile.build) is built on first use; mkosi's package cache stays in
# <output dir>/cache. Output in <output dir>:
#   gencoreos-ab.raw            the disk image (ESP, slot A, empty slot B; the data partition is
#                               made on first boot). Test it with os/test-image.sh, export it with
#                               os/export-image.sh.
#   gencoreos-<version>.raucb   the update bundle for appliances running GencoreOS.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "${1:?usage: build-image.sh <output dir> [--bundle <file>] [--rauc <dir>] [mkosi options]}" && cd "$1" && pwd)
shift
bundle=()
version=$(git -C "$here" describe --tags --always --dirty 2>/dev/null | sed 's/^v//')
keys=
keyring=
sbkeys=
while [ $# -gt 0 ]; do
  case "$1" in
    --bundle)
      rm -rf "$out/bundle" && mkdir -p "$out/bundle"
      tar -C "$out/bundle" -xzf "${2:?--bundle needs a file}"
      name=$(ls "$out/bundle")
      mv "$out/bundle/$name" "$out/bundle.tmp" && rmdir "$out/bundle" && mv "$out/bundle.tmp" "$out/bundle"
      (cd "$out/bundle" && sha256sum -c SHA256SUMS --quiet)
      version=${name#gencore-ngfw-v}
      # The product's ClickHouse, pinned and checked (ADR-0087).
      "$here/fetch-clickhouse.sh" "$out/cache/clickhouse"
      bundle=(-v "$out/bundle:/bundle:ro" -v "$out/cache/clickhouse:/clickhouse:ro")
      shift 2
      set -- --profile product "$@"
      ;;
    --rauc) keys=$(cd "${2:?--rauc needs a directory}" && pwd); shift 2 ;;
    --keyring) keyring=$(realpath "${2:?--keyring needs a file}"); shift 2 ;;
    --secureboot) sbkeys=$(cd "${2:?--secureboot needs a directory}" && pwd); shift 2 ;;
    *) break ;;
  esac
done
. "$here/build-env.sh"
img=$(os_build_image)

if [ -z "$keys" ]; then
  keys=$out/rauc-dev
  [ -n "$keyring" ] || version=$version-dev
  if [ ! -s "$keys/signing.key.pem" ]; then
    mkdir -p "$keys"
    docker run --rm -v "$keys:/k" --entrypoint sh "$img" -c '
      set -e
      cd /k
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
        -keyout ca.key.pem -out ca.cert.pem -subj "/O=Gencore/CN=GencoreOS development update authority" \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
      openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout signing.key.pem -out signing.csr -subj "/O=Gencore/CN=GencoreOS development bundle signing" 2>/dev/null
      printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n" > ext
      openssl x509 -req -in signing.csr -CA ca.cert.pem -CAkey ca.key.pem -CAcreateserial -days 3650 \
        -extfile ext -out signing.cert.pem 2>/dev/null
      rm -f signing.csr ext ca.cert.srl
      chmod 0600 ca.key.pem signing.key.pem'
    echo "development update authority made in $keys (not for customers)"
  fi
fi
for f in ca.cert.pem signing.cert.pem signing.key.pem; do
  [ -s "$keys/$f" ] || { echo "$keys/$f missing" >&2; exit 1; }
done
if [ -z "$sbkeys" ]; then
  sbkeys=$out/secureboot-dev
  case "$version" in *-dev) ;; *) version=$version-dev ;; esac
  docker run --rm -v "$here/image:/i:ro" -v "$(mkdir -p "$sbkeys" && cd "$sbkeys" && pwd):/k" \
    --entrypoint /i/secureboot-keys.sh "$img" /k
fi
for f in db.key db.crt db.der pcr.key pcr.pub.pem; do
  [ -s "$sbkeys/$f" ] || { echo "$sbkeys/$f missing" >&2; exit 1; }
done

trusted=${keyring:-$keys/ca.cert.pem}
mkdir -p "$out/cache"
# The image carries the update authority, the TPM policy key (the data partition is sealed to it,
# ADR-0131 §4) and the image signing certificate (for MOK enrolment, §2).
docker run --rm --privileged -v "$here/..:/src" "${bundle[@]}" -v "$out:/out" -v "$out/cache:/cache" \
  -v "$trusted:/keys/ca.cert.pem:ro" -v "$sbkeys/pcr.pub.pem:/keys/pcr.pub.pem:ro" \
  -v "$sbkeys/db.der:/keys/db.der:ro" "$img" \
  "$@" --extra-tree=/keys/ca.cert.pem:/etc/rauc/keyring.pem \
  --extra-tree=/keys/pcr.pub.pem:/usr/lib/gencore-os/tpm2-pcr-public-key.pem \
  --extra-tree=/keys/db.der:/usr/lib/gencore-os/secureboot/gencore-db.der \
  --output-directory /out --cache-directory /cache -f build
docker run --rm -v "$here/..:/src:ro" -v "$out:/out" -v "$keys:/keys:ro" -v "$sbkeys:/sbkeys:ro" \
  -e BUNDLE_SUFFIX="${keyring:+.unsigned}" --entrypoint /src/os/image/assemble.sh \
  "$img" /out "$version" /keys/signing.cert.pem /keys/signing.key.pem /sbkeys
