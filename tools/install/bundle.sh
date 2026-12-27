#!/usr/bin/env bash
# Builds the installation bundle for a customer appliance (docs/guide/admin-guide.md):
#
#   tools/install/bundle.sh <dir with the VPP .debs> [output dir]
#
# The VPP .debs come from dataplane/scripts/build-vpp.sh (CI: dataplane.yml); the Gencore plugin
# and Suricata packages from dataplane/scripts/build-plugins.sh and engines/suricata/build.sh
# (dataplane/out, engines/out). The agent is built here with the web UI embedded.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
vppdebs=${1:?usage: bundle.sh <dir with vpp .debs> [output dir]}
outdir=${2:-$repo/dist}
ver=$(git -C "$repo" describe --tags --always --dirty 2>/dev/null || echo dev)
name=gencore-ngfw-$ver
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
b=$work/$name
mkdir -p "$b"/debs "$b"/bin "$b"/clickhouse/schema "$b"/docs

ls "$vppdebs"/vpp_*.deb >/dev/null || { echo "no vpp_*.deb in $vppdebs" >&2; exit 1; }
cp "$vppdebs"/libvppinfra_*.deb "$vppdebs"/vpp_*.deb "$vppdebs"/vpp-plugin-core_*.deb \
  "$vppdebs"/vpp-plugin-dpdk_*.deb "$vppdebs"/vpp-crypto-engines_*.deb "$b"/debs/ 2>/dev/null
cp "$vppdebs"/vpp-drivers_*.deb "$b"/debs/ 2>/dev/null || true
cp "$repo"/dataplane/out/gencore-*.deb "$b"/debs/
cp "$repo"/engines/out/gencore-suricata_*.deb "$b"/debs/
# The optional Zeek sensor (IDS-10, ADR-0126): upstream's package and its licence texts, when
# engines/zeek/fetch.sh fetched them.
if ls "$repo"/engines/out/zeek-*-core_*.deb >/dev/null 2>&1; then
  cp "$repo"/engines/out/zeek-*-core_*.deb "$b"/debs/
  mkdir -p "$b"/licenses/zeek && cp "$repo"/engines/out/zeek-licenses/* "$b"/licenses/zeek/
else
  echo "no Zeek package in engines/out (engines/zeek/fetch.sh): the bundle has no Zeek sensor" >&2
fi

echo "building the web UI and the agent"
(cd "$repo/web" && pnpm install --frozen-lockfile >/dev/null && pnpm build >/dev/null)
(cd "$repo" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -X github.com/gencore/ngfw/agent/internal/version.Version=$ver" \
  -o "$b/bin/gencore-agent" ./agent/cmd/gencore-agent)

# Third-party notices of everything above (DOC-02); stops on a licence the policy does not allow.
(cd "$repo" && go run ./tools/notices -out "$b/THIRD-PARTY-NOTICES.txt")
cp "$repo"/central/migrations/clickhouse/*.sql "$b"/clickhouse/schema/
cp "$repo"/tools/install/install.sh "$repo"/tools/install/install.conf.example "$b"/
cp "$repo"/engines/pppoe/pppoe-hook "$repo"/engines/pppoe/pppoe-server-hook "$repo"/engines/pppoe/radius-dictionary "$b"/
cp "$repo"/engines/strongswan/gencore.conf "$b"/strongswan-gencore.conf
cp "$repo"/tools/install/gencore-rollback "$repo"/tools/install/gencore-upgrade "$b"/
cp "$repo"/os/release/release-signers "$b"/release-signers
cp -r "$repo"/tools/install/units "$repo"/tools/install/static-setup.sh "$repo"/tools/install/gencore-firstboot "$b"/
# The administrator guide as Markdown with its screenshots, plus HTML and PDF renderings.
echo "rendering the administrator guide"
docker run --rm -v "$repo:/w" mcr.microsoft.com/playwright:v1.49.1-noble sh -c \
  'cd /tmp && npm i --no-save playwright@1.49.1 marked@15.0.4 >/dev/null 2>&1 && cp /w/tools/install/guide-render.mjs . && node guide-render.mjs' >/dev/null
cp -r "$repo"/docs/guide/. "$b"/docs/
# The documentation site of this release (guide, notes, features, API references; ADR-0156).
echo "building the documentation site"
mkdir -p "$b"/docs/site
docker run --rm -v "$repo:/w:ro" -v "$b/docs/site:/out" -e VERSION="$ver" -e OUT=/out mcr.microsoft.com/playwright:v1.49.1-noble sh -c \
  'cd /tmp && npm i --no-save marked@15.0.4 >/dev/null 2>&1 && cp /w/tools/docsite/build.mjs . && node build.mjs' >/dev/null
sed "s/@VERSION@/$ver/" "$repo"/tools/install/README.bundle.md > "$b"/README.md
# Every file is covered, the installer and the guide included: a changed install.sh must fail
# the check as much as a changed package.
(cd "$b" && find . -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum > SHA256SUMS)

mkdir -p "$outdir"
tar -C "$work" -czf "$outdir/$name.tar.gz" "$name"
echo "bundle: $outdir/$name.tar.gz ($(du -h "$outdir/$name.tar.gz" | cut -f1))"
