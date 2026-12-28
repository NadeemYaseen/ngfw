#!/usr/bin/env bash
# Scan a GencoreOS image's Debian packages for known vulnerabilities (SEC-07, ADR-0119).
#
#   tools/release/scan-image.sh <image dir from os/build-image.sh> [report dir]
#
# The image's packages are fixed when it is built, unlike a bundle install, which takes Debian's
# packages from the mirror with their current security fixes. This extracts the read-only root
# (gencoreos.root.raw, erofs) in the build container and runs Grype on its dpkg database and files,
# with the repository's exceptions (.grype.yaml). Debian's own security tracker judges Debian's
# packages; the kernel is judged by its linux-image package's entry there, not by matching the
# kernel binary against NVD's upstream version ranges (which miss Debian's stable backports).
# A CRITICAL finding with a fix in Debian fails: rebuilding the image takes the fix. CRITICAL
# findings Debian marks not-fixed or won't-fix, and HIGH findings, are reported for triage under
# docs/security/vulnerability-management.md. It writes, in the report dir (default: the image
# dir):
#   gencoreos.sbom.cdx.json   CycloneDX SBOM of the root (delivered with the release)
#   gencoreos.vulns.json      Grype's findings
# and prints the HIGH and CRITICAL findings. Exit 1 on a fixable CRITICAL finding not excepted
# in .grype.yaml. Needs Docker and Internet access (Grype's vulnerability database).
set -euo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd)
img=$(cd "${1:?usage: scan-image.sh <image dir> [report dir]}" && pwd)
out=$(mkdir -p "${2:-$img}" && cd "${2:-$img}" && pwd)
root_raw=$img/gencoreos.root.raw
[ -f "$root_raw" ] || { echo "scan-image: no $root_raw (build the image with os/build-image.sh)" >&2; exit 2; }
# Pinned like the other tools the release uses (docs/research/02-license-policy.md: syft/grype).
GRYPE=${GRYPE_IMAGE:-anchore/grype:v0.124.0}
SYFT=${SYFT_IMAGE:-anchore/syft:v1.58.0}

work=$(mktemp -d)
trap 'docker run --rm -v "$work:/w" --entrypoint sh gencore-os-build -c "rm -rf /w/root" >/dev/null 2>&1; rmdir "$work" 2>/dev/null || true' EXIT
echo "scan-image: extracting $(basename "$root_raw")"
docker run --rm -v "$img:/i:ro" -v "$work:/w" --entrypoint fsck.erofs gencore-os-build \
  --extract=/w/root /i/gencoreos.root.raw >/dev/null

echo "scan-image: SBOM ($SYFT)"
docker run --rm -v "$work/root:/root-fs:ro" -v "$out:/out" "$SYFT" \
  scan dir:/root-fs -q --select-catalogers -linux-kernel-cataloger -o cyclonedx-json=/out/gencoreos.sbom.cdx.json
# Debian builds its signed kernel packages from the source package "linux" at the same version,
# and its security tracker files kernel CVEs under "linux"; the packages name "linux-signed-amd64"
# as their source, which the tracker does not know, so nothing would match. Map them back.
python3 - "$out/gencoreos.sbom.cdx.json" <<'PYEOF'
import json, re, sys, urllib.parse
p = sys.argv[1]
d = json.load(open(p))
n = 0
for c in d.get("components", []):
    purl = c.get("purl", "")
    if purl.startswith("pkg:deb/debian/linux-image") and "upstream=linux-signed-" in purl:
        c["purl"] = re.sub(r"upstream=linux-signed-[^&]*", "upstream=" + urllib.parse.quote("linux@" + c["version"]), purl)
        # Grype reads the source package from Syft's properties.
        for prop in c.get("properties", []):
            if prop["name"] == "syft:metadata:source":
                prop["value"] = "linux"
            elif prop["name"] == "syft:metadata:sourceVersion":
                prop["value"] = c["version"]
        n += 1
json.dump(d, open(p, "w"))
print(f"scan-image: {n} kernel package(s) matched as source package linux")
PYEOF
echo "scan-image: vulnerabilities ($GRYPE)"
rm -f "$out/gencoreos.vulns.json"
# .grype.yaml's fail-on-severity makes Grype exit 2 on any CRITICAL finding (the source tree's CI
# gate); this script decides on its own below, so only a missing report is an error.
docker run --rm -v "$out:/out" -v "$here/.grype.yaml:/grype.yaml:ro" -v gencore-grype-db:/root/.cache/grype "$GRYPE" \
  sbom:/out/gencoreos.sbom.cdx.json -c /grype.yaml -q -o json --file /out/gencoreos.vulns.json || true
[ -s "$out/gencoreos.vulns.json" ] || { echo "scan-image: Grype wrote no report" >&2; exit 2; }
rc=0
python3 - "$out/gencoreos.vulns.json" <<'PYEOF' || rc=$?
import json, sys
d = json.load(open(sys.argv[1]))
rows = {}
for m in d.get("matches", []):
    v, a = m["vulnerability"], m["artifact"]
    sev = v.get("severity", "Unknown")
    if sev not in ("Critical", "High"):
        continue
    fix = ",".join(v.get("fix", {}).get("versions", [])) or "-"
    rows[(sev, v["id"], a["name"])] = (a["version"], fix, v.get("fix", {}).get("state", ""))
order = {"Critical": 0, "High": 1}
counts = {}
for (sev, vid, pkg), (ver, fix, state) in sorted(rows.items(), key=lambda r: (order[r[0][0]], r[0][2], r[0][1])):
    counts[sev] = counts.get(sev, 0) + 1
    print(f"  {sev:8} {vid:20} {pkg} {ver} fixed in: {fix} ({state})")
fixable = sum(1 for (sev, _, _), (_, _, state) in rows.items() if sev == "Critical" and state == "fixed")
print(f"scan-image: {counts.get('Critical', 0)} critical ({fixable} with a fix in Debian), {counts.get('High', 0)} high "
      f"({len(d.get('matches', []))} findings of any severity in {sys.argv[1]})")
sys.exit(1 if fixable else 0)
PYEOF
if [ "$rc" != 0 ]; then
  echo "scan-image: CRITICAL findings with a fix: rebuild the image (Debian's fixes), or except them in .grype.yaml with a reason and expiry" >&2
  exit 1
fi
