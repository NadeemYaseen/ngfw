# Release process

How a customer bundle is made, tested and tagged (first used for 0.0.1, 2026-12-02).

## Versions

- Semantic versions, `v0.0.1`, `v0.0.2`, …; before 1.0, configuration may change between
  releases, and the release notes say what to do (product owner, 2026-12-02).
- The tag goes on the commit the bundle is built from. The bundle's name and README version
  come from `git describe --tags`, so tag first, then build.

## Steps

1. **Data plane packages from CI.** The `dataplane` workflow builds VPP with
   `dataplane/patches/` applied, and the Gencore plugins (`vpp-debs`, `gencore-plugin-debs`
   artifacts, kept 14 days). It runs when `dataplane/**` changes, weekly, and on demand
   (`gh workflow run dataplane`). On master a running build is not cancelled by a newer push.
   Download the artifacts:

   ```sh
   gh run download <run id> -n vpp-debs -D /root/work/.vpp-debs-ci/vpp
   gh run download <run id> -n gencore-plugin-debs -D /root/work/.vpp-debs-ci/plugins
   cp /root/work/.vpp-debs-ci/plugins/gencore-*.deb dataplane/out/
   ```

   Check that the build log shows each patch applied (`applying /src/patches/...`).
2. **MAC address makers**: `make oui` downloads IEEE's MA-L listing and rebuilds
   `pkg/oui/ma-l.tsv.gz` (ADR-0154). Commit the table if it changed.
3. **Release notes** in `docs/guide/release-notes.md`: what the release contains and what is
   not verified. Update the guide's "Current limits" (section 12), and the feature list
   `docs/guide/features.md`: a row for each new feature, with the release and its limits.
   Check `docs/security/network-service-checklist.md` (SEC-08): every service that faces
   network users has its row, and the release notes list any item marked ✗.
   The bundle carries the documentation site of the release (`docs/site/`, ADR-0156). To
   publish it, run `make docsite DOCS_VERSION=vX.Y.Z SITE=<copy of the published site>` and
   upload that directory: earlier versions stay listed.
   **First release with Gencore's production licence key** (`pkg/license/keys.go`, ADR-0132
   §8): every customer appliance must have a licence before it upgrades to it. From that
   release on, an appliance without one gets a 30-day evaluation, after which subscription
   updates stop (ADR-0173). Say so in the release notes.
4. **Tag** the commit locally: `git tag -a vX.Y.Z -m "..."`. It is pushed only after the tests
   pass; if they fail, fix, commit and move the tag (`git tag -f -a`).
5. **Bundle**: `tools/install/bundle.sh /root/work/.vpp-debs-ci/vpp /root/work/release`.
   **Sign** it on the offline signing machine (ADR-0071,
   `docs/security/release-key-ceremony.md`):
   `tools/release/sign-bundle.sh <release key> gencore-ngfw-vX.Y.Z.tar.gz`. Deliver the `.sig`
   with the bundle. The script refuses a key that is not in `os/release/release-signers`.
   The bundle holds the README, the guide (Markdown, HTML, PDF), the release notes and
   SHA256SUMS over every file.

   **GencoreOS images** (when the release ships them; OS-09, ADR-0172): build them from the
   signed bundle (`os/build-image.sh <dir> --bundle <bundle>`, then `os/export-image.sh`).
   Then scan their Debian packages:

   ```sh
   tools/release/scan-image.sh <image dir>
   ```

   - It fails on a critical vulnerability for which Debian has a fix: rebuild the image, which
     takes the fix.
   - Critical findings without a fix, and high ones, are triaged under
     `docs/security/vulnerability-management.md`.
   - Deliver `gencoreos.sbom.cdx.json` with the images.
6. **Fresh-install test** on the lab host, from `tools/lab`:

   ```sh
   ./fresh-install.sh /root/gencore-ngfw-vX.Y.Z.tar.gz /root/lab-install.conf
   ```

   The appliance VM is rebuilt as plain Debian 13. The test verifies the bundle, runs the
   installer, reboots when asked, waits for readiness and the first IDS ruleset, then runs the
   smoke test. Every check must pass.
7. **Upgrade test** (from 0.0.2 on; OS-11, ADR-0052), from `tools/lab`:

   ```sh
   ./upgrade-test.sh /root/gencore-ngfw-vPREVIOUS.tar.gz /root/gencore-ngfw-vX.Y.Z.tar.gz /root/lab-install.conf
   ```

   It installs the previous release fresh, makes an upgrade fail on purpose and checks the
   automatic rollback, upgrades, upgrades again from the settings the installation kept, reboots
   if the upgrade asked for it, and runs the smoke test, including the CPU isolation
   measurement (section 11). Every check must pass. The delivered bundles of earlier releases
   stay on the lab host (`/root/gencore-ngfw-v*.tar.gz`) for this.
8. **Feature checks** not in the smoke test, on the installed appliance, from `tools/lab`:

   ```sh
   ./feature-checks.sh
   ```

   It commits a test configuration through the API and checks bandwidth limits, shaping,
   deny logging, hairpin NAT, capture and alert blocking with traffic, then commits the original
   configuration again (from 0.0.2 on). Add checks the release needs beyond these by hand; for
   0.0.1, single-hop eBGP through NAT on the CI-built data plane.
   `./tls-inspection-check.sh <install.conf>` (0.0.4 on) and `./ipdr-check.sh <install.conf>`
   (0.0.5 on) check TLS inspection and IPDR the same way.
9. **Push** the commits and the tag (`git push && git push origin vX.Y.Z`). Deliver the bundle
   and its sha256.

## Security releases

A fix for a vulnerability (SEC-07, `docs/security/vulnerability-management.md`) ships through
the same steps. Critical findings get an out-of-band release within 7 days, High within 30 days
unless a regular release falls inside that time. The release notes get an advisory section
(id, affected versions, severity, fix, workaround, credit). Only the security owner may shorten
a step, and the release notes say which. Each customer is told directly, with the upgrade
steps.

## Lab prerequisites

- On the lab host: 2 MiB hugepages for the appliance
  (`/etc/sysctl.d/90-gencore-lab-hugepages.conf`), and `lab.env.local` with
  `APPLIANCE_MEM_MB=4096`.
- On the dev box: the history database container `gencore-lab-ch` (192.168.2.241:18123).
- The lab `install.conf` is `/root/lab-install.conf` on the lab host.
- The lab scripts run from `/root/lab-smoke` on the lab host: a copy of `tools/lab` plus the
  host's `lab.env.local`. Refresh it before a release test without deleting that file:
  `tar -C tools/lab -cf - . | ssh root@<lab host> 'tar -C /root/lab-smoke -xf -'`. Never copy
  over a script while a test runs: bash reads a script as it executes it.
