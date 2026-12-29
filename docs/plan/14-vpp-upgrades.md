# VPP upgrades (DP-10)

How the data plane moves to a new FD.io VPP release: when, the steps, and the gates. It recurs
with every VPP release.

## Cadence

- VPP releases three times a year (YY.02, YY.06, YY.10), and each release branch gets a few
  point releases.
- **Adopt each release**, starting work when it is tagged. It ships in a Gencore release once
  the gates below pass, normally within two months of the tag.
- Never skip more than one release. The patches and bindings drift further with each release,
  and the rebase grows with them.
- **Security fixes do not wait for an upgrade.** A VPP or DPDK CVE that affects the pinned tag
  (`tools/cvewatch`, SEC-07) is backported as a patch to the pin, or brings the upgrade
  forward.
- Pins: `dataplane/VERSIONS` (`VPP_TAG`; `DPDK_VERSION` is informational and follows VPP).

## Steps

1. **Check before moving the pin:** `tools/vpp-upgrade-check.sh <new tag>`. It reports:
   - each patch in `dataplane/patches/` against the new tag, in order: clean, 3-way, or
     conflict;
   - the DPDK version the new tag vendors;
   - the VPP APIs the agent has bindings for that changed.

   Example (2026-12-29, against VPP master as a preview of 27.02): 11 of the 20 patches
   conflict, and 24 bound APIs changed.
2. **Rebase the patches** in the check's work tree.
   - Regenerate each one with `git format-patch` against the new tag, keeping the
     `dataplane/patches/README.md` rules (subject, `Type:`, `Change-Id:`, `Signed-off-by:`).
   - A patch that upstream made unnecessary is removed, with its README row. The live test
     that covers it shows whether the fix is really upstream.
   - Run `tools/check-patches.sh` against the new tree's `MAINTAINERS`.
3. **Move the pins:** `VPP_TAG`, and `DPDK_VERSION` from the check.
4. **Build in CI:** the dataplane workflow (about an hour) builds VPP and the Gencore plugins.
   Plugins that use a changed internal VPP API fail here, and are fixed in their sources.
5. **Regenerate the bindings** from the CI packages: `tools/gen-binapi.sh`. Then:
   - update `agent/internal/vppapi/doc.go`'s version;
   - build the agent. Changed messages show up as compile errors or as CRC mismatches at
     connect time.
6. **Test:**
   - the unit tests, then the whole live suite on the dev VPP with the new packages
     (`tools/vpp-dev/vpp-dev.sh`, the live workflow in CI): conformance, gfw v2 shadow
     conformance, the plugin tests, and the IPsec and routing interop;
   - the virtual lab's fresh-install and upgrade tests (`docs/plan/09-release-process.md`);
   - the soak (PERF-05) when the release changes the data path's hot code (DPDK, the session
     or NAT code).
7. **Performance:** where hardware is available, a throughput run against the previous
   release's figures (PERF-02, INF-06). Until then, the virtual lab's figures, marked as such.
8. **Release notes:** the VPP and DPDK versions, and any behaviour that changed for customers.

## Gates

The new pin ships when:

- every patch applies cleanly in the build (no 3-way);
- CI's dataplane and live workflows pass;
- the lab's fresh-install and upgrade tests pass;
- no performance regression over 5 % where it can be measured.

A release candidate that misses a gate keeps the previous pin. The previous pin stays buildable
until the new one has shipped.

## Record

Each upgrade adds an entry to `docs/STATUS.md` and to DP-10 in `docs/plan/03-tasks.md`. The
entry lists:

- the tags;
- the patches rebased, dropped or added;
- the bindings regenerated;
- the test results.
