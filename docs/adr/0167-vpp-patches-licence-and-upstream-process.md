# ADR-0167: Carried VPP patches are Apache-2.0 and kept ready for upstream

- Status: accepted
- Date: 2026-12-27
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

We carry 16 patches to VPP (`dataplane/patches/`): fixes and small capabilities in the nat,
pppoe, flowprobe, wireguard, ip6-nd, acl and dhcp plugins. CLAUDE.md says our own code is
Gencore proprietary by default, and Apache-2.0 where we choose to upstream, for example VPP
plugin fixes, "decided per component via an ADR". No ADR has decided it for the patches yet.

On 2026-12-02 the product owner decided not to submit upstream for now, so the patches are
carried. DP-11 asks for an upstream contributions process.

The patches change Apache-2.0 files in place. Apache-2.0 does not require changes to be
released under Apache-2.0. But a patch that is not Apache-2.0 could never be offered upstream
unchanged, and it would leave the VPP tree we ship under two licences, file by file.

Industry practice for products built on VPP (TNSR, the Cisco and Intel trees), and on other
permissive upstreams such as the Linux distributions' carried patches, is the same: changes to
the upstream tree carry its licence. They stay in a numbered patch queue that is rebased on
every upgrade and shrinks as changes merge.

## Decision

1. **Every carried VPP patch is Apache-2.0**, the licence of the VPP code it changes. It is
   offered as a Gencore contribution, with a `Signed-off-by` under the Developer Certificate of
   Origin. Our own plugins (gfw, gdpi, gsteer, gshape, gcap) are separate components and stay
   under their own decisions.
2. **Every patch is kept ready for upstream.** Its header meets VPP's commit-message rules:
   - a feature id from VPP's MAINTAINERS file;
   - a `Type:` line;
   - a Change-Id;
   - a sign-off.

   `tools/check-patches.sh` enforces this in CI, and in the VPP build against the pinned tree's
   MAINTAINERS. It also checks that the numbering is contiguous and that every patch has a row
   in `dataplane/patches/README.md`.
3. **Submission follows the README's process** (DP-11): rebase on VPP master, `make
   checkstyle`, the plugin's tests, `git review`, then track the review in the patch's row.
   Each submission needs the product owner's go-ahead. Until it is given, the 2026-12-02
   decision stands and nothing is submitted.
4. **A patch is dropped** when the pinned VPP release contains the merged change, at the DP-10
   upgrade.

## Alternatives considered

- **Gencore proprietary patches.** They would block any upstream offer and mix two licences in
  the VPP tree we ship, for no benefit: the patches fix VPP, not our product's logic.
- **Submit everything now.** The product owner decided against it on 2026-12-02. The process
  waits on that decision; it does not override it.
- **No checks until a submission.** Headers would drift. The first submission would then mean
  rewriting 16 headers under time pressure, and some would fail VPP's checks: three of our
  subjects named det44 and nat64, which are not MAINTAINERS feature ids.

## Consequences

- `tools/check-patches.sh` runs in CI (the docs job) and in the VPP build.
- Fixed with it:
  - the subjects of 0010, 0012 and 0014 now start with `nat:`;
  - 0003 and 0006 now carry a sign-off.
- The Change-Ids stay placeholders until a real Gerrit submission.
- The license register needs no new entry: no new dependency.
