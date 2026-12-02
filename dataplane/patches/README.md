# VPP patches

Patches applied to the pinned VPP tree (`dataplane/VERSIONS`) before the build
(`dataplane/Dockerfile.build`).

| Patch | Fix | Upstream |
| --- | --- | --- |
| 0001-nat-deliver-ttl1-to-local-address | nat44-ed out2in answered TTL-1 packets for the router's own address with ICMP time-exceeded, so eBGP could not reach a NAT outside address (ADR-0048); verified on the lab 2026-12-02 | to be submitted |

Rules:

- One fix per file, named `NNNN-short-description.patch` (applied in name order), created with
  `git format-patch` against the pinned `VPP_TAG`.
- Each patch header carries the upstream Gerrit change ID once one is submitted. We aim to
  upstream fixes under Apache-2.0 (CLAUDE.md) and drop a patch when the release containing it
  is pinned.
- Until then we carry the patch and rebase it on every VPP upgrade (product owner, 2026-12-02:
  no upstream submission for now). The Change-Id in 0001 is a placeholder.
- A patch that no longer applies fails the build. Rebase it when `VPP_TAG` changes.
