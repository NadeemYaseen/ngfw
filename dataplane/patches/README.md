# VPP patches

Patches applied to the pinned VPP tree (`dataplane/VERSIONS`) before the build
(`dataplane/Dockerfile.build`). The directory is empty apart from this file while we build
upstream VPP unchanged.

Rules:

- One fix per file, named `NNNN-short-description.patch` (applied in name order), created with
  `git format-patch` against the pinned `VPP_TAG`.
- Each patch header carries the upstream Gerrit change ID. We upstream every fix under
  Apache-2.0 (CLAUDE.md) and drop the patch when the release containing it is pinned.
- A patch that no longer applies fails the build. Rebase it when `VPP_TAG` changes.
