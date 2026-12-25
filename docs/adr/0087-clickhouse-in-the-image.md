# ADR-0087: ClickHouse in the GencoreOS image

- Status: accepted
- Date: 2026-12-23
- Deciders: Claude (owner direction: settle open decisions by industry practice)
- Relates to: ADR-0062 (image composition), ADR-0063 (first boot), ADR-0084 (hardware plan),
  ADR-0086 (installer ISO), OS-01

## Context

The bundle installer installs ClickHouse on a Debian server: from the bundle's
`clickhouse/debs`, or online from packages.clickhouse.com at a pinned version. The appliance image
had no ClickHouse, so first boot fell back to `CLICKHOUSE=none`. An image installed from the OVA
or the ISO therefore kept no connection history, sessions or NAT log: the product's traffic
intelligence was missing exactly where customers start.

Packages on an image cannot be installed after the fact (ADR-0062 §5: updates are slots). The
server has to be in the image's read-only root, and turned on per machine.

Three questions follow:

1. how the packages enter the image build reproducibly;
2. when an appliance runs it;
3. how its state directories exist on a data partition that starts empty.

The image build also showed a gap that ClickHouse makes concrete. Package scripts create system
users (clickhouse, _kea, unbound, frr, suricata) with the next free ID at build time. Their files
live on the data partition, which outlives slots. If a later image allocated the IDs in another
order (a package added or removed), an A/B update would boot with users whose files on `/var` now
belong to someone else.

## Decision

1. **The image carries ClickHouse, pinned and verified.**
   - `os/VERSIONS` pins the version (the one CI, `tools/ch-validate.sh` and `install.sh` use)
     and the SHA-256 of each package: `clickhouse-common-static`, `-server`, `-client`.
   - The checksums come from the LTS repository's `Packages` index, after checking its
     `InRelease` signature against ClickHouse's repository key.
   - `os/fetch-clickhouse.sh` downloads them into the build cache and refuses any other checksum.
     `os/build-image.sh` runs it for the product profile and gives the directory to mkosi as a
     second package directory.
   - Industry practice for vendored third-party binaries in appliance images: Yocto and
     Buildroot pin by checksum, as `dataplane/VERSIONS` already does for Suricata.
2. **Off in the image; first boot decides.**
   - The preset disables `clickhouse-server` and `clickhouse-keeper`.
   - The hardware plan (ADR-0084) says whether a local ClickHouse fits: the tier's flag, or
     15 000 MB of memory or more. hwlayout prints it as `CLICKHOUSE_DEFAULT=local|none`.
   - On first boot, without `CLICKHOUSE` in the answers, install.sh takes that default. It
     enables the server only for `local`.
   - An operator can still name a remote server or force `local` in the answers (install.conf,
     the ISO's auto.conf).
   - The bundle edition keeps its explicit default (`local`, with a warning below 16 GB): there
     the operator fills in the file.
3. **State directories from tmpfiles.** `/var/lib/clickhouse` and `/var/log/clickhouse-server`
   are created at boot by a tmpfiles.d file in the image, owned by the user name, because the
   data partition starts empty (ADR-0062 §2).
4. **System user IDs are pinned across releases.**
   - `os/mkosi/ids` lists every system user and group in the product image with its numeric ID.
   - The product build compares `/etc/passwd` and `/etc/group` against it and fails on any
     difference, so a release cannot silently renumber a user whose files outlive the slot.
   - A new user is added to the file in the same change that adds its package. It must be a new
     ID: an ID of an earlier release is never reused for another name.
   - This is the static allocation that image-based systems use (Fedora CoreOS and Flatcar ship
     static IDs for their system users), applied as a check rather than by rewriting Debian's
     package scripts.

## Consequences

- An appliance with 16 GB or more (or an enterprise/datacenter tier) keeps connection history
  from the first boot, as the bundle edition does. Smaller appliances run without it unless the
  answers ask, and the agent's telemetry is off, as before.
- The image grows by the ClickHouse binary, about 600 MB in the erofs root (a 4 GB slot). The ISO
  and the OVA grow by its compressed size, about 200 MB.
- A ClickHouse upgrade is a change to `os/VERSIONS` (and install.sh's pin), tested by
  `os/test-image.sh --product` and the schema validation.
- The ID check makes the first build after a package change fail until `os/mkosi/ids` is
  updated. That is intended: the reviewer sees the new user.

## Alternatives considered

- **Install ClickHouse on first boot from the network.** Rejected: appliances often have no
  Internet at first boot, and the root file system is read-only.
- **Run ClickHouse in a container.** Rejected: one more runtime on the appliance, and the bundle
  edition runs it natively; both editions should behave the same.
- **Always run it.** Rejected: on 8 GB machines with Suricata it competes for memory (the reason
  for ADR-0084's 15 000 MB threshold).
- **systemd-sysusers with fixed IDs before the packages install.** Better in principle, but
  Debian's maintainer scripts call `adduser` themselves; pre-creating each user means tracking
  every package's script. The check gives the same guarantee and stays small.

## Addendum 2026-12-25: 26.8 LTS (CVE-2026-111497)

The pin moves from 25.8.33.6 to **26.8.75.5**. 25.8 is out of support: its last release
(25.8.33.6, 2026-08-26) bundles a 2021 Brotli (`contrib/brotli` at 63be8a9940), affected by
CVE-2026-111497 (critical, a buffer overflow in the decoder, reachable through Brotli-compressed
HTTP request bodies). 26.8 is the current LTS line, and from v26.8.75.5-lts its `contrib/brotli`
is ClickHouse's fork at 2d9c9b61f4 ("ClickHouse/v1.2.1", the fixed upstream release). NVD's range
for ClickHouse ("up to 26.10.2.103") ignores LTS backports, so `tools/cvewatch` lists the CVE
against 26.8.75.5 too. It is recorded as a false positive in `tools/cvewatch/exceptions.txt`,
with an expiry, until NVD narrows the range.

- **Exposure before the move.** The appliance's ClickHouse listens on 127.0.0.1 only (only the
  agent and local users can reach it). Central's ClickHouse is reachable from Central's own
  network.
- **Checks.** The checksums come from the LTS repository's Packages index; its InRelease
  signature was checked against the repository key (885E2BDCF96B0B45ABF058453E4AD4719DDE9A38).
  `os/fetch-clickhouse.sh` checked the downloaded packages against them. On 26.8.75.5:
  - `tools/ch-validate.sh` passes;
  - every Go test that uses ClickHouse passes (`agent/internal/integration`,
    `central/internal/{chmigrate,flows,api,alerting,correlator,reporting}`);
  - the cluster tests pass on 2 shards × 2 replicas (`tools/ch-cluster`).
- **Upgrade in place.** A data directory written by 25.8.33.6 (all migrations plus 3,000
  flows) opens under 26.8.75.5: the 8 materialized views are present, the summaries are intact,
  and rerunning every migration changes nothing. Customer appliances and Central go from 25.8 to
  26.8 by the package upgrade.
- **Open.** `os/VERSIONS` requires a rebuilt image passing `os/test-image.sh --product`. That
  rebuild has not been run for this change and belongs with the next image build.
