# ADR-0052: Software edition: in-place upgrade with a health gate and rollback

- Status: accepted
- Date: 2026-12-04
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice

## Context

The customer runs the software edition: the installer bundle on their own Debian 13 server
(OS-11). The first release, 0.0.1, was delivered on 2026-12-02; 0.0.2 must reach that
appliance without losing its configuration, and a release that does not come up must not leave
the site without a firewall. On 2026-12-02 a configuration saved by 0.0.1 could not be opened
by a later agent, which would have stopped the appliance after an upgrade (fixed before any
release); that is the class of failure an upgrade must survive.

Today the only way to upgrade is to run `install.sh` again from the new bundle. It reinstalls
the packages and keeps the running configuration, but:

- it needs the operator's `install.conf` again, and re-sets the admin password from it,
  overwriting a password changed in the UI;
- it takes no snapshot and checks nothing at the end beyond the agent's liveness, so a failed
  upgrade cannot be undone.

The GencoreOS image will upgrade with A/B partitions (RAUC, ADR-0004/OS-03), which roll back by
booting the other slot. The software edition shares the server with the customer's own Debian
and cannot do that, so it needs its own mechanism at the level of files and packages.

## Decision

1. **Entry point:** `sudo ./install.sh --upgrade` from the new, unpacked bundle. The installer
   keeps the settings it was run with in `/etc/gencore/install.conf` (mode 0600, without the
   admin password) from this release on, and an upgrade reuses them. An appliance installed by
   0.0.1 has no such file: the operator passes the original file once
   (`install.sh --upgrade install.conf`). An upgrade never sets the admin password and never
   writes the initial configuration.
2. **Snapshot before any change.** With the agent stopped (a consistent configuration store),
   the upgrade archives into `/var/lib/gencore/upgrade/<UTC time>-<old version>/`:
   - the agent binary, `/etc/gencore`, the agent's state directory (configuration store,
     secrets, accounts; not the telemetry spool, which is a cache), `/etc/vpp/startup.conf` and
     the systemd units and drop-ins the installer writes;
   - the installed versions of the VPP, Gencore and Suricata packages, and the package files of
     the previous release when the appliance kept them (item 4).

   The two newest snapshots are kept.
3. **Health gate and automatic rollback.** After installing, the upgrade waits up to five
   minutes for the agent's readiness, held for five checks in a row (10 s) (`/readyz`: VPP, configuration store, data plane,
   inspection, telemetry) and checks that VPP owns its ports. If any step fails, or the gate
   does not pass, the upgrade rolls back by itself:
   - stop the agent, VPP and the services the agent runs;
   - move the new state directory aside (kept for diagnosis, not deleted) and restore the
     snapshot's files;
   - reinstall the previous release's packages when the snapshot has them (`apt-get install
     --allow-downgrades`); otherwise keep the new packages and say so;
   - start VPP and the agent and wait for readiness again.

   The upgrade then exits with an error that names the snapshot and the diagnosis directory.
4. **The installed release on the appliance.** Every successful install or upgrade copies its
   package files and agent into `/var/lib/gencore/releases/<version>/` (only the installed
   release is kept). The next upgrade hard-links them into its snapshot, so its rollback can
   reinstall them, at no extra disk cost. An appliance installed by 0.0.1 has none; for its
   first upgrade, the operator may name the 0.0.1 bundle (`--previous <unpacked bundle>`) to
   make that rollback complete.
5. **Manual rollback:** `sudo gencore-rollback [snapshot]` (installed to `/usr/local/sbin`) runs
   the same rollback from the newest snapshot, or a named one, for a problem found after the
   gate passed.
6. **Interruption:** an upgrade restarts VPP; traffic stops for about a minute (two to three
   when it rolls back). The release notes say so, and the operator plans a window.

## Alternatives considered

- **Upgrade the agent only, keep packages:** releases change VPP (patches 0002/0003 in 0.0.2),
  so packages must upgrade together with the agent.
- **A Debian repository and `apt upgrade`:** the natural end state for packages, but it does not
  snapshot the configuration store or gate on the appliance's health, and the customer's
  server may have no route to our repository. Revisit with signed updates (OS-06).
- **LVM or filesystem snapshots:** depend on how the customer partitioned the server, and
  would also roll back the customer's own data on the same filesystem.
- **Keep every release on the appliance:** unbounded disk use. The installed release plus the
  two snapshots cover an upgrade and its rollback.

## Consequences

- OS-11's upgrade path; the release process (`09-release-process.md`) gains an upgrade test on
  the lab: install the previous release, upgrade, smoke test, then a forced rollback.
- The installer gains a test hook to fail the gate on purpose (`GENCORE_UPGRADE_FAIL_GATE=1`),
  used only by the lab's rollback test.
- A release whose configuration format changes must still be readable by the previous agent
  after a rollback: the rollback restores the previous store, so changes the operator made
  after the upgrade are lost, and the guide says so.
