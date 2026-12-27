# ADR-0069: Sandboxing the appliance's processes (systemd profiles, staged by exposure)

- Status: accepted
- Date: 2026-12-09
- Deciders: Claude (contractor team); delivery plan M1 security baseline (OS-06, SEC-08)

## Context

Every Gencore unit ran as root with no restriction. `systemd-analyze security` rated all five
(agent, capd, GeoIP update, data-plane filter, first boot) 9.4 of 10, "UNSAFE". A flaw in any
of them gave an attacker the whole appliance.

They are not equally exposed, and they do not need equal rights:

| Process | Parses untrusted input | Needs |
| --- | --- | --- |
| capd (ADR-0060) | packets from the network | read gdpi's ring in `/dev/shm`, write the captures directory |
| GeoIP update | files from the Internet | outbound HTTPS, write `/var/lib/gencore/geoip` |
| data-plane filter (ADR-0068) | the agent's ruleset | netlink, `CAP_NET_ADMIN` in the namespace |
| first boot (ADR-0063) | nothing from outside | the whole machine, once |
| agent | API requests (HTTPS on the management network), configuration, RADIUS, IPFIX, EVE | write engine configurations under `/etc`, systemctl, network namespaces, the VPP API, RAUC |

The agent is both the most exposed (its API faces the management network; RADIUS and IPFIX face
the data plane) and the most privileged. Industry practice for such a process is privilege
separation: the part that parses requests runs unprivileged, and a small privileged part does
only the system changes (OpenSSH's privsep, systemd's own split into unprivileged daemons that
ask PID 1 over D-Bus).

The third-party services keep the confinement their Debian packages give them: Unbound and Kea
run as their own users and have AppArmor profiles, and FRR drops to `frr` with the capabilities
it needs.

## Decision

1. **Each process gets the sandbox its needs allow.** The baseline is the systemd profile below.
   Each unit widens it only by what the table above names, and the unit file says why:

   ```text
   CapabilityBoundingSet=            (empty, or the named capability)
   NoNewPrivileges=yes
   ProtectSystem=strict              ReadWritePaths= only the unit's own directories
   ProtectHome=yes  PrivateTmp=yes  PrivateDevices=yes
   ProtectKernelTunables/Modules/Logs=yes  ProtectControlGroups=yes  ProtectClock=yes
   ProtectHostname=yes  ProtectProc=invisible  ProcSubset=pid
   RestrictNamespaces=yes  RestrictRealtime=yes  RestrictSUIDSGID=yes  LockPersonality=yes
   MemoryDenyWriteExecute=yes  SystemCallArchitectures=native
   SystemCallFilter=@system-service ~@privileged ~@resources
   RestrictAddressFamilies=          only the families the unit uses
   ```

   Ownership is unchanged: the processes stay uid 0 with no capabilities. This is enough because
   every file they share with the agent is root's own (gdpi's ring is created 0600 by VPP), and
   with no `CAP_DAC_OVERRIDE` and a read-only file system, uid 0 gives no more than an ordinary
   user gets. Dedicated users (`DynamicUser`) would need the ring's owner changed in VPP and the
   agent; that comes with step 3.

2. **Now (this release train):** capd, the GeoIP update and the filter loader get the full
   profile. capd has no network at all (`PrivateNetwork`). The tmpfiles configuration creates
   the directories they write, because they cannot create them. Before the change, each was
   checked under the profile with `systemd-run` on a development machine: capd attached to a
   ring created after it started and wrote its segments; the update fetched and installed both
   files; nft loaded the ruleset into a namespace. Exposure scores: capd 0.7, the update and the
   filter loader 1.6 (from 9.4).

3. **The agent, in two steps, each with a lab check of every feature (SEC-08 checklist):**
   - **Step A (next drop):** a capability bounding set (`CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`,
     `CAP_NET_RAW`, `CAP_SYS_ADMIN` for network namespaces, `CAP_CHOWN`, `CAP_DAC_OVERRIDE`,
     `CAP_FOWNER`, `CAP_KILL`), `ProtectSystem=yes` (`/usr` and `/boot` read-only: the agent
     never writes them), `ProtectHome`, `ProtectKernelModules/Logs`, `ProtectClock`,
     `RestrictSUIDSGID`, `LockPersonality`, `SystemCallArchitectures=native`. The `rauc` command
     hands an install to `rauc.service` over D-Bus, so the agent should not need the block
     devices (to be confirmed in the same lab run). The
     list is checked in the lab by tracing which capabilities the agent uses (`capable`
     tracepoint) through the whole feature checklist, not by guessing.
     `MemoryDenyWriteExecute` is left out: Suricata's rule check (`suricata -T`), which the
     agent runs, uses PCRE2's JIT.
   - **Step B (M2, its own ADR):** privilege separation. The API, RADIUS, IPFIX and EVE readers
     run as an unprivileged user in the full profile. They ask a small privileged service, over
     a local socket with a narrow typed protocol, to apply a validated configuration, restart a
     unit or install an update. Only that service holds the capabilities in step A.

4. **First boot** stays unrestricted. It runs once, before any network service, and it lays
   out the machine.

5. **No SSH server in GencoreOS** (OS-06): the image has none, and none is added. Management is
   the web UI and API, and the console. On the software edition, SSH belongs to the customer's
   own Debian and stays their choice.

## Consequences

- A flaw in capd's packet handling or in the GeoIP parser no longer gives root on the
  appliance. It gives a process that can write one directory and, for capd, nothing on the
  network.
- A unit that needs a new path or capability fails visibly (EPERM, EROFS in its log) and is
  widened in its unit file, with a comment. The support bundle has the units' logs.
- The agent is still root until step A ships. Step B is the real fix for its exposure and is
  planned work, not a promise without a date (11-delivery-plan, M2).
- The directives need systemd 252 or later. Debian 13, which GencoreOS and the software
  edition are built and tested on, has 257. An older systemd ignores the directives it does
  not know, with a warning, so the units still start, with less protection.

## Alternatives considered

- **AppArmor profiles for our processes**: path-based and maintained separately from the unit.
  The systemd profile does the same for our processes, is visible in the unit, and is checked
  with `systemd-analyze security`. AppArmor remains for the Debian packages that ship profiles.
- **Dedicated users now**: needs ownership changes across VPP (the ring), the agent and the
  installer upgrade path from 0.0.2. The gain over uid 0 with no capabilities and a read-only
  system is small. It belongs with privilege separation (step B).
- **Harden the agent now without a lab run**: it does many privileged things, and a missed path
  or capability breaks a feature at the customer's site. Step A gets measured first.

## Addendum 2026-12-15: strongSwan (charon, ADR-0077)

charon gets the profile as a drop-in to Debian's `strongswan.service`
(`20-gencore-sandbox.conf`, written by `static-setup.sh`). It widens the profile as follows:

- **Capabilities:** `CAP_NET_ADMIN` (XFRM SAs, netlink), `CAP_NET_BIND_SERVICE` (UDP 500) and
  `CAP_NET_RAW`.
- **Writable paths:** `/run` (the VICI socket and pid file).
- **System calls:** `capset`, because charon drops its own capabilities, and `@chown`, because
  it sets its socket's owner. Without these two it is killed by SIGSYS (seen as syscall 92).

Checked in a Debian 13 systemd container (systemd 257): the unit starts in the data-plane
namespace, takes a connection over VICI, and completes an IKEv2 exchange with a peer in
another namespace; the kernel SAs with their keys appear in the namespace. Exposure 2.0, against
9.6 for Debian's unit. EAP-MSCHAPv2 was exercised by TestLiveIPsec without the profile, and
under it only the pre-shared-key exchange: the lab check of the bundle covers EAP under the
profile.

## Addendum 2026-12-26: the agent, step A

`gencore-agent.service` gets step A. Its capabilities were measured, not guessed:
`tools/lab/cap-trace.sh` counts every `cap_capable()` call of the agent's cgroup (bpftrace on
the lab appliance only; kernel 6.12 has no `capable` tracepoint) while the agent restarts and
the smoke test, the feature checks and the operations they do not reach run (backup, inspect and
restore, support bundle, ping, traceroute, packet capture, WireGuard key pair, password change).

- **Measured** (bundle v0.0.2-279-g60e41a0, twice): `CAP_CHOWN`, `CAP_DAC_READ_SEARCH`,
  `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW` and `CAP_SETUID` (ping), and
  `CAP_SYS_ADMIN` (`setns` into the data-plane namespace, by the agent and `ip`). systemctl,
  hostnamectl and timedatectl ask `CAP_NET_ADMIN` for socket buffer sizes they do without.
- **Kept for paths the lab cannot run:** `CAP_DAC_OVERRIDE` (GencoreOS: the TPM device belongs to
  the `tss` user), `CAP_FOWNER`, `CAP_KILL`, and `CAP_SETGID` with `CAP_SETUID` (`suricata -T`,
  `vtysh --dryrun` and `tcpdump` drop to their own users).
- **Bounding set:** those eleven. Left out among others: `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`,
  `CAP_SYS_PTRACE`, `CAP_SYS_BOOT`, `CAP_SYS_TIME`, `CAP_SYS_RESOURCE`, `CAP_MKNOD`, `CAP_BPF`,
  `CAP_SETPCAP`, `CAP_SETFCAP`, `CAP_LINUX_IMMUTABLE`, `CAP_MAC_*`, `CAP_AUDIT_*`. Reboot, time and
  host name go to systemd over D-Bus. Under the set, systemctl cannot read `/proc/1/root` (it asks
  `CAP_SYS_PTRACE`) and still acts: checked by restarting a unit from inside the sandbox.
- **Directives:** `ProtectSystem=yes` with `ReadWritePaths=-/efi`, because GencoreOS's ESP update
  (`/api/v1/system/boot-security/esp`) writes the ESP. Also `ProtectHome`, `ProtectKernelModules`,
  `ProtectKernelLogs`, `ProtectClock`, `RestrictSUIDSGID`, `LockPersonality` and
  `SystemCallArchitectures=native`. Modules the kernel loads on demand (nf_tables, vrf) still load:
  the kernel runs modprobe, not the agent. `MemoryDenyWriteExecute` stays off (PCRE2 JIT).
- **Checked:** with the unit on the lab appliance, the whole run above passed again (smoke test,
  feature checks, every operation). The agent logged no permission error. Exposure
  (`systemd-analyze security`) is 7.0, against 9.6 before. The rest is step B's: the agent is
  still uid 0 with network access and a writable `/etc` and `/var`.
- **Not measured:** the GencoreOS paths (RAUC install, ESP update, TPM sealing). They are
  covered by reasoning above, and by the image's own boot test once it runs them.
  `TestAgentUnitHardening` pins the set: widening it is a reviewed change, made after measuring
  again.

## Addendum 2026-12-27: step B design (ADR-0158)

Step B is designed in ADR-0158: the agent runs as `gencore`, and `gencore-privd` does a closed
set of typed operations from compiled-in allow lists. B1 (engine files and units) is built and
off by default; the agent stays root until B4.

## Addendum 2026-12-27: Suricata (SEC-08)

Suricata parses everything on the inspected networks, and it ran as full root through
`ip netns exec`. Its unit, `gencore-suricata.service` in package revision 8.0.8-2, now has
the profile below.

### How the capabilities were measured

- **af-packet:** on the lab with `CAPTRACE_UNIT=gencore-suricata.service
  tools/lab/cap-trace.sh`, through the smoke test and the feature checks. These cover IDS on
  the mirror TAP, inline IPS on the TAP pair, rule reloads over the command socket and
  alert blocking.
  - Suricata itself used CAP_NET_RAW (packet sockets) and CAP_NET_ADMIN (interface flags).
  - It also used CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH: the agent's EVE socket and alert
    spool belong to the agent's user (ADR-0165).
  - Everything else came from `ip netns exec` (CAP_SYS_ADMIN) and the start-up shell steps.
- **memif (IDS-03):** in `TestLiveIPSSuricata`, with a bpftrace probe on `cap_capable`.
  Suricata asked only for CAP_SYS_ADMIN, which the test container never granted, and it worked
  without it (DPDK's optional probes). The test now runs Suricata with only the four
  capabilities below, and it passes.

### The profile

- **Capabilities:** a bounding set of CAP_NET_ADMIN, CAP_NET_RAW, CAP_DAC_OVERRIDE and
  CAP_DAC_READ_SEARCH, with NoNewPrivileges. Suricata stays uid 0, so its files stay
  root's.
- **The namespace:** `NetworkNamespacePath=/run/netns/dataplane`, so systemd joins it.
  `ip netns exec` is no longer used.
- **The start-up steps** (directories, waiting for the TAPs, interface set-up) run with `+`,
  outside the sandbox.
- **File system:**
  - ProtectSystem=strict;
  - writable: the MPM cache, the agent's alert spool (with a drop-in for another
    `data_dir`), `/run/dpdk`, and its runtime and log directories;
  - PrivateDevices (memif uses memfd, and DPDK runs without hugepages), PrivateTmp,
    ProtectHome.
- **Kernel and system:** ProtectKernelTunables, ProtectKernelModules, ProtectKernelLogs,
  ProtectControlGroups, ProtectClock and ProtectHostname.
- **Namespaces and privileges:** RestrictNamespaces, RestrictRealtime, RestrictSUIDSGID and
  LockPersonality.
- **Sockets:** AF_UNIX, AF_PACKET, AF_NETLINK, AF_INET and AF_INET6.
- **System calls:** `@system-service`, minus mount, swap, reboot, module, raw-io, debug,
  obsolete, cpu-emulation and clock. Refused calls fail with EPERM.
- **No MemoryDenyWriteExecute:** PCRE2's JIT and Vectorscan generate code.

### Checked

- On the lab the exposure score went from 9.4 to 2.7 (`systemd-analyze security --offline` on the old and new units).
- The smoke test and the feature checks pass under the profile.
- `TestSuricataUnitHardening` pins it.
- The memif transport under the systemd profile itself (as opposed to the capability set) has
  not been run: the lab uses the TAP pair. **Unverified** until a lab with memif runs it.
