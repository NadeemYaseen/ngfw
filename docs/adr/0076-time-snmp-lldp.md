# ADR-0076: Appliance time from system.ntp via systemd-timesyncd; SNMP and LLDP decisions

- Status: accepted
- Date: 2026-12-15
- Deciders: Claude (contractor team); delivery plan M1 (ENG-06)

## Context

`system.ntp.servers` has been in the schema since AGT-02 and the installer writes the servers
asked for at install time into it, but nothing applied the setting: the appliance kept time
with the distribution's default servers whatever the configuration said. A site that blocks
outbound NTP except to its own servers had a clock drifting without a visible cause; TLS,
TOTP (SEC-04), schedules (FW-08) and log correlation all depend on the clock.

The image (`os/mkosi`) and every Debian installation the installer supports run
systemd-timesyncd; a customer server may run chrony instead.

ENG-06 also asks for decisions on SNMP and LLDP.

## Decision

1. **Time:** a `timesyncd` engine in the render pipeline writes
   `/etc/systemd/timesyncd.conf.d/gencore.conf` (`NTP=` the configured servers, each checked as
   an address or DNS name; empty keeps the distribution's servers) and restarts
   systemd-timesyncd when it changes. No new package.
2. **Optional engines:** an engine may declare its unit optional. When the unit is not
   installed (systemctl's "not loaded"), its files are written, the fact is logged and the
   commit goes on: a host with chrony keeps its own client. Required engines still fail the
   commit.
3. **SNMP (decision, not built yet):** read-only SNMPv2c/v3 is what monitoring systems at sites
   of this class expect (every competitor offers it), and Prometheus (`/metrics`, already
   served) does not replace it there. It will be net-snmp's `snmpd` (BSD-style licence, a
   separate process) in the data-plane namespace as AgentX master, with a Go AgentX subagent
   in the agent serving IF-MIB from VPP's interface counters (the kernel's view of linux-cp
   devices counts only punted traffic). SNMPv3 authPriv only; v2c read-only behind a source
   list. Planned for M2 (task ENG-06 stays open for it).
4. **LLDP (decision, not built yet):** VPP's built-in LLDP (vnet `lldp_config`,
   `sw_interface_set_lldp`) on the data-plane interfaces, with the hostname as system name and
   the management address; no extra daemon. Neighbours shown under Network › Interfaces.
   Planned with SNMP.
5. **NTP for LAN clients** is not served; DHCP hands out the configured servers if asked
   (option 42 is a follow-up). Serving time would mean chrony, a new GPL process.

## Alternatives considered

- **chrony for the appliance's own time:** more accurate and able to serve clients, but a new
  package on every install and in the image, and the image already has timesyncd. Revisit
  with "NTP for LAN clients".
- **Leave time to the installer:** what we had; configuration and reality drift apart.
- **SNMP through net-snmp's own MIBs:** they read the kernel's counters, which do not include
  forwarded traffic on a VPP appliance. Wrong numbers are worse than none.

## Consequences

- Changing the NTP servers in the configuration takes effect on commit.
- `system.hostname` and `system.timezone` are still applied only by the installer; applying
  them on commit (hostnamectl, timedatectl) is a follow-up in ENG-06.
- ENG-06 stays `doing`: SNMP, LLDP, hostname and time zone left.

## Addendum 2026-12-15: hostname and time zone

`system.hostname` and `system.timezone` are applied on commit by an applier ahead of the engine
pipeline (`agent/internal/hostident`): it reads the host's values (`hostnamectl hostname`,
`timedatectl show -p Timezone --value`) and sets only what differs. Values are checked against
a hostname and a zone-name pattern before they reach a command line. A host without the tools
(a container) logs a warning instead of failing the commit. hostnamed and timedated do the
change, over D-Bus; the agent's unit is not sandboxed against it.

## Addendum 2026-12-15: LLDP built

`network.lldp.interfaces` lists physical data-plane interfaces (bond and bridge members
included: LLDP is per link; not management interfaces). The renderer sets VPP's lldp plugin
(already on the allowlist): system name = hostname, every 30 s, hold 4; per port the interface
description (else its name) and the management interface's first IPv4 and IPv6 addresses.
`lldp_dump` returns each port's own settings as well as its last neighbour, so readback is
exact. Without the plugin the ports are dropped with a warning. `GET /api/v1/network/lldp`
lists the neighbours; Network › Interfaces › LLDP edits the ports and shows them.
TestLiveLLDP: the appliance's frame carries the hostname and port description, and a frame sent
by the test host is listed with its chassis MAC, port and TTL. The dev VPP now loads the lldp
plugin as the appliance does.
