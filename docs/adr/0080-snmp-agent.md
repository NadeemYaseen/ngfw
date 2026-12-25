# ADR-0080: SNMP read-only monitoring: net-snmp with the agent's own AgentX subagent

- Status: accepted
- Date: 2026-12-16
- Deciders: Claude (contractor team); delivery plan M1 (ENG-06)

## Context

ADR-0076 §3 decided read-only SNMP: net-snmp's `snmpd` as the AgentX master, and a Go
subagent in the agent serving IF-MIB from VPP's counters. The kernel only sees the traffic
punted to linux-cp, so net-snmp's own interface counters are wrong on this appliance. This ADR
settles the open points of that decision:

- **The library.** The Go AgentX implementation in use elsewhere (`posteo/go-agentx`) is
  LGPL-3.0, with an exception for static linking. Our licence policy allows LGPL only with
  dynamic linking, and Go links statically.
- **The namespace.** ADR-0076 placed `snmpd` in the data-plane namespace. ADR-0070 since made
  the host's namespace the management plane: the API and SSH are there, behind one list of
  managers. Monitoring systems are managers. In the data-plane namespace, SNMP would be one
  more service that LAN and WAN users can reach.
- **The view.** net-snmp's default view includes HOST-RESOURCES' running-software table, which
  lists every process with its arguments.

Practice in the class:

- OPNsense and pfSense ship net-snmp's `snmpd` (v2c communities; v3 as a plugin);
- Fortinet, Palo Alto and Cisco offer v2c communities limited to manager hosts, and v3 users
  with authentication and privacy;
- interface tables (IF-MIB `ifTable` and `ifXTable` with 64-bit counters) are what every
  monitoring tool (LibreNMS, Zabbix, PRTG, Observium) reads first;
- an ifIndex that persists across reboots, so a graph stays attached to its port (Cisco
  `snmp ifindex persist`).

## Decision

1. **`snmpd` (net-snmp, Debian package) runs in the host's namespace** with a configuration the
   agent renders (`/etc/gencore/snmp/snmpd.conf`, engine `snmpd`; root and `Debian-snmp`, mode
   0640). It listens on UDP 161, IPv4 and IPv6. The management filter (ADR-0070) opens 161 to:
   - each community's sources;
   - the managers (`system.api.allowed_cidrs`) when v3 users are configured.

   The unit is off unless `system.snmp.enabled`. A systemd drop-in, written by the installer and
   the image, starts it with that file only (`-C -c`), with the AgentX master socket
   `/run/gencore-snmp/agentx` and net-snmp's own interface modules left out (`-I -ifTable,...`).
   - net-snmp's persistent store is a runtime directory, so a v3 user removed from the
     configuration does not survive in it. The SNMPv3 engine ID is derived from the machine ID
     instead, so it stays stable.
   - A changed file restarts snmpd instead of reloading it. A reload runs after snmpd has
     dropped its privileges, and could not re-create the AgentX socket.
   - `MIBS` is empty: snmpd needs no MIB files, and Debian ships none of the standard ones.
2. **Configuration `system.snmp`:**
   - `enabled`, `location` and `contact` (sysLocation, sysContact). sysName is the host name.
   - `communities[]`: SNMPv2c, read-only, each `{community, sources[]}`. The community is a
     `secret://` reference, and at least one source network is required: a community is a
     password sent in clear text.
   - `users[]`: SNMPv3 `{name, auth, auth_password, privacy_password}` with authPriv only:
     - `auth` is `sha`, `sha256` (the default) or `sha512`;
     - privacy is AES-128 (RFC 3826), the algorithm every manager supports;
     - passwords are `secret://` references of 8 characters or more (net-snmp's minimum).
   - Every client gets the same view: mib-2 without HOST-RESOURCES' running-software tables,
     plus net-snmp's load, memory and disk objects (UCD-SNMP-MIB), which monitoring templates
     use.
3. **The agent's AgentX subagent** (`agent/internal/snmp`) is our own read-only implementation
   of RFC 2741:
   - PDUs: Open, Register, Get, GetNext, GetBulk, Response and Close, plus Ping as a keepalive.
     Set requests are answered `notWritable`.
   - It registers `ifNumber`, `ifTable` and `ifXTable` with priority 1.
   - It reconnects when `snmpd` restarts.
   - Each request is answered from one snapshot, at most one second old. The snapshot holds:
     - VPP's interfaces as the configuration names them (`ifName`; `ifAlias` is the
       description), with type, MTU, speed, MAC, admin and operational state, and VPP's
       counters. The 64-bit `ifHC*` counters are VPP's; the 32-bit ones are their low 32 bits.
       VPP does not split unicast from multicast and broadcast by default, so the unicast
       columns carry every packet and the multicast and broadcast columns are not served.
       Discards are resource drops (no buffer, missed by the NIC). Policy drops are not
       counted there: a firewall's denied packets are not interface discards.
     - The host's own kernel interfaces (management port, loopback), from
       `/sys/class/net`. Interfaces that VPP drives through AF_PACKET are left out, so no
       traffic is counted twice.
   - **ifIndex persistence:** each interface name gets an index on first sight, stored in
     `snmp-ifindex.json` in the agent's data directory. The index is kept across reboots, VPP restarts and
     interface re-creation. A removed interface's index is not reused.
4. **Secrets** are resolved at render time. Values that could break the file's syntax are
   rejected: whitespace, quotes, backslashes and control characters in communities and
   passwords.

## Alternatives considered

- **`posteo/go-agentx`:** about the size of what we need, but LGPL-3.0; with static linking,
  that needs a policy exception for a few hundred lines of protocol.
- **net-snmp `pass_persist` (a helper process speaking a line protocol):** simpler, but every
  GetBulk becomes many GetNext round trips through a pipe. It also needs a separate binary,
  started by snmpd, that must reach VPP. AgentX is the standard and keeps the code in the
  agent.
- **Our own SNMP agent (no net-snmp):** USM (v3 keys, engine IDs, time windows) is the hard
  part, and net-snmp's implementation is mature. Not worth owning.
- **`snmpd` in the data-plane namespace (ADR-0076 as written):** reachable from LAN and WAN
  interfaces, outside the management filter. A data-port listener can be added later as an
  exposure (ADR-0068) if a site manages through a LAN.
- **Prometheus only:** already served (`/metrics`), but it does not replace SNMP for the sites'
  monitoring systems (ADR-0076).

## Consequences

- Monitoring systems poll the appliance like any router: IF-MIB tables with VPP's real
  counters and persistent indexes, system and host objects from net-snmp.
- New package `snmpd` (net-snmp, BSD-style licences) on the installer, the image and the dev
  image. `snmp` (the client tools) is used in tests only. Both are registered.
- `ifCounterDiscontinuityTime` is 0: counters restart with VPP, and managers notice the reset.
  `ifLastChange` is 0 too. Both are follow-ups.
- No sysObjectID of our own: Gencore has no IANA Private Enterprise Number (OPEN-QUESTIONS Q7,
  deferred by the owner; registration is free). Until then net-snmp's generic Linux sysObjectID
  is reported.
- No traps or informs (a follow-up with AGT-12 notifications), and no writes.
