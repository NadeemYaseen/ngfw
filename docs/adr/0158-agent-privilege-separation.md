# ADR-0158: Agent privilege separation (OS-06 step B)

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore engineering (Claude)

## Context

ADR-0069 step A limited the agent to eleven capabilities and a read-only `/usr`. It is still
uid 0 with network access and writable `/etc` and `/var`. The agent serves the HTTPS API (login,
SAML, OIDC and WebAuthn before authentication), RADIUS accounting, the HA sync peer link and the
Central link, and parses IPFIX and EVE records derived from traffic. A logic flaw in any of these
(path traversal, an injection, an authorisation bypass) runs as root on the appliance.

Step B, planned in ADR-0069, splits the agent: the network-facing work runs as an unprivileged
user, and a small privileged service does a closed set of operations for it.

How others do it: OpenSSH and Postfix separate a privileged monitor from unprivileged network
workers. OPNsense's `configd` runs root actions from a fixed action list on behalf of its web
interface. systemd's own services take the same shape: a root manager and unprivileged clients
over D-Bus with polkit.

Go removes memory corruption from our own parsers, so the risk left is logic flaws. Those are
contained by limiting what a compromised process may ask for. A root helper that accepts
arbitrary commands contains nothing.

### What the agent does as root today (inventory, 2026-12-27)

| Kind | Where | Step B |
| --- | --- | --- |
| Engine files under `/etc` and `/var/lib` (Kea, Unbound, FRR, strongSwan, Suricata, SNMP, PPPoE, OpenVPN, Zeek, nftables, timesyncd, portal) | `render` pipeline | **privd `files.install` and `files.read`**, paths from the engines' compiled-in declarations |
| Engine units: reload, restart, stop | `render.Systemd`, `main.go` | **privd `unit.*`**, units from the engines' declarations |
| Validators (`kea-dhcp4 -t`, `unbound-checkconf`, `vtysh --dryrun`, `suricata -T`) on staged files | `render` | unprivileged, on the agent's own staging directory |
| Control sockets: VPP API and stats, Kea, Unbound, charon VICI, Suricata, OpenVPN management, FRR vtysh, SNMP AgentX | many | **group membership**: each socket gets a group the agent's user joins (`vpp`, `_kea`, `frrvty`, and Gencore groups for the units we ship) |
| Sockets inside the data-plane namespace (RADIUS, WAN monitor ICMP, PPPoE notice, portal) | `netns.Do` | **privd `netns.socket`**: privd opens the socket in the namespace and passes the descriptor (`SCM_RIGHTS`); using a passed socket needs no capability |
| Netlink in the namespace (host routes, XFRM for IPsec) | `hostroute`, `ipsec` | **privd `netns.socket`** for a netlink socket, same as above |
| Reboot, time, host name | systemd over D-Bus | polkit rule for the agent's user, limited to those actions |
| OS update (RAUC), ESP update, TPM, recovery key | `osslot`, `bootsec`, `keyring` | **privd `os.*`**, each a fixed command with checked arguments |
| Packet capture, ping, traceroute in the namespace | `diagnostics`, `capture` | **privd `diag.*`** with checked arguments, output streamed back |
| Support bundle (journal, logs) | `support` | group `systemd-journal` and `adm` for reading |
| Its own data (`/var/lib/gencore`, configuration store, secrets, audit) | everywhere | owned by the agent's user |

## Decision

1. **Two processes from the one binary.** `gencore-agent` runs as the system user `gencore`,
   with only `CAP_NET_BIND_SERVICE` (port 443) and the full ADR-0069 profile. `gencore-agent
   privd` runs as root in `gencore-privd.service`, with the step A capability set, no network
   (`PrivateNetwork` is not possible because it enters the data-plane namespace, so
   `RestrictAddressFamilies=AF_UNIX AF_NETLINK` plus `AF_INET`/`AF_INET6` for the sockets it
   opens for the agent) and no listener other than its socket.
2. **Protocol.** One unix socket, `/run/gencore/privd.sock`, mode 0660, group `gencore`. Each
   connection's peer is checked with `SO_PEERCRED`: only the agent's uid is served. Requests
   are JSON `{"op": "...", "args": {...}}`, one per line, answered `{"ok": true, ...}` or
   `{"error": {"code": "...", "message": "..."}}`. The operation set is closed and typed: an
   unknown operation or field is refused. Descriptors travel as `SCM_RIGHTS` beside the answer.
3. **privd decides what is allowed, from compiled-in tables, never from the request.** Paths
   and units come from the render engines' declarations, which the agent and privd share as
   code. Every engine declares the paths it writes and its unit. A test renders each engine
   and fails if a file falls outside its declaration. privd checks paths after cleaning,
   refuses symbolic links on the way (`openat2` with `RESOLVE_NO_SYMLINKS`), writes atomically
   and sets only the groups the declaration names.
4. **privd holds no state and makes no decisions about configuration.** It does not render,
   validate or parse the configuration. A compromised agent can still change the firewall's
   configuration, as an administrator could. It cannot write `/etc/shadow`, add a unit, or run
   a program of its choice.
5. **Phases**, each shipped and tested before the next. The agent stays uid 0 until the last.
   - **B1:** privd, its protocol and the engine files and units. The render pipeline goes
     through a `Host` interface. It is in-process by default and the privd client when
     `agent.privsep` is on.
   - **B2:** sockets in the namespace by descriptor passing (RADIUS, WAN monitor, PPPoE
     notice, netlink for host routes and XFRM).
   - **B3:** OS, boot, TPM and diagnostic operations.
   - **B4:** groups for the control sockets, the polkit rule, data ownership migration on
     upgrade (0.0.2 sites: `chown -R gencore` of the data directory, done once by the installer),
     then `User=gencore` in the unit. Measured on the lab with `tools/lab/cap-trace.sh`, the smoke
     test and the feature checks, as step A was.

## Alternatives considered

- **Unprivileged front for the pre-authentication endpoints only** (TLS, login, SAML, OIDC):
  smaller, but every authenticated request is still parsed and handled by root, and a
  low-privilege account (auditor) that finds a flaw becomes root. Rejected as the end state.
- **Capabilities instead of a helper**: `CAP_DAC_OVERRIDE` to write `/etc` is root in all but
  name. Rejected.
- **A generic "run this command as root" helper**: contains nothing. Rejected.
- **Move the listeners (RADIUS, PPPoE notice) to their own sandboxed units first, as the
  captive portal is**: those parsers are small and authenticated (RADIUS checks the client's
  shared secret before parsing). They follow in B2 by descriptor passing, without new units.

## Consequences

- One more unit and socket. privd restarts independently; the agent retries a failed call
  once privd is back.
- Every new engine path or unit needs a declaration, and the declaration test catches a
  forgotten one.
- Until B4 the agent is still root: B1 to B3 add structure, not protection. The STATUS log and
  OS-06 say so.

## Addendum 2026-12-27: B2, sockets by descriptor passing

- **Built:** privd operation `netns.socket` opens one of six socket kinds (UDP, TCP, each IPv4
  or IPv6, and raw ICMP and ICMPv6) in the data-plane namespace and passes it with `SCM_RIGHTS`.
  Each call uses its own connection, so the descriptor cannot be lost in a read buffer. The
  agent binds and configures the socket itself. That needs no privilege, except
  `CAP_NET_BIND_SERVICE` for ports 53 and 80, which the agent keeps. Interface index and MAC
  come from ioctls on the socket, which answer for the socket's namespace.
- **Moved:** every socket the agent opened by entering the namespace now goes through
  `netns.Socket`, which is local by default and privd with `renderers.privsep`. That covers
  RADIUS accounting, the IPFIX collector, the WAN monitor's ICMP, router advertisements, the
  PPPoE server's RADIUS and notice page, and the HA peer link (listen and dial).
- **privd's unit** gains `CAP_NET_RAW` and `CAP_SYS_ADMIN` (`setns`), `RestrictNamespaces=net`
  and the inet address families. `IPAddressDeny` is removed, because the cgroup filter would
  follow the passed sockets. Run under that sandbox with `systemd-run`, all four kinds tried
  opened and bound.
- **Left for a later step:** netlink in the namespace (host routes, tunnels, XFRM), the tun
  ioctls and `/proc/sys/net` writes, and the PPPoE session probe. The netlink library cannot
  use a socket it did not open, and tunnels need ioctls and sysctls in the namespace, so these
  become typed privd operations (`hostroute.sync`, `tunnels.sync`, `xfrm.list` and
  `xfrm.watch`, `pppoe.sessions`) rather than passed sockets.

## Addendum 2026-12-27 (later): B2 completed

- **Typed operations:** `hostroute.sync`, `tunnels.sync`, `xfrm.list` and `pppoe.sessions` run
  in an allowed namespace only. The data-plane namespace's routes and tunnels are the agent's
  to decide (§4). privd refuses any other namespace.
- **Watching XFRM:** a socket kind, `xfrm-events`. It is a NETLINK_XFRM socket that the opener
  binds to the SA and expiry groups, because joining them needs root. The agent reads it
  without privilege.
- **PPPoE interface lookup:** an ioctl on a namespace UDP socket.
- **privd's unit** gains `CAP_NET_ADMIN`, `AF_NETLINK`, `/dev/net/tun` only
  (`DevicePolicy=closed`, in place of `PrivateDevices`) and a writable `/proc/sys/net`.
  Checked under that sandbox with `systemd-run`: a blackhole route and a tunnel appeared in a
  test namespace, an SA added with `ip xfrm` came back, and the PPPoE read worked.
- **Nothing left in the agent enters the namespace** when `renderers.privsep` is on.

## Addendum 2026-12-27 (B3): commands

- **The `exec` operation.** The agent sends the argument vector it would have run, and privd
  runs it only if it matches a compiled-in template (`agent/internal/privd/commands.go`) word
  for word. The templates cover:
  - ping and traceroute in the data-plane namespace;
  - FRR's learned routes and `vtysh -c "show ..."`;
  - Unbound's zone reload;
  - the host name and the time zone;
  - `try-restart` of the engine and namespace units, and reboot;
  - `rauc` status, info, install and mark-good;
  - the ESP update.
- **Typed slots.** A slot has a type: the namespace, a count from 1 to 20, a host (an address
  or a name, never an option), a time zone that exists in zoneinfo, a known unit, and a bundle.
  A bundle must be a regular file, not a symlink, directly in the upload or download directory.
  There is no shell, and no slot for a program or an option.
- **Transient units.** privd checks the command, and PID 1 runs it as a transient unit
  (`systemd-run --wait --pipe`, with `RuntimeMaxSec` as the deadline). An OS update mounts and
  writes block devices, and `ip netns exec` unshares a mount namespace. That work runs as
  root, as before, and privd's own sandbox stays as narrow as B2 left it. Checked under that
  sandbox: a ping in a test namespace (its exit code and output on failure),
  `hostnamectl` and `timedatectl` reads, and a refused `cat /etc/shadow`.
- **Own connection.** Each command gets a connection of its own, with the command's deadline.
  A slot install or a traceroute does not hold up the renders.
- **The agent's side.** `agent/internal/runner` is the seam. It is `os/exec` by default and
  `privd.Client` with `renderers.privsep`. It is used by:
  - osslot (the manager and the boot gate) and the updater (RAUC and reboot);
  - bootsec;
  - hostident, learned routes and routestate;
  - diagnostics, the namespace service restarts and the Unbound reload.
- **Not privd.** Three things are reached through a group, set up in B4:
  - the TPM, through `/dev/tpmrm0` (group `tss`);
  - the DNS filter's journal follow (`systemd-journal`);
  - packet capture, which goes through VPP's API socket.

## Addendum 2026-12-27: B4 decided in ADR-0165

B4 is decided in ADR-0165 and differs from this ADR's plan in three points:

- The agent's user is `gencore-agent`, not `gencore`. On many installations `gencore` is the
  administrators' login.
- The engines' control sockets go through a privd operation, `control.connect`, not through
  group membership, so their owners and modes stay as the engines set them.
- No polkit rule is needed. Reboot, time and host name already go through privd's commands
  (B3).
