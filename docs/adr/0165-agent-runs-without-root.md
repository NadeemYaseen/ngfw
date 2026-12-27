# ADR-0165: The agent runs without root (OS-06 step B4)

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore engineering (Claude)

## Context

ADR-0158 split the agent into two processes, the agent and the helper `gencore-privd`.
Steps B1 to B3 moved these privileged operations behind privd, each with a fixed allow
list: engine files and units, sockets in the data-plane namespace, routes and tunnels, and
commands. With `renderers.privsep` on, the agent no longer needs root for any of them.
Step B4 is the step that takes root away. It also has to settle what ADR-0158 left open:

- **Which user.** ADR-0158 named the system user `gencore`. On many installations, the lab
  included, `gencore` is already the administrators' login account (uid 1000, with sudo).
  The installer's `getent passwd gencore || useradd ...` would then run the agent as the
  administrator's account.
- **The engines' control sockets.** ADR-0158 planned group membership for these sockets.
  On the lab, privsep on and the agent unprivileged, each engine's socket turned out to
  have its own owner and mode:
  - Suricata's command socket is `root:root 0660`, and Kea's sockets belong to `_kea`.
  - Unbound's control socket and charon's VICI socket are root's alone.
  - The OpenVPN management socket and the snmpd AgentX socket are created by units we ship.

  Giving each socket to a group means changing the engines' units or configuration, one
  engine at a time. Some packages, Suricata among them, reset the mode when they start.
- **Files outside the agent's data directory** that the agent writes itself: Unbound's
  category zones (`/var/lib/unbound/rpz`), the managed Suricata ruleset
  (`/var/lib/gencore/suricata/rules`), the captive portal's socket (`/run/gencore/portal`)
  and GencoreOS's boot marker (`/run/gencore-os/boot-good`).
- **capd** (ADR-0060). It runs as root with an empty capability set. It can write only what
  root owns, and it opens gdpi's capture rings, which are `root 0600`.

## Decision

1. **A dedicated system user, `gencore-agent`**, with its own group. It runs the agent and
   capd, and it is not a login account. `static-setup.sh` creates it.
   `renderers.privd_user` defaults to it.
2. **The user owns the agent's data in either mode.** This covers:
   - `/var/lib/gencore-agent`: the configuration store, secrets, audit log, TLS, keys and
     captures;
   - `/var/lib/unbound/rpz`, with group `unbound`;
   - the managed ruleset directory;
   - `/run/gencore/portal`, with group `gencore-portal`.

   These are declared in tmpfiles.d. `/etc/gencore` and `agent.json` get the user's group.
   Root still reaches all of it, so an agent running as root (`AGENT_PRIVSEP=off`) works
   unchanged.

   On every install or upgrade, `install.sh` hands over to the user whatever is not yet
   its own. This is the data ownership migration ADR-0158 called for, and it touches only
   files not yet the user's.
3. **Control sockets go through privd, not groups.** A new privd operation,
   `control.connect`, connects to one socket from a fixed list. The list is
   `ctlsock.Paths`: Kea4, Kea6, Unbound, charon, OpenVPN management, AgentX and the
   Suricata command socket. privd passes the connected descriptor back (`SCM_RIGHTS`), in the
   same way as `netns.socket` (B2).

   The agent's clients dial through `ctlsock.Dial`, which uses privd while privsep is on.
   The engines keep their sockets' owners and modes. privd connects and passes the
   connection on; it does not read or write on it.
4. **Groups only where the owner already intends them:**
   - `vpp`: the VPP API and stats sockets, `root:vpp`;
   - `gencore-portal`: the portal socket the agent serves;
   - `systemd-journal` and `adm`: the DNS filter's journal reader and the support bundle;
   - `tss`: the TPM, where tpm2-tools is installed.

   `install.sh` writes only the groups that exist into the drop-in, because a group that
   does not exist fails the unit.
5. **The unit.** `install.sh` installs `units/gencore-agent-privsep.conf` as a drop-in when
   `AGENT_PRIVSEP=on`, which is the default. The drop-in sets:
   - `User=gencore-agent`;
   - an emptied bounding set, then `CAP_NET_BIND_SERVICE` only (for port 443), also as an
     ambient capability;
   - `NoNewPrivileges=yes`.

   `AGENT_PRIVSEP=off` removes the drop-in, and the agent runs as root as before 0.0.3.
   This is for diagnosis only. The base unit keeps the root setup, so that switch is one
   file.
6. **capd runs as `gencore-agent`, in group `vpp`, always.** gdpi creates the capture
   rings as `root:vpp 0660`, as VPP's own API segment is.
7. **The GencoreOS boot marker.** The initrd creates `/run/gencore-os`, and the directory
   stays root's. When the agent cannot write the marker itself, it asks privd to run the
   fixed command `touch /run/gencore-os/boot-good`. Only the file's existence counts.
8. **Rollback** to a release without B4 gives the agent's data back to root, because that
   release's capd runs as root with no capabilities.

## Consequences

- A remote-code-execution bug in the agent's API or parsers gives an attacker an
  unprivileged user with one capability. It no longer gives root. Everything privileged
  goes through privd's allow lists.
- Data-plane changes still go through the VPP API, which is open to group `vpp`. Changing
  the firewall is the agent's job, so compromising the agent still compromises the policy.
  B4 protects the host, not the policy.
- A new engine with a control socket must be added to `ctlsock.Paths`. A new file the agent
  writes outside its data directory must go into tmpfiles.d or through privd.
  `tools/lab/privsep-check.sh --installed` fails on any "permission denied" in the agent's
  or capd's log.
- The customer's 0.0.2 appliance gets B4 with its upgrade. The migration runs once, and the
  upgrade gate (ADR-0052) rolls back if the agent does not become ready.

## Addendum 2026-12-27: nft checks without CAP_NET_ADMIN

`nft -c` opens a netlink socket even to check a ruleset. That needs CAP_NET_ADMIN, which the
agent no longer has. The check of the data-plane and management filters therefore failed, and
every commit that changed one was refused ("cache initialization failed: Operation not
permitted"). The ENG-01 lab check found this: a commit adding OSPF changed the data-plane
filter.

The agent now repeats a refused check in a user and network namespace of its own (`unshare
--user --map-root-user --net nft -c -f`). There it holds CAP_NET_ADMIN over an empty network
namespace and nothing else. No privd command is added, so a compromised agent cannot use root
to make nft read a file.

The rulesets name no interface but `lo` and include no file, so the empty namespace checks the
same ruleset. An agent run as root (AGENT_PRIVSEP=off) checks directly, as before.

Measured on the lab appliance: a plain `nft -c` as the agent's user, with NoNewPrivileges and
the B4 capabilities, fails. The same check under unshare passes a valid ruleset and reports a
syntax error in a broken one.
