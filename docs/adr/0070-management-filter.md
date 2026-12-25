# ADR-0070: Management filter for the appliance host's own services

- Status: accepted
- Date: 2026-12-09
- Deciders: Claude (contractor team); delivery plan M1 security baseline (SEC-04, SEC-08)

## Context

ADR-0068 closed the data-plane namespace. The appliance host's own namespace was still open:
anything that listens there answers every address that can reach the host. The product's
own listeners there are few:

- the management API (`agent.json` `api.listen_addr`, port 443 by default);
- SSH, on the software edition (GencoreOS has no SSH server, ADR-0069);
- loopback-only services: agent metrics, ClickHouse.

The host may run more, though:

- on the software edition, services the customer installs on their Debian (a monitoring agent,
  SNMP) or that Debian starts;
- in future, services added to the product.

`system.api.allowed_cidrs` limits the API, but inside the agent, after TLS. Nothing limits SSH.

The installer does not mark a management interface in the configuration: on a software-edition
server, management is simply the host's own network. A filter scoped to "management interfaces"
would therefore cover nothing at the customer's site.

Industry practice for appliances is a management-plane ACL:

- a list of permitted management hosts or networks applied to every management protocol
  (HTTPS, SSH, SNMP);
- everything else addressed to the box dropped;
- an anti-lockout safeguard.

## Decision

1. **A default-deny input filter in the host's namespace**: nftables table `inet gencore-mgmt`,
   rendered by the agent (engine `mgmtfilter`) on every commit, validated with `nft -c`, and
   loaded by unit `gencore-mgmt-filter` (early at boot, before the network comes up). It keeps
   open:
   - loopback, replies (connection tracking), and the essential ICMP and ICMPv6 types;
   - DHCP and DHCPv6 client replies, for a management address from DHCP;
   - the management API on its port, unless the API listens on loopback only or is disabled;
   - SSH on the ports `sshd -T` reports, which the installer writes to `agent.json`
     `api.ssh_ports` (none without an SSH server);
   - the configured **host services**: `system.api.host_services`, each a name, protocol,
     ports and optional sources.

   Outgoing traffic and forwarding are not filtered. Forwarding is VPP's job, and on the
   software edition the host's own forwarding (containers) is the customer's.
2. **One list of managers for every management protocol.** `system.api.allowed_cidrs` limits
   the API and SSH in the filter, and host services that name no sources of their own. When the
   list is empty, the management services are open to every address.
3. **Lockout protection is the product's commit-confirmed.** The UI page (System › Management
   access) says to use it, and loopback and the console always work. The filter never applies
   to the data-plane namespace, so it cannot cut off the data plane.
4. **An opt-out for hosts we cannot know.** `install.conf` `MGMT_FILTER=off`, written to
   `agent.json` `api.host_filter`, renders a file that removes the table. It stays off after a
   reboot. The default is on, for new installations and upgrades alike. The release notes say
   so, and say how to keep other services reachable.
5. **It is checked like the data-plane filter:**
   - a golden file and a kernel test with real connections, in namespaces: managers reach the
     API and SSH, other addresses and unlisted ports do not, and "off" removes the table;
   - a lab check after the soak, before the release ships it;
   - the support bundle includes the host's ruleset and listeners.

## Consequences

- A service that appears on the host without being declared is no longer reachable. On the
  software edition this includes the customer's own services, until they add them as host
  services or turn the filter off. This is the intended default, and an upgrade note.
- If the customer's own nftables configuration runs `flush ruleset` when it is reloaded, it
  removes this table too, until the next commit or reboot. Debian's `nftables.service` is off
  by default; GencoreOS disables it.
- SSH ports change only when the installer runs again (upgrade). A changed `sshd_config` needs
  `install.sh --upgrade`, or a host service for the new port.

## Alternatives considered

- **Filter only interfaces marked "management" in the configuration**: no deployment marks one
  today, so the filter would do nothing where it matters.
- **Keep relying on the API's own source check**: it does not cover SSH or anything else on the
  host, and the TLS handshake still happens before the check.
- **Off by default on the software edition**: leaves the customer's deployment (software
  edition on VMware) unprotected, with an opt-out that is one line anyway.
