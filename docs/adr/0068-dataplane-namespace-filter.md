# ADR-0068: Default-deny filter for the appliance's services in the data-plane namespace

- Status: accepted
- Date: 2026-12-09
- Deciders: Claude (contractor team); delivery plan M1 security baseline (SEC-04, SEC-08)

## Context

The appliance's own services on its data networks run in the Linux namespace `dataplane`. VPP
hands them, through linux-cp, the packets addressed to the appliance that VPP does not handle
itself. These services are:

- DNS: Unbound, port 53.
- DHCP: Kea, port 67.
- Routing: FRR's BGP (179), BFD (3784, 3785, 4784) and OSPF (IP protocol 89).
- RADIUS accounting: the agent, port 1813 by default.
- IPFIX: the agent's collector, on the internal link `gc-ipfix`.

The VPP interface ACLs let every packet to the appliance's own addresses through, from every
zone, including the Internet (ADR-0027 §4). That permit is load-bearing:

- port forwards and hairpin NAT are translated after the input check (ADR-0028);
- WireGuard, IKEv2 and ESP end in VPP itself.

ADR-0027 left the filtering of local services to the management plane (SEC-04). It was never
built: the namespace has no packet filter. Each service is then its own only guard:

- Unbound refuses clients outside its networks;
- Kea answers only on its interfaces;
- BGP's TCP port accepts handshakes from anyone before FRR rejects unknown peers.

Anything new that listens there would be open to the Internet. The delivery plan adds such
services: the PPPoE server, a captive portal and VPN servers.

Industry practice is a filter for traffic to the device itself, separate from the transit
policy, and closed by default:

- Juniper's loopback filter;
- Cisco's control-plane policing and management-plane protection;
- Fortinet's and Palo Alto's per-interface "allow access" or "management profile".

## Decision

1. **An nftables table `inet gencore` in the namespace `dataplane`**, loaded atomically with
   `nft -f`. Its contents:
   - **Input**, policy drop:
     - loopback;
     - established and related connections; invalid packets are dropped;
     - essential ICMP and ICMPv6 (echo, errors, neighbour discovery, MLD);
     - then one accept rule per declared service.
   - **Forward**, policy drop. The namespace never routes; VPP does. Kernel forwarding between
     the linux-cp interfaces would bypass the firewall.
   - **Output** is not filtered: the services' own connections (upstream DNS, BGP sessions)
     and their answers.
   - A named counter for drops, for diagnostics.

   The VPP ACL keeps its permit to the appliance's addresses (port forwards need it, and
   VPP-terminated protocols never reach the namespace). The namespace filter sees only what
   was actually handed to Linux, after NAT.
2. **Every service declares its exposure** (protocol, ports, interfaces, allowed sources). The
   declaration is computed from the same configuration the engine renders, so the filter
   cannot drift from the service.
   - Engines implement `render.Exposer`. Kea: port 67 on its subnets' interfaces. Unbound: 53
     on its listen interfaces. FRR: BGP and BFD from the configured neighbours only, OSPF on
     its area interfaces.
   - The filter engine adds the agent's own listeners: RADIUS accounting from the configured
     clients only, and IPFIX only on `gc-ipfix`.
   - A service that declares nothing is unreachable. This is the SEC-08 rule for every new
     service that network users can reach.
3. **Engine `dpfilter`** in the render pipeline (ADR-0011), applied first. A service that is
   added is reachable when it starts; one that is removed is closed before it stops.
   - Validation is `nft -c -f` on the staged file. A ruleset that does not load fails the
     commit, and the previous configuration stays.
   - The unit `gencore-dp-filter` loads the file into the namespace at boot, after VPP has
     created the namespace. A VPP restart keeps the namespace and with it the filter.
   - Values in the file are passed through the token whitelist: interface names, addresses and
     ports. Configuration data cannot inject nft syntax.
4. **The namespace's behaviour is fail-closed for new ports, fail-open for nothing else.**
   - A ruleset that fails to load leaves the previous ruleset in place. `nft -f` is one
     transaction.
   - Before the first commit, the namespace has no filter, as now. No service runs there before
     the agent configures it, apart from the agent's two listeners, which check their sources
     themselves.
5. **Dependency:** `nftables` (Debian package, GPL-2.0). It runs as a separate process `nft`,
   which the agent executes and never links (license policy). It is installed by the installer
   and the GencoreOS image.

## Consequences

- An Internet host can no longer reach BGP, DNS, DHCP or RADIUS on the appliance unless the
  configuration serves it there. Port scans of the WAN address show only port forwards and
  VPP-terminated VPN ports.
- New services must declare their exposure, or they are unreachable. The SEC-08 checklist
  points to this.
- A service bug that needs an undeclared port shows as "unreachable", not as an open port. The
  drop counter and `nft list ruleset` in the support bundle make that visible.
- Connection tracking now runs in the namespace for traffic to the appliance only. Transit
  traffic never enters Linux.

## Alternatives considered

- **Narrow the VPP ACL's permit to the appliance to the declared services.** It would drop
  earlier, in VPP. But port forwards and hairpin NAT match the appliance's address before
  translation (ADR-0028), so every forward would need its own permit at the input point, which
  duplicates the NAT compiler's logic. Rejected for now. CoPP (ADR-0041) already limits the
  rate of what is punted to Linux. The session engine (FW-08) can revisit it.
- **Each service restricting itself** (bind addresses, ACLs): this is what happens today. It
  depends on every service getting it right, and a TCP listener is still visible.
- **The Go netlink library (google/nftables)** instead of `nft`: it avoids running a binary,
  but adds a dependency to register and gives no `nft -c` check or readable file for support.
  It can replace `nft` later behind the same engine.

## Addendum 2026-12-27: BFD for OSPF

BFD for OSPF (ENG-01, 2026-12-26) was added without an exposure, so the filter dropped the
neighbors' BFD packets and every session stayed down. The lab check found it.

OSPF's neighbors are learned, not configured, so the exposure cannot name sources as BGP's
does. Instead, the filter lets in UDP 3784 and 3785 (RFC 5881 single hop: control and echo) on
the interfaces of the areas with BFD that form adjacencies; a passive interface gets none.
bfdd itself refuses single-hop packets whose TTL is not 255. The rule's comment is `ospf-bfd`.
