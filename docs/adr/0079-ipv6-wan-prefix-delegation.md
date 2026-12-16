# ADR-0079: IPv6 on the WAN and prefix delegation with VPP's own clients

- Status: accepted
- Date: 2026-12-16
- Deciders: Claude (contractor team); delivery plan M1 (DP-06 L3 features)

## Context

LAN clients get IPv6 from router advertisements (ADR-0074) and DHCPv6 (ADR-0078), but only on
interfaces with static IPv6 addresses. Residential and most business ISPs give IPv6 dynamically:

- the WAN learns its default router from the ISP's router advertisements, and an address by
  SLAAC or DHCPv6 (IA_NA), or none (only a link-local address);
- the customer's networks come from **DHCPv6 prefix delegation** (IA_PD, RFC 8415): a /48 to
  /64, usually a /56, which can change when the line reconnects.

Every firewall in the class supports this: OPNsense and pfSense ("DHCPv6" WAN with "prefix
delegation size", LAN "Track interface" with a prefix ID), MikroTik (DHCPv6 client with a pool,
`from-pool` addresses), Fortinet and Palo Alto (delegated prefix with a subnet ID per interface).

The spike (2026-12-16, dev VPP 26.10) showed:

- VPP consumes router advertisements in its own ND code (`icmp6-router-advertisement`) and does
  not pass them to linux-cp. A Linux client (dhcpcd, the kernel's SLAAC) in the data-plane
  namespace therefore never sees the ISP's router.
- VPP has complete in-tree control planes (Apache-2.0):
  - `rd_cp`: `ip6_nd_address_autoconfig` gives SLAAC addresses and default routes from RAs;
  - `dhcp6_ia_na_client_cp`: `dhcp6_client_enable_disable` takes a DHCPv6 address;
  - `dhcp6_pd_client_cp`: `dhcp6_pd_client_enable_disable` takes a prefix into a named prefix
    group, and `ip6_add_del_address_using_prefix` gives an interface an address made of the
    group's prefix and a suffix.

  Against Kea as the ISP, the WAN got a SLAAC address, a DHCPv6 address and `::/0` via the
  ISP's link-local router. The /56 was delegated, and the LAN interface took
  `<prefix>:1::1/64` by itself.
- VPP does not send router advertisements of its own unless configured (`send_radv` is off by
  default), so enabling IPv6 on the WAN does not announce the appliance there.

## Decision

1. **WAN:** `interfaces[].ipv6_client` (Ethernet interfaces, VLANs and bonds in the default
   table). It always enables `rd_cp` with default routes: SLAAC when the ISP's prefixes allow
   it, and the default route from its router advertisements. `dhcpv6_address` adds the DHCPv6
   address client and `prefix_delegation` the PD client. The interface's name is the prefix
   group.
2. **LAN:** `interfaces[].ipv6_delegated {from, subnet_id}` gives the interface the /64 number
   `subnet_id` of the prefix delegated to `from` (address `<prefix>:<subnet_id>::1/64`). VPP
   renumbers it when the delegation changes. Subnet IDs must be unique per WAN and fit the
   delegated size (a /56 has 256: 0–255). A larger ID would overlap the prefix bits, so the
   status shows the address actually held.
3. **Reconciliation** (ADR-0026):
   - Readback takes the DHCPv6 clients from `show dhcp6 clients` and `show ip6 pd clients`, and
     the prefix-group addresses from `show ip6 addresses`. VPP has no dump call for them, so
     this is the CLI, as for capture.
   - `rd_cp` has no readback at all. The adapter remembers what it set during a connection, and
     a new connection reports the setting as unknown, so the reconciler asserts the desired
     value once. That is safe because enabling twice and disabling when off are both no-ops in
     VPP (checked in `rd_cp.c`).
   - The DHCPv6 DUID is VPP's own: a DUID-LL from the first Ethernet NIC in its hardware table,
     the same NIC after every restart, so the ISP keeps the delegation. The agent does not set
     one: VPP 26.10's `dhcp6_duid_ll_set` copies the message pointer instead of the DUID (found
     in the live test: the ISP saw random bytes).
   - Addresses that these clients put on an interface are not the reconciler's: Diff leaves the
     IPv6 addresses it did not configure alone on interfaces with a client or a delegation.
     Turning a client off makes VPP remove its addresses.
4. **Firewall and router advertisements follow the live prefixes:**
   - The WAN's zone owns `::/0` (the Internet), as for the multi-WAN links.
   - The learned addresses of client and delegated interfaces are a compile input (like learned
     routes, ADR-0048). They join their zone's address set, the appliance's own addresses (the
     preamble) and, for delegated interfaces, the router advertisement's prefixes.
   - The agent reads those addresses every 5 s and re-applies when they change. A new
     delegation reaches the firewall and the LAN's clients within seconds, and the previous
     prefix is withdrawn in the advertisement (RFC 7084 L-13).
5. **Scope of the first version:**
   - DHCPv6 subnets (ADR-0078) only on static prefixes.
   - The DNS servers in a delegated interface's advertisement default to none: clients keep the
     IPv4 resolver from DHCPv4. An explicit IPv6 DNS server can be set.
   - No PPPoE WAN (IPv6CP), and the default table only.

## Alternatives considered

- **dhcpcd or the kernel in the data-plane namespace:** these are the usual Linux clients and
  ADR-0051 runs pppd the same way. Rejected: router advertisements never reach the namespace
  (point 1 of the spike), and punting them would also need the agent to copy kernel addresses
  and routes into VPP and keep both sides consistent. VPP's own clients put the addresses and
  routes where the traffic is.
- **Agent-side DHCPv6 client (Go):** full control and testable, but a third DHCPv6
  implementation to secure and maintain beside Kea and VPP. Revisit if VPP's clients prove
  unreliable in the field (renewals, reconfigure, ISP quirks).
- **Static configuration only:** what the product had; it does not work on ISPs with dynamic
  prefixes, which is most of them.
- **NPTv6 or NAT66** for stable LAN prefixes: rejected as the default (RFC 7084 expects
  delegated prefixes on the LAN); can be added later for multi-WAN IPv6.

## Consequences

- A WAN with a dynamic IPv6 line and LANs numbered from the delegated prefix work without static
  IPv6 configuration. Renumbering is followed within seconds.
- The DHCPv6 and PD clients are VPP's: their timers and retransmissions are not ours to tune.
  `TestLiveIPv6WAN` covers the exchange, a LAN client's SLAAC address in the delegated prefix, the
  firewall both ways, an agent restart and turning it off, against Kea as the ISP; renumbering is
  covered by `TestIPv6Delegation` on the fake data plane.
  Field behaviour with real ISPs (Reconfigure, very short lifetimes) is unverified.
- Upstream, disabling `rd_cp` on one interface removed the SLAAC addresses and RA default routes
  of every interface (`rd_cp.c` walked its whole pools): with two IPv6 WANs, turning one off cut
  the other until its router advertised again. The carried patch
  `dataplane/patches/0008-ip6-nd-rd-cp-remove-only-disabled-interface-entries.patch` limits the
  removal to the disabled interface. rd_cp is in libvnet, so the fix is built in CI, not tried
  out of tree.
- The appliance's own IPv6 traffic over a client WAN (updates, DNS forwarding, NTP from the
  data-plane namespace) is not covered yet: the learned default route is VPP's (FIB source API),
  and the agent mirrors only static routes into the namespace's kernel. Traffic forwarded for the
  LANs is unaffected.
- Follow-ups: DHCPv6 subnets on delegated prefixes, the resolver on delegated interfaces, the
  appliance's own IPv6 over a client WAN, IPv6 over PPPoE, and IPv6 multi-WAN (DP-06, DP-13,
  DP-18).
