# ADR-0171: IPv6 multi-WAN with NPTv6

- Status: accepted
- Date: 2026-12-28
- Deciders: Gencore (product owner), Claude (implementation)

## Context

Multi-WAN (DP-18, ADR-0073) pins IPv4 connections to links with gdpi and translates each one
to its link's address with NAT44. IPv6 was not pinned (ADR-0073 §5): it followed the main
table's default route. This was DPI-02's last open item.

IPv6 has no NAT44-style masquerade, and an IPv6 LAN is numbered from one ISP's prefix. A
connection that leaves by another ISP keeps that source. The other ISP drops it (BCP 38
ingress filtering), or routes the reply back by the first ISP.

Industry practice is network prefix translation (NPTv6, RFC 6296) on each additional link:

- pfSense and OPNsense call it "NPt";
- FortiGate does it with NPTv6 virtual IPs;
- Cisco IOS XE has the same translation.

NPTv6 is stateless and checksum-neutral. It maps the LANs' prefix to the link's prefix of the
same length, one-to-one. The LAN hosts keep stable addresses, inbound connections work through
each link's prefix, and no port state is kept.

VPP 26.10 has an `npt66` plugin (Apache-2.0, part of VPP: no new dependency). Its gaps were
found by a spike on the dev VPP (2026-12-28):

1. Its features state no order on their arcs, so they ran wherever load order put them. In the
   spike, `npt66-input` sat before `gfw-input-ip6` by accident, and `npt66-output` before the
   ACLs. A reply has to be translated back before a session lookup sees it. A packet has to be
   matched with its inside source before it is translated.
2. Its bindings cannot be read back: there is no dump message and the CLI omits the interface.
3. For an ICMPv6 error an inside host sends, it rewrites the quoted packet's destination the
   wrong way round: external prefix to internal instead of internal to external.
4. A bulk `VNET_FEATURE_ARC_ORDER` naming a node that is absent (npt66 not loaded) crashes VPP
   at start. The warning's format string has two `%s` and one argument. So the order cannot be
   declared from gdpi.

The agent also needs each link's IPv6 gateway. An ISP's router is normally learned from its
router advertisements (VPP's router discovery, rd_cp, ADR-0079). rd_cp keeps a list of
default routers, but installs each one with `fib_table_entry_update_one_path`. That replaces
the default route's paths, so with two IPv6 WANs the route holds whichever router advertised
last. A route dump also describes an entry by its best source. Once the agent's own
`gencore-static` paths (priority 15) outrank rd_cp's API source (128), the routers cannot be
read back from the FIB.

## Decision

1. **Configuration.**
   - `network.multi_wan.ipv6_prefix` is the prefix the LANs are numbered from: one link's
     prefix, or a unique local prefix. Without it nothing changes: IPv6 follows the main table,
     as before.
   - Each link has:
     - `ipv6_prefix`: the prefix that ISP routes to it (delegated or routed, not its on-link
       prefix);
     - optionally `ipv6_gateway` (global, or link-local on the link's interface). Empty: the
       router of its router advertisements.
   - Validation:
     - prefixes are /16 to /64, with no host bits;
     - the link prefixes are distinct and of the LANs' prefix's length (NPTv6 is
       one-to-one);
     - a link prefix overlaps the LANs' prefix only by being it;
     - an IPv6 static default route is refused when `multi_wan.ipv6_prefix` is set, as the
       IPv4 one is.
2. **A link carries IPv6** (`Up6`) when it has a prefix and a gateway, and either the LANs'
   prefix is its own or VPP has npt66. It then gets:
   - an IPv6 default route in its table (the table id already used for IPv4) via the
     gateway, resolved in the main table;
   - its path of the main table's IPv6 default route, with its tier and weight. gdpi
     recognises Internet flows by that route, and without gdpi IPv6 still flows, spread by
     the FIB;
   - unless its prefix is the LANs' prefix, an NPTv6 binding on its interface: internal is
     the LANs' prefix, external the link's.

   The links' zone gets `::/0` (ADR-0027 §2), as it gets `0.0.0.0/0`. The link status API
   reports each link's IPv6: whether it carries IPv6, why not, its prefix, whether it is
   translated, its address and gateway.
3. **gdpi pins IPv6 like IPv4** (API 0.17.0):
   - the link entry has `up6`, and gdpi locks the link's IPv6 table;
   - a flow is an Internet flow when its destination resolves in the main IPv6 table to the
     IPv6 default route's load-balance;
   - the rendezvous pick, policy routes and failover consider only links usable for the
     flow's family (`up && (IPv4 || up6)`);
   - the pinned direction is routed in the link's IPv6 table;
   - connections that come in by a link reply by it, which is what makes inbound connections
     through a translated prefix work;
   - policy routes keep IPv6 prefixes when `multi_wan.ipv6_prefix` is set.
4. **VPP patch 0017 (npt66).**
   - Order, stated on npt66's own features, which tolerate absent nodes:
     - `npt66-input` runs before SFDP, gfw, the ACLs, shallow reassembly, flowprobe and gdpi;
     - `npt66-output` runs after the ACLs, gdpi, gsteer, gshape and flowprobe.

     The firewall, the analytics and the IPFIX records all see the inside address.
   - The inner ICMPv6 rewrite of outbound errors is fixed.
   - `npt66_binding_dump` is added (npt66 API 0.0.2).
   - The per-call debug log of `npt66_binding_add_del` is dropped.

   npt66 joins the allowlist, the installer and the dev VPP.
5. **VPP patch 0018 (rd_cp).**
   - Each router gets its own default route path, as RFC 4861 §6.3.6 keeps a default router
     list. The removal already took out only its own path.
   - `ip6_nd_default_router_dump` lists the routers: interface, address, lifetime left. The
     agent reads them as `RARouters`, the lowest address per interface.
   - Without the patch, the dump is unknown and no routers are read, so a link then needs
     `ipv6_gateway`.

## Alternatives considered

- **No translation; IPv6 only by the link whose prefix the LANs have.** This is what IPv6
  did before: no use of the other links, and no failover for IPv6. Rejected as the end state;
  it remains the behaviour without `multi_wan.ipv6_prefix`.
- **Number the LANs from every ISP's prefix (multiple prefixes, RFC 7157) and steer by source
  address.** Hosts pick the source, so the firewall cannot balance or fail over. Hosts keep
  using a dead ISP's prefix until its router advertisements are deprecated (minutes). It needs
  delegated prefixes from every ISP and source-specific routing. This is industry practice
  only for networks without a firewall in the path. Rejected.
- **NAT66 with masquerade (stateful, port-translating).** VPP has none. It breaks the
  end-to-end addressing NPTv6 keeps and keeps per-connection state. RFC 6296 exists so that it
  is not needed. Rejected.
- **Declare npt66's order from gdpi (`VNET_FEATURE_ARC_ORDER`).** It crashes VPP when npt66 is
  not loaded (Context 4). Rejected for the order on npt66's own features.
- **Read RA routers from the main table's API-source routes.** That fails once the agent's own
  paths exist (Context). The agent would also miss all but one router. Rejected for 0018's dump.

## Consequences

- IPv6 multi-WAN works on the dev VPP with npt66 built from v26.10 and patch 0017
  (`TestLiveWANIPv6`, 2026-12-28):
  - weights 3:1 over 200 connections (145 by isp1, 55 by isp2, none failed);
  - connections keep their link;
  - a policy route by source port pins to isp2;
  - eight connections in by isp2's translated prefix are answered by isp2, though the main
    table prefers isp1;
  - a LAN host's port unreachable reaches the sender translated (0017's inner rewrite);
  - when isp2 fails, its connections move to isp1 and new ones use isp1 only.

  `TestWANIPv6` covers the compile, a VPP without npt66, an RA-learned gateway and removal.
  Patch 0018 is checked only by compiling against v26.10's sources with all patches applied.
  rd_cp is part of libvnet, which is rebuilt only in CI. Its lab check, two IPv6 WANs learning
  routers by RA, is open under DPI-02.
- RFC 6296's checksum neutrality changes the subnet word of a /48 and shorter. A host
  2001:db8:a::10 leaves isp2 as 2001:db8:b:fffe::10. That is by design, and inbound
  connections use that address.
- **Limits** (admin guide):
  - The link prefixes are static. A link whose ISP delegates a changing prefix needs a new
    configuration when it changes. Following a delegated prefix as the external prefix is a
    follow-up.
  - Health checks probe IPv4. A link whose IPv6 alone fails keeps carrying IPv6.
  - An ICMPv6 error a LAN host sends to a remote beyond the default route is a new flow to
    gdpi, so it is spread like any other flow, not bound to the connection it is about. IPv4
    has the same limit.
  - The external prefix must be routed to the link. An on-link prefix would need proxy
    neighbour discovery for the translated addresses.
- ADR-0073 §5 ("IPv6 is not pinned") is superseded by this ADR for configurations with
  `multi_wan.ipv6_prefix` (addendum there).
