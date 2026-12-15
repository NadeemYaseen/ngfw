# ADR-0074: IPv6 router advertisements from the agent, on the linux-cp devices

- Status: accepted
- Date: 2026-12-15
- Deciders: Claude (contractor team); delivery plan M1 (DP-06 L3 features)

## Context

The data plane routes and filters IPv6 (zones, forwarding, DPI and IDS work on both
families), and interfaces take IPv6 addresses. LAN clients nevertheless had no way to use IPv6:
nothing told them a router existed. Hosts learn their IPv6 default router, on-link prefixes and
SLAAC addresses only from router advertisements (RFC 4861, RFC 4862), and Android learns DNS
servers only from the RDNSS option (RFC 8106; it has no DHCPv6 client). Every firewall in the
class (FortiGate, pfSense and OPNsense with radvd, MikroTik) sends RAs per LAN interface with
RDNSS and DNSSL.

Findings on the dev VPP 26.10 (2026-12-15):

1. VPP's own RA (`ip6 nd`, `sw_interface_ip6nd_ra_config`/`_prefix`) has no RDNSS or DNSSL
   option.
2. Left unconfigured, VPP sends no RAs (counter stays 0) and punts router solicitations
   (`icmp6-router-solicitation` → `ip6-punt`). With a linux-cp pair, the punt reaches the
   pair's device in the data-plane namespace.
3. The linux-cp device and the VPP interface share the MAC, so the kernel's link-local
   address (EUI-64) is VPP's: an RA sent from the device names a router address VPP answers.
4. Under a zone policy the ACL preamble passes neighbor discovery (ICMPv6 133–137) both ways,
   but traffic to the appliance's link-local address fell to the default action: the zone's
   address set held only the interface's global prefixes.

## Decision

1. **Configuration:** `network.router_advertisements[]`, one entry per Ethernet-like interface
   (interface, VLAN, bond, bridge) with a global IPv6 address:
   - `mode`: `slaac` (default; /64 prefixes carry the autonomous flag) or `router-only`
     (on-link prefixes only, for statically addressed clients);
   - `prefixes`: default the interface's IPv6 prefixes; each must lie inside one; SLAAC needs
     at least one /64;
   - `dns` (RDNSS, up to 3): default the interface's first IPv6 address when the resolver
     listens on the interface; `search_domains` (DNSSL, up to 4);
   - `priority` (RFC 4191 default router preference), `interval` (MaxRtrAdvInterval, 4 s to
     1800 s, default 600 s).
2. **Sender in the agent** (`agent/internal/radv`), one loop per interface, on a raw ICMPv6
   socket in the data-plane namespace bound to the interface's linux-cp device (the wanmon
   pattern, ADR-0073 §2):
   - RFC 4861 timing: the first three adverts at most 16 s apart, then random between
     0.33 × and 1 × the interval; solicitations (code 0, hop limit 255) answered after a random
     delay up to 500 ms and never within 3 s of the previous advert; multicast to all nodes.
   - Router lifetime 3 × the interval (at most 9000 s); prefixes valid 24 h, preferred 4 h
     (radvd's defaults: a renumbered prefix leaves the clients within a day); RDNSS and DNSSL
     lifetimes equal the router lifetime.
   - The MTU option is sent when the interface MTU is not 1500.
   - A changed interface starts over with its initial adverts and carries its removed prefixes
     with zero lifetimes in them; a removed interface sends three final adverts (router lifetime
     0, prefixes deprecated). An agent restart sends no final adverts: clients keep their router.
3. **What is advertised follows the applied configuration:** the renderer compiles the list
   (only interfaces that are up and have their linux-cp device) and publishes it when VPP has
   converged; the server polls it each second.
4. **IPv6 link-local addresses belong to the interface's own zone** in the intra-zone ACL piece
   (both directions): a client reaches its router's link-local address as it reaches the
   interface's global address. A link-local source opens no other zone.
5. **No DHCPv6 server yet.** Managed (M flag) and stateful addressing need Kea's DHCPv6 server;
   SLAAC with RDNSS covers Windows 10 1703+, macOS, iOS, Android and Linux. DHCPv6 and prefix
   delegation from the ISP (DHCPv6-PD on the WAN) are follow-ups in DP-06.

## Alternatives considered

- **VPP's RA:** no RDNSS, so Android clients on an IPv6 network would have no IPv6 DNS server
  (finding 1). Its configuration API would also need new bindings (ip6_nd) and readback for no
  gain.
- **radvd as a separate process:** licensed acceptably (BSD-style), but a daemon, a config
  renderer, a systemd unit and a sandbox profile for about 300 lines of protocol code, and its
  state (the advertised list) would be a file away from the renderer that knows when an
  interface is ready.
- **Kea:** has no router advertisements.

## Consequences

- LAN clients get IPv6 with SLAAC, a default route and DNS; the live test (TestLiveRA) checks
  the address, the route, the router's answer under a zone policy, a solicitation answered with
  RDNSS and DNSSL through VPP's punt, and the route going when the entry is removed.
- The agent needs CAP_NET_RAW in the data-plane namespace (it already has it for wanmon).
- Follow-ups (DP-06): DHCPv6 server (managed/other flags), DHCPv6-PD client on the WAN with the
  delegated prefix split onto the LAN interfaces, RA guard on bridges.
