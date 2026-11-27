# ADR-0041: DoS protection v1: zone protection, control-plane policing, NAT forwarding

- Status: accepted
- Date: 2026-11-27
- Deciders: Claude (owner direction: "focus on building the product")

## Context

FW-06 asks for basic DoS protection. Industry practice:

- **Zone protection** (as in Palo Alto zone protection profiles, Fortinet anti-spoofing and
  pfSense "block bogon / private networks" on the WAN): drop packets whose source cannot be
  genuine before any policy. That means:
  - reverse-path filtering (uRPF, RFC 3704);
  - special-purpose sources (RFC 6890);
  - private sources on an Internet-facing interface.
- **Control-plane policing** (CoPP, as on Cisco and Juniper): one rate limit on traffic to the
  device's own services, so a flood toward the firewall cannot starve DNS, DHCP, routing
  protocols or VPN key exchange.
- **SYN-flood protection** and per-source session limits. In VPP, the ACL plugin keeps no SYN
  cookies, and nat44-ed has no per-source session limit. These need the Gencore session plugin
  (FW-08) and are out of scope for v1.

On the lab, pings to the appliance's NAT outside address got no answer. nat44-ed translated the
appliance's own echo reply (new ICMP id). For the same reason it dropped VPN handshakes until
ADR-0040 added identity mappings. ISPs and monitoring commonly ping a WAN address.

## Decision

1. **Zone protection** (`policy.zones[].protection`):
   - `anti_spoofing`: strict or loose uRPF on the input of the zone's interfaces, IPv4 and IPv6.
     DHCP-client interfaces are skipped with a warning: before they have a route, the DHCP
     server's replies would fail the check.
   - `block_bogons`: the RFC 6890 special-purpose source ranges are denied first in the
     interface's input ACL, before the preamble. That covers this-network, loopback, IPv4
     link-local, documentation, benchmarking, multicast and reserved. IPv6 link-local stays
     allowed (NDP).
   - `block_private`: RFC 1918, RFC 6598 and ULA sources. It is off by default because some
     providers use private addresses upstream.
   - The drops show as the built-in hit counter "protection" on the Rules page.
2. **Control-plane policing** (`security.control_plane`): on by default, at 10 000 packets per
   second with a one-second burst.
   - It is VPP's punt policer (policer plugin) on IPv4 and IPv6. It applies to everything the
     data plane hands to the host stack through linux-cp (measured on the lab: 102 drops at a
     5 pps test rate, TCP recovered). Forwarded traffic is not affected.
   - `rate_pps` changes the rate (100–10 000 000); `disabled` turns it off.
3. **NAT forwarding.** nat44-ed forwarding is on whenever NAT is. Outside packets that match no
   translation pass on to the routing and ACL decision instead of being dropped or translated.
   The ACLs are the firewall (ADR-0027): NAT translates, it does not filter. The appliance then
   answers pings on its NAT address. Port forwards (static mappings) and established
   translations are unchanged.
4. **UI.** The zone dialog has a Protection section, the Zones table shows it, and Policy ›
   Defaults has a Control-plane protection card.

## Alternatives considered

- **Bogon filtering by uRPF only**: strict uRPF on a WAN with a default route accepts every
  source, bogons included (the default route covers them). The explicit list is needed.
- **Dropping unmatched outside packets** (nat44-ed default) and adding an identity mapping per
  appliance service: it does not work for ICMP (lab), and every service needs its own mapping.
  NAT would also act as a second, implicit filter that disagrees with the policy.
- **Per-service CoPP classes** (DNS, BGP, IKE separately): better isolation, but it needs
  classifiers in front of the punt path. Revisit when the appliance runs routing protocols at
  scale.

## Consequences

- Spoofed and impossible sources are dropped at the edge. Verified on the lab:
  - a LAN-sourced packet arriving on the WAN is dropped by strict uRPF;
  - a documentation-range source is dropped;
  - a VPN client on the WAN keeps working.
- A flood toward the appliance's own services is capped. With the default of 10 000 pps, a
  LAN generating over 10 000 DNS queries a second to the appliance's resolver would see drops
  (unverified on real traffic; raise `rate_pps` if needed).
- The appliance answers ping on its WAN address.
- Follow-up:
  - SYN-flood and per-source session limits with the session plugin (FW-08);
  - CoPP counters on the System page.
