# ADR-0027: Compiling the zone policy onto the VPP ACL plugin (gfw stage 1)

- Status: accepted
- Date: 2026-11-25
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

ADR-0003 stage 1 compiles the zone policy (FW-01) into VPP's stock `acl` plugin. The plugin
attaches ordered ACLs to interfaces, in the input or output direction. A `permit+reflect` match
creates a session for the connection. Zones, address objects and rule order are ours to
compile.

We measured the plugin on our VPP 26.10 build (`tools/vpp-dev`), with two hosts routed through
VPP:

- **Sessions are per interface.** A session created on interface A only matches return traffic
  in the opposite direction on A. With `permit+reflect` on A's input and `deny` on B's input,
  replies arriving on B were dropped.
- **Enforcing at both points works.** Use `permit+reflect` both on the input of the source
  zone's interface and on the output of the destination zone's interface. Each side then holds
  its own session, replies match on both sides, and new connections in the reverse direction
  are refused. Verified for ICMP and TCP (allowed port passes, other port blocked).
- **Input ACLs also filter traffic addressed to VPP itself**, for example a ping to the
  gateway address.

## Decision

1. **Two-point enforcement.** Every owned, zoned interface gets two ACLs, `gc:in:<interface>`
   and `gc:out:<interface>`.
   - The input ACL holds the rules whose `from` matches the interface's zone. The interface
     identifies the source zone, and the destination zone is identified by destination
     address.
   - The output ACL holds the rules whose `to` matches the interface's zone. The interface
     identifies the destination zone, and the source zone is identified by source address.
   - Allow rules become `permit+reflect` at both points, and deny rules become `deny`.
   - Both lists keep the policy order, so first-match picks the same rule at both points.
2. **Zone address sets come from the routing table, by longest prefix match.** For each VRF
   table, the compiler builds a table that maps prefixes to zones from:
   - each interface's connected subnets;
   - static routes, by egress interface or by the connected subnet holding the next hop;
   - the default route, which gives "everything else" to the zone of its egress interface.

   A zone's set is its prefixes minus the more specific prefixes of other zones, split into
   disjoint CIDRs. That is what lets "LAN → WAN" exclude a DMZ subnet.

   Routes learned dynamically (BGP, OSPF) are not known at compile time. They count towards
   the zone of the covering static or default route. This is documented as a stage-1 limit.
3. **Spoofed sources.** Identifying the source zone at output by source address only narrows
   what the input check already allowed. The input check uses the real ingress interface, so a
   spoofed source cannot gain access. uRPF on zoned interfaces (DP-06) removes even that
   narrowing.
4. **Per-interface preamble** before the rules:
   - permit traffic to and from the appliance's own addresses (filtering local services is the
     management plane's job, SEC-04);
   - permit ICMPv6 neighbour discovery (types 133–137);
   - permit DHCP (UDP 67/68);
   - permit link-local multicast (224.0.0.0/24, ff02::/16), for routing protocols.
5. **Order inside each ACL:** preamble, then rules (enabled only, in policy order), then the
   zone's intra-zone action, then `defaults.inter_zone_action`. An interface in no zone gets
   only the rules with `from`/`to` `any`, then the default, as the appliance validator already
   tells the operator (`pol.unzoned_interface`).
6. **Features stage 1 cannot enforce are refused, not ignored.**
   - **Errors, which block the commit:** a rule using apps, users, a schedule or an IPS
     profile, and FQDN or geo address objects (FW-04). Enforcing such a rule without that
     part would allow more than the operator wrote.
   - **Warnings:**
     - `reject` is enforced as `deny`;
     - logging, capture profiles, rate limits and DSCP have no effect yet (FW-05, CAP-01,
       DP-08);
     - with a DHCP-addressed interface, traffic the appliance itself originates there is not
       covered by the preamble.
7. **Reconciliation.** ACLs are a new object kind in the ADR-0026 reconciler.
   - Changed ACLs are replaced in place (`acl_add_replace` on the existing index), which is
     atomic. A one-rule change touches only the ACLs of the interfaces in the affected zones.
   - A new interface gets its ACLs bound before it is brought up, so it never forwards
     unfiltered.
   - ACL ownership is by the `gc:` tag.

## Alternatives considered

- **Input-only or output-only enforcement.** We measured that replies are dropped at the
  second interface, because its sessions are separate.
- **Allowing replies by TCP flags (stateless "established").** It is spoofable, and it has no
  answer for UDP or ICMP.
- **Building on SFDP now.** That is gfw v2 (ADR-0003 stage 2, FW-08). It is still planned for
  Phase 4, and stage 1 keeps the same policy model.

## Consequences

- Each permitted connection uses two sessions, one per interface, so the session budget is
  halved against the plugin's table size. This counts towards the Phase-1 concurrent-session
  target and is measured in DP-03.
- Policy semantics depend on the routing-derived zone sets. Commit problems point out
  ambiguous prefixes, such as the same subnet on interfaces of two zones.
- The conformance suite (FW-07) runs against this compiler first and later against gfw v2.

## Addendum 2026-12-03: ICMP errors pass the preamble

The FW-07 conformance suite showed that ICMP errors about allowed flows were dropped. The ACL
plugin's sessions match a flow's own packets; the error about a flow is a separate packet that
matches no session and fell to the default deny. That broke:

- path-MTU discovery, since "fragmentation needed" and IPv6 "packet too big" never arrived, so
  TCP stalled over links with a smaller MTU (PPPoE, tunnels);
- traceroute from inside networks (time exceeded);
- port-unreachable answers to allowed UDP flows.

The preamble of every interface ACL, in both directions, now permits the ICMP error types:

- IPv4: destination unreachable (3), time exceeded (11), parameter problem (12);
- IPv6: destination unreachable (1), packet too big (2), time exceeded (3), parameter problem (4).

An error cannot open a session, and permitting error messages where a firewall cannot tie
them to their flow is the established practice. The ACL plugin cannot read the embedded
header, so the session engine (FW-08) will add that check (an error is accepted only for a
flow it has). The conformance suite has a case for it.

## Addendum (2026-12-23): TCP state starts with a SYN

The ACL plugin creates a session from **any** packet a permit+reflect rule matches. A stray ACK,
SYN-ACK, RST or FIN to a published server therefore opened a session, and so did a segment of a
connection the appliance had never seen. The FW-07 packet crafter found this: a crafted ACK to a
published port reached the LAN host.

Stateful firewalls open TCP state only on an initial SYN:

- pf's default is `flags S/SA keep state`;
- Linux conntrack does the same with `nf_conntrack_tcp_loose=0`;
- commercial firewalls drop "non-SYN without session" packets by default.

The compiler now does the same:

- **TCP service:** an allow rule's TCP entry matches only SYN without ACK (`tcp_flags_mask`
  SYN|ACK, `tcp_flags_value` SYN). Other segments of known connections hit their session
  before the ACL.
- **All protocols:** an allow rule for every protocol is preceded, for the same addresses, by
  that TCP entry and a deny of the remaining TCP. TCP segments without a session therefore
  cannot reach the rule.
- **Unchanged:** stateless permits (link-local, DHCP, ICMP errors, host traffic of the
  appliance) and deny rules.

Consequences:

- A TCP connection whose session is gone has to reconnect. This happens after a data-plane
  restart, or after 24 hours idle, the plugin's established timeout. Most applications and BGP
  reconnect by themselves.
- Hit counters are per rule, so the extra entries do not change them.
- The QoS class of an allow rule is not put on its deny entry.
- The conformance suite checks it: a crafted ACK, SYN-ACK, RST or FIN-ACK from the WAN reaches
  no LAN host, including the ACK to a published port, and the control case (the SYN-ACK of
  the LAN host's own SYN) does.
