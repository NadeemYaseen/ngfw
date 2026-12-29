# ADR-0176: Filtering bridges, and no ACL plugin on a BVI's L2 path

- Status: accepted
- Date: 2026-12-28
- Deciders: Gencore (product owner), Nadeem Yaseen (contractor), Claude

## Context

A bridge (ADR-0047) is one segment. Traffic between two of its members is switched by VPP's
bridge domain and never reaches the BVI, so the zone ACLs (ADR-0027) do not see it. DP-05 asks for
a filtering bridge: firewall policy on traffic inside the segment.

Industry practice:

- a transparent firewall filters between bridge ports (Linux br_netfilter, pf on a bridge,
  OPNsense/pfSense filtering bridges);
- in zone-based firewalls, traffic between two ports of one zone is intra-zone traffic, decided
  by the zone's own rules and the intra-zone default (PAN-OS, FortiGate).

The VPP ACL plugin can filter on an interface's L2 path. Binding an ACL to an interface turns on
its features on both the L3 arcs and the L2 arcs.

Testing this on the dev VPP (2026-12-28) found a defect in shipped 0.0.2. A BVI carries the
bridge's zone ACLs, so the ACL plugin's L2 input feature also runs on the BVI. That is the path
by which the appliance sends packets into the bridge: its own packets, and routed packets that
the BVI's output ACL has already judged. The BVI's input ACL judged them a second time, as if they
entered the appliance. With the zone's intra-zone action deny, a host could not ping the bridge
address: the echo reply was dropped. New routed connections into the bridge, such as a port
forward to a host on it, were dropped the same way.

## Decision

1. **`network.bridges[].filtering`** (default off). Traffic switched between the bridge's
   members is judged like traffic between two interfaces of the bridge's zone:
   - the zone's own rules (from the zone or any, to the zone or any), in policy order;
   - then the zone's intra-zone action (allow when unset).
2. **The member ACLs.** Each member gets an input ACL and an output ACL (`gc:in:<member>`,
   `gc:out:<member>`), bound on its L2 path:
   - **Input** (from the member's host): the preamble, then the rules with their destinations
     narrowed to the segment, then the intra-zone action for destinations in the segment.
   - **Output** (to the member's host): the same, with the sources narrowed to the segment.
   - Everything else ends in a plain permit (origin `routed`): it is routed through the BVI,
     whose ACLs judge it.
   - Allows are `permit+reflect` at both points, so each member holds the session of a
     connection it let through and the replies pass (ADR-0027 §1).
3. **The segment** is what lies on the bridge's link:
   - the BVI's connected subnets, including a delegated IPv6 prefix;
   - IPv6 link-local addresses, the IPv4 broadcast address, and multicast.

   A bridge with no address routes nothing, so its segment is everything.
4. **Refused:**
   - a filtering bridge outside a zone (`dataplane.bridge_filter_zone`);
   - a filtering bridge addressed by DHCP or by the ISP's router advertisements
     (`dataplane.bridge_filter_dhcp`), because its subnet, which tells switched traffic from
     routed traffic, is not known when the policy is compiled.

   A rule between the zone's members that names applications or an IPS profile is applied by
   addresses and services only, with a warning (`dataplane.bridge_filter_l3`): gdpi and
   inspection are on the L3 path.
5. **No ACL plugin on a BVI's L2 path** (the fix). After binding a BVI's ACLs, the renderer
   turns off the plugin's four L2 features on it (`acl-plugin-{in,out}-ip{4,6}-l2`), using
   VPP's `feature_enable_disable`. The plugin's own bookkeeping stays paired: before a binding
   changes, the features it had turned on are restored. The read-back checks them with
   `feature_is_enabled`. A BVI with one of them on reads as unbound, and the reconciler binds it
   again.

## Alternatives considered

- **Per-member zones (L2 zones, as PAN-OS).** The zone pair would need the egress member, which
  the L2 input path does not know before the MAC lookup, and the address-based zone sets
  (ADR-0027 §2) cannot tell hosts of one subnet apart. Rejected for now. Address objects in the
  zone's own rules give per-host policy inside the segment.
- **Filtering inside gfw v2 (SFDP).** v2 runs on the L3 path only. The member ACLs work under
  both engines, because v2's cut (ADR-0130) only touches L3 zone interfaces.
- **Keep the BVI's L2 features and permit the appliance's own sources in its input ACL.**
  Rejected: routed traffic into the bridge would still be judged as if it came from the bridge.

## Consequences

- Verified on the dev VPP (TestLiveBridge):
  - with intra-zone deny, the hosts on two members no longer reach each other but reach the
    bridge address;
  - a rule from the zone to itself lets one host ping the other, and not the reverse;
  - turning filtering off switches freely again.

  The live firewall and conformance suites pass.
- Traffic inside a filtering bridge gets no flow records, DPI or IDS. Those run on the L3 path.
- ARP and other non-IP frames pass the member ACLs: the plugin filters IP only.
- Task DP-05. ADR-0047 gets an addendum.
