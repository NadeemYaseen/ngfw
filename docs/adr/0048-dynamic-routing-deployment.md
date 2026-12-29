# ADR-0048: Dynamic routing on the appliance (FRR deployment, NAT, zones)

- Status: accepted
- Date: 2026-11-27
- Deciders: Claude (owner direction: "focus on building the product")

## Context

BGP and OSPF have been in the appliance document (`network.routing`) and in the FRR renderer
(ENG-01, ADR-0011) since the start. On a real appliance they did not work:

1. The installer did not install FRR.
2. With FRR installed, a BGP peer on the NAT outside interface could not connect. Its SYN to TCP
   179 on the NAT address met nat44-ed with no session and was answered with an ICMP error.
3. With an identity mapping for TCP 179, nat44-ed still answered every TTL-1 packet with ICMP
   time-exceeded before looking at its destination. eBGP sends with TTL 1 unless multihop is
   configured, so a peer's packets for the router's own address were dropped. This is a VPP
   defect: a packet for a local address is delivered, not forwarded.
4. With the session up, the firewall denied traffic to the learned prefixes. A zone's address
   set came only from connected and static routes, so a BGP-learned prefix (or a BGP-learned
   default route) belonged to no zone.
5. A commit that changed only the routing failed: Suricata's configuration check (`suricata -T`
   with the ET Open ruleset) ran on every commit, needed more than the 30-second validator
   timeout on a 4 GB appliance, and was killed.

## Decision

1. **FRR runs in the data-plane namespace**, like Kea and Unbound. The installer installs the
   Debian package, adds a systemd drop-in (`NetworkNamespacePath`, after `vpp.service`), enables
   `bgpd` and `ospfd`, and leaves the unit stopped until routing is configured. The rendered
   `frr.conf` is readable by the `frr` group. Routes FRR installs there reach VPP through
   linux-cp (linux-nl). After a VPP restart the agent restarts FRR with Kea and Unbound.
2. **BGP through NAT**: when BGP has neighbors, each IPv4 address of a NAT outside interface gets
   an identity mapping for TCP 179, as IKE and WireGuard already do (ADR-0040, ADR-0042).
3. **VPP patch `0001-nat-deliver-ttl1-to-local-address`**: nat44-ed out2in skips its TTL-1 check
   when the destination resolves to a receive DPO (a local address). The extra FIB lookup runs
   only for TTL-1 packets. It is to be submitted upstream (Apache-2.0); until a build with the
   patch is installed, an eBGP peer on a NAT outside interface must use `ebgp-multihop 2` or GTSM
   on its side.
4. **Learned routes join zones.** The agent reads the BGP and OSPF routes from the namespace's
   kernel tables (`ip -j route show proto bgp|ospf`, both families) every 30 s. Each prefix joins
   the zone of its egress interface, unless a connected or static route names the same prefix.
   When they change, the ACLs are recompiled and replaced in place. A zone that learns more than
   1000 prefixes (a large BGP table) owns the whole remaining address space instead, as with a
   default route, so the ACLs stay small; the commit reports a warning.
5. **Unchanged engines are not re-validated.** An engine whose rendered files equal those on disk
   was validated when they were applied, so its validator is skipped. Engines may also declare a
   longer validation timeout; Suricata's is 3 minutes.

## Alternatives considered

- **Passive BGP on the appliance** (only the peer connects). This does not help: the peer's TTL-1
  packets are dropped by nat44-ed all the same.
- **GTSM (`ttl-security hops 1`) by default.** It needs the peer to configure it too; most ISPs
  do not by default. It remains a sensible option to expose later.
- **Zone membership looked up per packet from the FIB.** This would need a new data-plane
  feature (gfw v2, FW-08). The ACL compiler stays prefix-based for stage 1.
- **Reading routes from FRR (`vtysh … json`).** That couples the agent to FRR's JSON, which
  changes between releases. The kernel table is FRR-agnostic and is what linux-cp copies.

## Consequences

- Verified on the lab (VPP 26.10, FRR 10.3 on both sides):
  - FRR starts in the namespace;
  - the commit applies in under a second;
  - the session establishes with the peer at TTL 2;
  - the learned 172.31.99.0/24 is in VPP's FIB (`lcp-rt-dynamic`);
  - the peer learns the appliance's LAN;
  - within one refresh the prefix joins the wan zone, and a LAN client reaches it through the
    firewall and NAT.
- The VPP patch passes a syntax check against the v26.10 headers. It is not yet verified on a
  running build: that needs the CI VPP build (`dataplane.yml`).
- Routes learned in VRFs other than the default are not read (FRR runs BGP and OSPF in the
  default VRF).
- Follow-up: Network › Routing page with neighbor status (UI-03).

## Addendum 2026-12-02: OSPF hits the same NAT defect

OSPF on the lab's NAT outside interface stayed in ExStart. Hellos are multicast and do not pass
through nat44-ed. The database exchange that follows is unicast to the neighbor's address with
TTL 1, and nat44-ed answered it with ICMP time-exceeded (traced). The VPP patch of decision 3
covers this too. OSPF on interfaces without source NAT is not affected.

## Addendum 2026-12-02: the VPP patch verified on the lab

The NAT plugin was built from the v26.10 sources with patch 0001, out of tree against the
v26.10 vpp-dev package (a throwaway build, since the full VPP build does not fit on the dev
box), and installed on the lab appliance in place of the packaged `nat_plugin.so`. With the
patch:

- BGP is Established with the peer using single-hop eBGP (TTL 1, no multihop);
- OSPF on the NAT outside interface reaches Full (it stayed in ExStart without the patch);
- the learned routes (one BGP, one OSPF) are in VPP's FIB and the wan zone, and a LAN client
  reaches both networks.

The guide's advice to set `ebgp-multihop 2` on the peer applies only until an appliance runs a
data plane built with the patch (the CI build).

## Addendum 2026-12-28: learned routes leave with their interface

The routing interop test against BIRD (QA-03, ADR-0178) found routes left behind. When an
interface carrying FRR's routes leaves the configuration, the renderer deletes its linux-cp pair.
The kernel then drops its routes over the pair's tap, but linux-cp no longer knows the tap when
those messages arrive. VPP kept its copies as unresolved entries that dropped the prefixes.

Deleting a pair now also deletes linux-cp's routes, in every table, whose paths all leave
through that interface (`lcpRoutesVia`, with linux-cp's FIB source, as `settleKernelRoutes`
does). A route with a path through another interface is left to linux-cp, which still gets the
kernel's update for it. `TestLiveRoutingInteropBIRD` removes the WAN interface while FRR holds an
OSPF route over it and checks that the route leaves VPP.
