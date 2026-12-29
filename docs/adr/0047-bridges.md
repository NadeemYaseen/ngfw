# ADR-0047: Bridges in the data plane

- Status: accepted
- Date: 2026-11-27
- Deciders: Claude (owner direction: "focus on building the product")

## Context

The appliance document models bridges (`network.bridges`: a name, members that are ports, VLANs
or bonds, and the usual IP settings), and validation keeps members exclusive and address-less.
The renderer refused them. Small sites often want several firewall ports to form one LAN
segment, for example a few devices plugged directly into the appliance, or a VLAN and a port
joined into one network.

VPP has L2 bridge domains with a routed interface (BVI, a loopback in the domain). Its bridge
domains carry a tag, like ACLs and interfaces do.

## Decision

1. **A bridge is a tagged bridge domain (`gc:<name>`) and a loopback BVI** tagged with the
   bridge's name. The BVI is the interface that the rest of the configuration sees: it has the
   bridge's addresses, zone, ACLs and linux-cp pair, and so the DHCP server, DNS resolver and
   routing work on it unchanged. VPP allocates the bridge-domain id; the agent learns it from the
   tag.
2. **Members stay interfaces in L2 mode** (`Interface.Bridge`). They have no address, zone, ACL,
   DHCP client or linux-cp pair. The firewall, NAT, flow export, DPI and inspection stages skip
   them. A zone that names a member is an error ("put the bridge in the zone").
3. **Traffic between members is switched and not filtered.** The bridge is one segment, as with
   a switch. Traffic routed to or from the bridge passes the BVI's ACLs like any interface. A
   filtering bridge (per-port policy inside the segment) is a later option: the ACL plugin can
   filter on L2 interfaces.
4. **Joining and leaving are attribute changes**, not re-creation. An interface joining a bridge
   has its addresses, linux-cp pair and ACLs removed first. One leaving returns to L3 before its
   ACLs are bound, because the ACL plugin hooks the path of the interface's current mode.
   Deleting a bridge releases its remaining members. Members are ordered after their bridge.
5. MAC learning is on, with five-minute ageing; unknown unicast and broadcast are flooded.
6. The UI gets **Network › Interfaces › Add bridge**. It offers free ports, VLANs and bonds, and
   proposes the next free `brN` name. A bridge can be deleted like a VLAN.

## Alternatives considered

- **Linux bridge in the dataplane namespace**: the data plane would not switch, and every frame
  would cross the TAPs. Rejected.
- **Members re-created on join and leave** (as for bonds, ADR-0046): this needlessly interrupts
  a port that only changes mode. Rejected.

## Consequences

- Verified on a real VPP 26.10 (TestLiveBridge): two hosts on one subnet reach each other across
  the bridge; a host reaches the bridge's address through the firewall; dissolving the bridge
  isolates the hosts and the port answers on its own address again; re-bridging converges. The
  live firewall, NAT, bond and interface tests still pass.
- No STP: a loop between two members (for example two ports cabled to the same switch) floods.
  The guide says so. LLDP is still open (DP-05).

## Addendum 2026-12-28: filtering bridges (ADR-0176)

Decision 3's later option is implemented: with `filtering` on, traffic between members is judged
by the bridge zone's own rules and intra-zone action (ADR-0176). Turning that on found a defect:
the ACL plugin's L2 features on the BVI judged what the appliance sends into the bridge with the
BVI's input ACL. They are now off on every BVI (ADR-0176 §5).
