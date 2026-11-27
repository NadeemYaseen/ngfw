# ADR-0046: Link aggregation (bonds) in the data plane

- Status: accepted
- Date: 2026-11-27
- Deciders: Claude (owner direction: "focus on building the product")

## Context

The appliance document (AGT-02) has modelled bonds since the start (`network.bonds`, with
`lacp`, `active-backup` and `xor` modes, an LACP rate and member ports), and validation keeps
members exclusive and address-less. The renderer refused every bond ("not yet programmed into
the data plane"), so a customer who connects the firewall to a switch stack with LACP, which is
the usual enterprise uplink, could not do so.

VPP has bonding in its core (`bond_create2`, `bond_add_member`, `sw_bond_interface_dump`,
`sw_member_interface_dump`), and LACP in its `lacp` plugin. Both are part of VPP (Apache-2.0)
and are already covered by the VPP entry in the licence register; no new dependency.

## Decision

1. **Members are not interfaces of their own** in the rendered state. They have no address,
   zone, ACL, DHCP client or linux-cp pair. The bond carries all of that, like a physical port.
   Member ports must be NIC (device) ports; host (af_packet) ports are refused.
2. **The bond's identity includes mode, LACP rate, the member set and the MTU.** Changing any of
   them deletes and re-creates the bond and its VLANs. This is the same rule as a VLAN's ID. It
   keeps the renderer simple and its read-back exact. The cost is a brief outage on that bond
   when its members change, which is rare and planned. The members' hardware MTU is set before
   they join, so frames of the bond's MTU fit on every link.
3. **Hashing is layer 3+4** for LACP and XOR, the common choice for a router: the flows of one
   host pair spread over the links. The switch may hash however it likes.
4. **LACP is active** on every member, with the slow rate (30 s) unless `lacp_fast` asks for 1 s.
5. The `lacp` plugin is enabled in startup.conf (installer, lab, dev VPP, allowlist).
6. The UI gets **Network › Interfaces › Add bond**. It offers only ports that are in no bond or
   bridge, and proposes the next free `bondN` name. A bond can be deleted like a VLAN.

## Alternatives considered

- **Members changed in place** (`bond_add_member` and `bond_detach_member` on a diff): no
  outage. This needs member-level state in the model and a careful order against VLANs and
  linux-cp. It can come later without changing the configuration format. Rejected for v1.
- **Linux bonding in the host stack**: the data plane would not see the bond. Rejected, because
  VPP owns the NICs.

## Consequences

- LACP uplinks and active-backup pairs work. Verified on a real VPP 26.10 (TestLiveBond): a bond
  with a VLAN, member change, MTU change, removal, re-use of the ports, and LACP with the fast
  rate all converge with no drift.
- Not yet verified against a physical switch partner: the lab has no spare NIC pair.
- Bridges remain refused (DP-05 continues).
- Per-member state (LACP partner, active or not) is not shown yet. VPP's `sw_member_interface_dump`
  and `lacp` dump have it, for a later status view.
