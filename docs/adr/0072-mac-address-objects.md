# ADR-0072: MAC address objects that follow a device's current addresses

- Status: accepted
- Date: 2026-12-11
- Deciders: Claude (contractor team); delivery plan M1 (FW-13, customer list 2026-12-09)

## Context

The customer wants policies and queues by device ("policies by MAC"): a phone or tablet gets
a different address from DHCP, and a rule written for its address then hits another device.
The firewall matches IP addresses in VPP's ACL plugin (ADR-0027) and queues in gdpi's prefix
table (ADR-0066). FQDN objects (ADR-0043) and user rules (ADR-0050) already turn a name into
addresses that change at run time and recompile when they do.

The usual approach in commercial firewalls (FortiGate MAC address objects, Palo Alto and
Sophos device objects) is the same: the MAC is resolved to the device's current IP addresses
through ARP/ND and DHCP, and the IP policy is enforced. MAC matching on the packet itself
(VPP's MACIP ACLs) works only at the first hop and only on L2 input. It would also need a second
ACL set, and it adds nothing a resolved address does not, because the device's packets carry
both.

## Decision

1. **New address object type `mac`**: values are unicast Ethernet MAC addresses (any common
   spelling; multicast, broadcast and zero refused). They can be used wherever address objects
   are used: rule sources and destinations, groups and queues.
2. **Resolution in the agent** (`agent/internal/macmap`), every 2 s, from two sources:
   - VPP's neighbor table (ARP for IPv4, ND for IPv6): what the device uses on the wire. Read
     with `ip_neighbor_dump`; the binding was added to `tools/gen-binapi.sh`.
   - Kea's DHCPv4 leases (read every 10 s): what the device was given, also while it is
     quiet. Expired leases are ignored.

   Rules for the bindings:
   - An address belongs to one MAC at a time. The neighbor table wins over a lease, and the
     latest observation wins, so an address given to another device moves at once.
   - An address no source shows any more stays with its MAC for 2 minutes (a refreshing
     neighbor entry or a renewing lease must not flap rules), unless another MAC takes it.
   - If a source fails (VPP restarting, Kea stopped), its last answer stands. Link-local,
     multicast and unspecified addresses are ignored.
3. **Compilation:** each address becomes a host prefix in the rule's ACL entries, like FQDN
   objects.
   - When the addresses of a MAC used by the running configuration change, the firewall is
     recompiled and applied with `Resync` (FQDN pattern). Measured on the dev VPP: about 1 s
     from the device's first packet at a new address to the rule following it; the agent adds
     at most its 2 s poll. The task asks for 5 s.
   - A device not seen yet gives the commit warning `dataplane.mac_unseen`; the rule matches it
     once it appears.
4. **Queues:** devices are a third target kind beside static addresses and users. Precedence
   is user > device > static host or network. Between two queues for the same device the first
   wins, and a device never makes a commit fail, because its addresses change while the
   appliance runs. Static prefixes inside a group keep the static rules.
5. **Security position, stated in the guide and the UI hint:**
   - A MAC address is chosen by the device. A device object identifies a device; it does not
     authenticate it. It suits limiting and blocking. Access that must be earned uses users
     (ADR-0050) and, later, network access control (FW-15).
   - A device taking another's address is already visible as a neighbor change. Alerts for it
     are FW-14.
   - Only devices on attached networks are seen. A device behind a router shows the router's
     MAC.
   - Open connections continue until idle, as with any rule change. ADR-0067 can close them.

## Consequences

- The customer's "policies by MAC" works for rules and queues. FW-15 (unknown devices) and FW-14
  (ARP spoofing, IP conflicts) can reuse the tracker.
- One neighbor dump every 2 s while the data plane runs. Its cost has not been measured: the
  dev VPP and the lab hold a handful of neighbors, VPP keeps up to 50 000 by default, and a
  table that large is unverified.
- Phones that randomise their MAC per network need that turned off for the customer's Wi-Fi.
  The guide says so.

## Alternatives considered

- **VPP MACIP ACLs**: they match the source MAC and IP pair on L2 input, so they only work at the
  first hop and not for destinations, and they would be a second ACL family to keep in step.
  They remain an option for anti-spoofing (FW-14).
- **DHCP reservations only** (give the device a fixed address, then write rules by address):
  works without this feature but fails for static or self-assigned addresses and IPv6, and it
  is not what the customer asked for.
- **Resolve in gdpi per packet** (MAC lookup in the data plane): duplicates the ACL engine and
  sees only the first hop.
