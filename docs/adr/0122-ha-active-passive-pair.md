# ADR-0122: Active/passive HA pair with VRRP

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: DP-09 (VRRP and interface tracking), AGT-10 (pair, configuration sync, failover);
  realises `01-architecture.md` §5 phase 3. Session sync (phase 4) is out of scope.

## Context

Customers want a second appliance to take over when the first fails, without touching the
hosts. This is what pfSense and OPNsense do with CARP, pfsync and XMLRPC sync, FortiGate with
FGCP in active-passive mode, Sophos with its HA pair, and keepalived on Linux routers.
The pattern has three parts:
- a shared virtual gateway address per segment, owned by the active node;
- tracking of what makes a node unfit, such as an uplink down;
- configuration kept the same on both nodes, except what is per node.

VPP ships a VRRPv3 plugin (RFC 5798; Apache-2.0, already on our plugin allow-list). We tried
it on two dev VPPs on one segment, 2026-12-24:
- **Accept mode:** the master adds each virtual address to its interface and answers ARP
  with the virtual MAC `00:00:5e:00:01:<vrid>`.
- **Failover:** with the master's port down, the backup took over in about 3 s (1 s
  advertisements). 59 of 200 pings at 50 ms were lost.
- **Preemption:** a higher-priority node takes mastership back after the master-down
  interval.
- **Tracking:** a tracked interface lowers the priority while it is down, and the node hands
  over. VPP counts a tracked interface as up only when it is up **and has an address** of the
  group's family. It floors an adjusted priority at 1.

## Decision

### 1. Model (`ha`, appliance configuration)

- **`mode: active-passive`**:
  - `role: primary | secondary`, which node leads the configuration;
  - `peer_addr`, the other node's address on the sync link.
- **`vrrp[]` groups** (one per segment):
  - interface, `vrid` 1-255, one or more virtual addresses (CIDR, all of one family, inside
    one of the interface's subnets);
  - `priority`: the primary's priority, default 200. The secondary runs each group at
    priority − 100, at least 1. The groups are the same on both nodes (and synced, §4), so
    the role, not each node's copy, sets who leads;
  - `preempt` (default **true**, as in RFC 5798 and keepalived): the healthier,
    higher-priority node takes the group back. Tracking hands over only when the backup
    preempts, so groups that track without preempt are flagged;
  - `advertisement_ms`: 100-40950 in 10 ms steps, default 1000. Failover takes about
    3 × this, plus skew;
  - `track[]`: interfaces whose loss lowers the priority by `decrement` (default 150, so one
    lost uplink hands over: 200 − 150 < 100). A tracked interface must have an address of
    the group's family;
  - `peers[]`: unicast VRRP to these addresses, for networks that drop multicast (some cloud
    and virtual switches).
- **Accept mode is always on:** the firewall must answer for the virtual address (management,
  VPN endpoints, published services).
- **The interface's own addresses differ per node**; the virtual addresses are shared.

### 2. Data plane (DP-09)

- **Rendering:** the agent renders each group into a VPP VR after the interface's addresses,
  in this order: add, set the unicast peers, track the interfaces, start. A change to the
  addresses, flags or interval updates the VR in place. A VR is deleted before its interface
  or addresses go.
- **Virtual addresses are VPP's:** the master's dump shows them as interface addresses, so
  they are left out of the address diff and are never "drift".
- **Status:** state per group (init, backup, master, interface down), configured and adjusted
  priority, and tracked interfaces down. It is shown in the agent API (`GET /api/v1/ha`) and
  as metrics. A change of state is an event (`ha.state`), for notifications and the audit
  log.

### 3. Roles and services (AGT-10)

- **The pair's state is VRRP's:** a node is *active* while it is master of every group, and
  the UI shows a split (mixed) state.
- **On both nodes:** firewall, NAT, IDS and DPI run, so a takeover needs no start-up.
- **Only on the active node:** services that would answer twice on one segment, namely the
  DHCP server and router advertisements. They follow the group of their interface. Leases
  are not synced: a client renewing at the new active node is offered its address again when
  it is free. Kea's HA hook replaces this later.
- **Restrictions:** a group's interface must have static addresses. A DHCP or PPPoE WAN
  cannot carry a virtual address.
- **Source NAT and VPN endpoints:** outbound NAT on an interface with a group uses the
  group's first virtual address, so return traffic reaches whichever node is active. VPN
  endpoints should listen on a virtual address; a warning says so.
- **No session sync:** existing connections are not carried over. New connections work at
  once, and TCP clients reconnect. Session sync is phase 4 (SFDP).

### 4. Configuration sync (AGT-10)

- **Standalone pairs:** the primary pushes the **shared sections** to the secondary after
  every commit and every minute until it is acknowledged. The secondary merges them into its
  own configuration and commits them as `ha-sync`:
  - **shared:** policy, VPN, security, identity, reports, DNS and DHCP services, routing,
    shaping and the VRRP groups;
  - **per node:** system (hostname, management, time), interfaces, VLANs and bonds, and
    `ha.role` and `ha.peer_addr`.
  - **The link:** the push goes over HTTPS to the peer's agent API, authenticated by a shared
    pair key and the pinned certificate fingerprint of the peer. Both are set when the pair
    is joined.
  - **On the secondary:** shared sections are read-only in the UI; a local edit would be
    overwritten.
- **Central-managed pairs:** both nodes receive their documents from Central, which assigns
  the same template with per-node variables; peer sync is off.

## Alternatives considered

- **keepalived on the host:** a second VRRP implementation outside the data plane, which
  would steer VPP's addresses through linux-cp. VPP's own plugin answers ARP and handles the
  virtual MAC where the packets are.
- **Active/active:** asymmetric flows need session sync. That is phase 4.
- **Sync the whole configuration:** interface addresses and hostnames differ per node, so
  the per-node sections would have to be carved out anyway. pfSense and FortiGate also sync
  sections, not everything.

## Consequences

- **VMware** (the customer's platform): the virtual MAC needs the port group's security
  settings "MAC address changes" and "Forged transmits" set to Accept, and unicast `peers`
  where multicast is filtered. This is unverified on VMware and is a lab check.
- A pair with tracking but without preempt does not hand over on an uplink loss. Validation
  warns.
- Failover drops existing NAT sessions until session sync exists.
