# ADR-0170: IPv6 clients in queues and live rates, known by their MAC address

- Status: accepted
- Date: 2026-12-28
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

Queues (ADR-0066) limit a client, a network or a user, and the customer uses them by device
("policies by MAC", ADR-0072). Live client rates (ADR-0064) show who uses the line. Both are
IPv4 only (ADR-0098 §6):

- gdpi's queue table holds IPv4 prefixes. The agent expands a device to its current addresses
  and drops the IPv6 ones with a warning.
- gdpi counts live rates for IPv4 initiators only.

The customer runs IPv6 on purpose (ADR-0098), and phones carry much of their traffic over it. So
a phone queued at 2 Mbit/s is limited on IPv4 and unlimited on IPv6.

An IPv6 client is not one address:

- a host has a stable address and temporary ones that change daily (RFC 8981);
- all clients of a LAN share one /64.

ADR-0098 §6 therefore said a client must be known by its MAC address. Per-client budgets
today key an IPv6 flow by its full address, so each temporary address would get a budget of its
own, and none would be shared with the device's IPv4 traffic.

## Decision

1. **gdpi records the initiator's MAC address.** A flow created on the input arc from a packet
   with a valid Ethernet header keeps its source MAC. For IPv6 the MAC counts only when the
   initiator is on-link: its address resolves in the FIB of the receiving interface to a glean
   (connected subnet) or to a neighbour adjacency for the address itself. A host behind a router
   on the LAN arrives with the router's MAC and is not on-link, so it keeps its address. The
   check runs once per flow.
2. **Queue entries by MAC address and IPv6 prefix.** The queue table holds three kinds of entry,
   each with a class and a rank:
   - IPv4 prefixes, as before;
   - IPv6 prefixes (address objects and zones);
   - MAC addresses (device targets, ADR-0072).

   Ranks keep ADR-0072's precedence: user 3 > device 2 > address 1. A flow's queue is the entry
   of the highest rank among its MAC's entry and its address's longest prefix. At equal rank the
   MAC entry wins. The agent still sends a device's IPv4 addresses as device entries, for flows
   without a MAC. `gdpi_queue_table_set` and `gdpi_queue_details` change in place (ADR-0098 §3
   convention for private messages), gdpi API 0.16.0.
3. **One budget per device.** A per-client budget (of a queue, or of a rule's bandwidth profile) is keyed by the MAC when the flow
   matched the queue by its MAC, or when it is an IPv6 flow with an on-link MAC. So a dual-stack
   phone's IPv4 and IPv6 connections, and all its temporary addresses, share the device's limit.
   Other flows key by address as before: IPv4 initiators, and IPv6 ones that are not on-link.
4. **Live rates count IPv6 clients.** A client slot is keyed by the on-link MAC for IPv6, and by
   the address for IPv4 and for off-link IPv6 (hashed into the 64-bit key with a tag bit).
   `gdpi_client_details` carries a `vl_api_address_t` and the MAC when gdpi knows it. A
   MAC-keyed slot shows the address of its first flow; its counters cover all its addresses. An
   IPv4 slot carries the MAC of its first flow when that flow was on-link. The agent's API
   merges the rows of one MAC into one client: the IPv4 address leads, and the IPv6 addresses
   are listed with it. An IPv4 row without a MAC from gdpi takes the MAC of its DHCP lease.
5. **The agent** sends IPv6 prefixes of address and zone targets and the MACs of device
   targets. It stops warning that queues are IPv4 only. The guide's IPv4 limit for queues and
   live rates goes; multi-WAN policy routes stay IPv4 (ADR-0073).

## Alternatives considered

- **Key IPv6 clients by /64.** Rejected: on a LAN every client shares the /64, so one budget
  would limit them all.
- **Expand devices to their IPv6 addresses from the ND table, as for IPv4.** Rejected:
  temporary addresses appear and go between table reads, so new ones would run unlimited until
  the next read, and each address would still get its own budget.
- **Key IPv4 clients by MAC as well.** Rejected: clients behind a router on the LAN all arrive
  with its MAC, and IPv4 has one address per client, so the address is the right key there. A
  device queue already matches a device's IPv4 flows by MAC (§2), which gives it one budget.
- **New `_v2` messages.** Rejected for these private messages, as in ADR-0098.

## Consequences

- Device queues limit a device's IPv6 traffic, and it shares one budget with its IPv4 traffic.
  Address and zone queues limit IPv6 clients, one budget per device on the LAN.
- Live rates list IPv6 clients. A dual-stack device is one row.
- An IPv6 client behind a router on the LAN is counted by its address, with one budget per
  address, temporary ones included.
- A flow keeps the MAC it opened with. A device whose MAC changes (a private MAC rotated, which
  phones do per network rather than per connection) is a new device for new flows.
- Measured (tools/vpp-dev, real TCP over a 20 ms round trip, a 6 Mbit/s device queue): 5.9
  Mbit/s over IPv6 from the stable address, from a second address and over IPv4, and 5.77
  Mbit/s for an IPv4 and an IPv6 download run at once (2.88 each). A zone queue of 16 Mbit/s
  gave 15.6 Mbit/s over IPv6 (TestLiveQueuesDualStackDevice). A packet-generator test checks
  the on-link rule, the shared budget and the live rows (TestPluginGdpiDevices).
- The FIB lookup runs once per new flow received on an Ethernet interface, not per packet.
- Not covered: user targets over IPv6 (logins are IPv4 addresses, ADR-0050), and PPPoE
  subscribers' IPv6 (ADR-0066 has no IPv6). IPv6 multi-WAN policy routes stay a later stage
  (ADR-0073, ADR-0098 §6).
- Related tasks: DPI-02 (gdpi API 0.16.0), DP-16 (queues), TEL-05 (live rates).
