# ADR-0098: IPv6 in application identification and inspection

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (product owner), Claude (contractor)

## Context

gdpi (ADR-0032) and gsteer (ADR-0035) inspect IPv4 only, and the administrator guide lists
this as a limitation. Since 0.0.3 the appliance gives clients IPv6:

- router advertisements (ADR-0079);
- DHCPv6 and prefix delegation from the ISP;
- the firewall rules and NAT64 already handle IPv6.

A dual-stack client's IPv6 traffic, often most of its traffic to large services, therefore
passes:

- without application identification;
- without application or URL-category blocking (only the DNS category filter of ADR-0094
  applies);
- without IPS inspection, alert-driven blocking, rule bandwidth limits or capture.

This is the IPv6 remainder of DPI-02, DPI-04 and DP-08 (M2).

## Decision

1. **gdpi tracks IPv6 flows** on the `ip6-unicast` and `ip6-output` arcs (`gdpi-ip6-input`,
   `gdpi-ip6-output`). It is enabled with IPv4 by the same `gdpi_enable_disable`.
   - **Admission** (`pkt.h`, `gdpi_ip6_admit`, VPP-free and fuzzed): TCP, UDP and ICMPv6.
     It walks at most 8 extension headers (hop-by-hop, routing, destination options,
     fragment) within the buffer.
   - Not tracked, and counted as such:
     - a later fragment;
     - a chain longer than that, or cut short;
     - ESP or anything else.
   - **Flow table.** Each thread gets a second bihash table, `clib_bihash_40_8` keyed by the
     normalised 5-tuple. The IPv4 path and its 16-byte key are unchanged. Flows share the
     pool. A flow holds `ip46_address_t` endpoints and `is_ip6`. The owner thread comes from
     the key's hash, as for IPv4.
   - **nDPI** gets the IPv6 packet and parses IPv6 itself, with one fix-up. For IPv4, nDPI
     takes the smaller of the total length and the bytes it is given. For IPv6 it skips a
     packet whose payload length runs past them. gdpi gives nDPI the first segment of a
     chained buffer, and af_packet delivers a server's TLS certificate flight as one chained
     GSO frame, so the decisive packet was never inspected and blocks came after the
     handshake (found by the live URL-category test). While nDPI reads a cut packet, the
     payload length is set to the bytes that are there, then restored (`gdpi_ip6_fit`;
     IPv6 has no header checksum).
2. **The same policy applies to IPv6 flows.** The firewall's ACLs already hold IPv6 entries
   (ADR-0027), so gdpi looks the flow up in them with `is_ip6`. That covers:
   - application and URL-category rules (ADR-0034, ADR-0089);
   - the IPS mode and profile (ADR-0038);
   - the rule's QoS class: limits, DSCP (the IPv6 traffic class) and priority (ADR-0057,
     ADR-0059);
   - capture (ADR-0060).

   Per-client and per-user budgets of a class key IPv6 flows by the initiator's full
   address, hashed to the 64-bit budget key with a tag bit that IPv4 keys never carry.
3. **Alert-driven blocking, blocked addresses and flow capture take IPv6 addresses.**
   `gdpi_flow_block`, `gdpi_addr_block` (and its dump) and `gdpi_capture_flow` carry
   `vl_api_address_t` instead of an IPv4 address. They are changed in place rather than as
   `_v2` messages: the plugins and the agent ship in one image, the agent checks message CRCs
   when it connects, and there is no third-party client of these messages.
4. **Records.** gdpi exports IPv6 flows with a second IPFIX template
   (`sourceIPv6Address`, `destinationIPv6Address`); the agent's collector already decodes
   both. Captures are written as `LINKTYPE_RAW`, which holds both families.
5. **gsteer steers IPv6** to Suricata (copy and inline) on the same arcs, so the IPS
   inspects IPv6 flows that their rule sends to it.
   - Copies go out with ethertype 0x86dd. The return path takes both ethertypes and puts a
     released original back into the node of its family; the parked entry records it.
   - IPv6 has no header checksum. The packet key (`gsteer_key6`) is the CRC32C of the first
     64 bytes (with the L4 checksum) and the payload length, with the low 16 bits of the CRC
     of the first 128 bytes.
   - Neighbour discovery (ICMPv6 types 133 to 137) is copied to Suricata but never held for
     a verdict. It does for IPv6 what ARP does for IPv4, and ARP never reaches the IP arcs.
     Otherwise a stopped Suricata with fail-closed, or a slow one, would cut IPv6 off.
   - The heartbeat stays IPv4.
6. **Later stages**, each needing a design of its own:
   - **Per-client live rates and queues (ADR-0064, ADR-0066).** IPv6 clients have several
     addresses, temporary ones among them (RFC 8981), and on a LAN all clients share one
     /64. A client must be known by its MAC address or its delegated prefix (DP-21), not by
     one address.
   - **Multi-WAN pinning (ADR-0073)** needs IPv6 default routes per link first.
   - **flowprobe IPv6 records (ADR-0029)** for traffic analytics.

   Until then the guide says that queues, live client rates and multi-WAN policy routes
   apply to IPv4.

## Alternatives considered

- **One 40-byte table for both families.** Rejected: every IPv4 lookup would hash and compare
  40 bytes instead of 16, which is a cost on the main traffic for no gain.
- **Leaving IPv6 uninspected and blocking it on request.** Some appliances offer "block IPv6"
  as a workaround. Rejected: the customer runs IPv6 on purpose, and blocking it moves
  dual-stack clients back to IPv4 without fixing anything.
- **New `_v2` API messages next to the IPv4 ones.** Rejected for these private messages (see
  1.3). They stay the convention for any message a third party might use.

## Consequences

- The guide's "IPv4 only" limits shrink to what §6 lists.
- A flow costs 24 more bytes (`ip46_address_t` endpoints): 1.5 MB more per thread at the
  default 65,536 flows per thread.
- The plugin tests (ADR-0096) and the fuzz target (ADR-0095) cover IPv6 admission and cut
  packets. The live tests cover IPv6 web-category blocking over real TLS, alert flow and
  address blocks, and (with §5) IPS steering.
- A per-user limit (ADR-0057) knows users by IPv4 logins, so a user's IPv6 connections get a
  budget per address. The commit warns about such rules.

## Addendum 2026-12-28: two of the later stages are built

- **Per-client live rates and queues** (§6, first item): ADR-0170. gdpi knows an on-link IPv6
  client by its MAC address. Queues hold IPv6 prefixes and device MAC addresses, and a device's
  IPv4 and IPv6 connections share one budget. Live rates list IPv6 clients. gdpi API 0.16.0.
- **flowprobe IPv6 records** (§6, third item): VPP patch 0015 (TEL-03).
- **Multi-WAN pinning** (§6, second item) is still open: IPv6 traffic follows the tiers by
  route preference, as ADR-0073 says.
- The guide now says that multi-WAN policy routes apply to IPv4.
