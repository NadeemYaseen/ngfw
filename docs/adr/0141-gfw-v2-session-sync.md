# ADR-0141: Session sync between HA nodes for gfw v2

- Status: accepted
- Date: 2026-12-25
- Deciders: Gencore (product owner, via the industry-practice rule), Claude (contractor)
- Relates to: ADR-0122 (HA pair, configuration sync), ADR-0130 (gfw v2 on SFDP), ADR-0139 (cut-over, out-of-state TCP)

## Context

An active-passive pair (ADR-0122) moves its virtual addresses with VRRP. Under engine v2 the
standby knew none of the active node's connections, so after a failover:

- every running TCP connection was out of state on the new node (ADR-0139 drops a TCP segment
  that opens no connection with a SYN), and broke;
- UDP flows survived only where a rule allows them in both directions.

Commercial firewalls sync connection state to the peer: pfsync, FortiGate session pickup,
PAN-OS HA2, Check Point ClusterXL. They send it over a dedicated link with little delay, and
the standby keeps it ready. AGT-11 adds the same for gfw v2.

What VPP 26.10 offers:

- SFDP can create a session from a packet (`sfdp_create_session`). It has no export or import
  of its own.
- A session bound to no worker (`SFDP_UNBOUND_THREAD_INDEX`) is meant for this. Its first
  packet on a worker binds it. VPP 26.10's binding reads its compare-and-swap's success as a
  failure and hands the packet to thread ~0, which crashed VPP in our test.
- SFDP's TCP services follow a connection from its SYN:
  - the lifecycle service adds the TCP check on a TCP session's first packet;
  - the TCP check removes a session whose first packet is no SYN.
- nat44-ed has no HA (only nat44-ei has `nat44_ei_ha_*`).

## Decision

1. **What is synced:** connections the active node allowed. That covers TCP and UDP, both
   rule and default allows, and ALG data connections. They are sent as their 5-tuple and the
   source zone's name.
   - Not synced: gfw's verdict, counters, TCP sequence state or the ALG's expectations.
   - The standby judges each connection again, against its own copy of the policy, which the
     configuration sync keeps the same.
   - Zone names, not indices, so the two nodes need not number their zones alike.
2. **The transport is the configuration sync's link.** It uses TCP port `HASyncPort` and is
   sealed with the pair key (ADR-0122). The active node posts to `POST /v1/sessions`.
   - Each second it sends the connections it has not sent before (the delta).
   - Every 30 s it sends all of them. The standby moves their end each time, so ones that
     ended on the active node end on the standby after their timeout.
   - Batches hold at most 20,000 connections.
   - Only a node in the active state sends. A node that is active refuses imports, so during
     a split neither node takes the other's connections.
3. **The import, in VPP** (`gfw_v2_import`, API message `gfw_v2_import`, CLI `gfw v2 import`):
   - It builds a packet of the connection, as its opener sent it, and creates an SFDP session
     in the zone's tenant.
   - The session is owned by a worker chosen by the connection's hash. Traffic arriving at
     another worker is handed off. Unbound sessions are not used (see Context).
   - The session is marked established, with its tenant's established timeout.
   - gfw's record is marked imported: its judgement is pending.
   - Importing a connection already there refreshes it: its end moves forward.
4. **Takeover on traffic.** After a failover, the connection's first packet reaches gfw-policy.
   - gfw judges it as after a policy change: a running connection, so the out-of-state check
     does not apply.
   - This is counted as `adopted`. A connection the new node's policy denies is dropped.
5. **`gfw-synced` replaces SFDP's TCP services for these connections.** On an imported TCP
   session, SFDP's lifecycle service and TCP check are taken out of the chain. Kept in, they
   would remove the session at its first packet that is no SYN.
   - The new gfw service `gfw-synced` keeps the session's timer: the established timeout while
     the connection runs.
   - After a FIN or RST it switches to the embryonic timeout, so the last segments pass and the
     session ends soon after.
   - A rematch (policy change) keeps `gfw-synced` in place.
   - UDP keeps SFDP's lifecycle service: UDP has no SYN to miss.
6. **A late import takes over an out-of-state denial.** A failover can come within the sync
   interval, before the connection's export arrives. The new node then denies the connection's
   segments as out of state.
   - When the import arrives, it takes over that session: chain restored, `gfw-synced`
     installed, timer set to the established timeout, judgement pending (`import_took_over`).
   - TCP retransmits the denied segments, and the connection goes on.
   - The node's own sessions, allowed or denied by a rule, are never replaced by an import.
7. **Surfaced** in the agent's HA status (`sessions`), on the HA page ("Connection sync") and in
   gfw v2's counters: imported, refreshed, refused, took over, adopted.

## Consequences

- Running connections survive a failover. Tested:
  - live, with a held connection whose session is removed and then imported late;
  - with crafted mid-stream segments from both sides for imports that arrive first;
  - the control, a removed session with no import, breaks the connection (`TestLiveGfwV2Import`).
- Connections opened in the last second before a failover may lose a few segments to the
  out-of-state denial; TCP recovers them by retransmission.
- An imported TCP connection is not checked for sequence numbers or flag order: SFDP's TCP
  check needs the SYN. It ends after a FIN or RST, or after its idle timeout. Other vendors'
  "loose" pickup works the same way.
- **NAT'd connections are not synced in a usable way.** nat44-ed keeps no HA state. After a
  failover, a masqueraded connection gets a new translation and its peer sees a new address.
  Synced gfw state cannot save it. Covering NAT needs a VPP patch that exports and imports
  nat44-ed sessions; until then, the HA guide says so.
- The cost is one 5-tuple per connection per 30 s on the sync link, plus the deltas. At
  1 million connections, that is about 2 MB of JSON every 30 s (unverified; to be measured in
  the lab).
- Active-active (both nodes forwarding) is not covered; ADR-0122 has only active-passive.

## Addendum 2026-12-25: NAT'd connections

The gap named above is closed by ADR-0146. VPP patch 0013 exports and imports nat44-ed sessions,
and the sync carries them beside the connections.

## Addendum 2026-12-29: at scale

ADR-0180 changes how the sync runs at scale.

- **Measured cost:** 224 bytes a connection with its NAT session, in JSON. At 1 million
  connections that is 224 MB every 30 s, not the 2 MB that Consequences estimated.
- **What limited it** was the per-second export of the whole table, more than the link.
- **Decision §2 changes as follows:**
  - each step sends the connections the data plane reports as judged since the last step;
  - the 30 s "all of them" is a pass paced over the 30 s;
  - after a start or a failure, a step sends everything at once;
  - messages are packed once the peer reads that format.
