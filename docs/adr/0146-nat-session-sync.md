# ADR-0146: NAT session sync between HA nodes

- Status: accepted
- Date: 2026-12-25
- Deciders: Gencore (product owner, via the industry-practice rule), Claude (contractor)
- Relates to: ADR-0141 (gfw v2 session sync), ADR-0122 (HA pair), ADR-0028 (NAT compiler),
  ADR-0144 (VPP patches carried)

## Context

ADR-0141 syncs gfw v2's connections to the standby, but nat44-ed keeps no HA state (VPP 26.10
has `nat44_ei_ha_*` for nat44-ei only). After a failover, the new active node has no NAT
session for a running masqueraded or port-forwarded connection:

- replies to the old outside endpoint find no translation and are dropped or answered by the
  node itself;
- the inside host's next segment opens a new session with a new outside port, which the peer
  does not know, so the connection breaks.

Most connections behind a firewall are NAT'd, so ADR-0141 alone saves few of them. Commercial
firewalls sync the NAT state with the connection state: pfsync carries the translation in the
state, FortiGate session pickup includes NAT sessions, PAN-OS HA2 syncs the session with its
NAT. The standby needs the same outside endpoint for each connection, not a new one.

What nat44-ed offers in VPP 26.10:

- `nat44_user_session_v3_dump` lists one inside host's sessions, so a full listing costs one
  request per host (10,000 requests every 30 s for a CGNAT-sized site). It has no TCP state.
- No API creates a session. Sessions come only from the in2out and out2in slow paths.
- The outside port has no allocator state beyond the flow hash: a port is taken when its
  out2in key is in the hash. The worker that owns a dynamic session is the one whose port range
  holds its outside port (`get_thread_idx_by_port`); handoff finds a session's worker by the
  flow hash.

## Decision

1. **A carried VPP patch, 0013** (`nat44-ed-ha-session-export-import`, nat44_ed API 5.6.0),
   adds two messages. The patch is ours to rebase on each VPP upgrade, like 0001 to 0012.
   - `nat44_ed_ha_session_dump` lists the live TCP and UDP sessions of every worker in one
     dump. Each entry has the inside, outside and external host endpoints, the inside VRF,
     whether the TCP connection is established, and whether a static mapping made it.
     Twice-NAT, forwarding-bypass and expired sessions are left out.
   - `nat44_ed_ha_session_add` creates up to 1000 sessions in one message. It runs with the
     workers stopped, like every message that is not mp-safe, so a batch costs one barrier and
     not one per session.
2. **The import rebuilds each session as this node would have made it.**
   - It follows the in2out slow path: the same i2o and o2i flows and rewrites, and the
     session's worker by its outside port (by the inside address for a static mapping, as
     nat44-ed does).
   - Static mappings and hairpinning come from the importing node's own configuration, which
     the configuration sync keeps the same (ADR-0122). A port forward (an out2in-only mapping)
     is found by its outside endpoint. The mapping must give the outside endpoint the active
     node used.
   - An established TCP session is created established, with the established timeout. A FIN or
     RST closes it as usual.
   - A session already there with the same outside endpoint is refreshed. If it is now
     established, it is marked so.
   - The import refuses a session when:
     - the connection, or its outside endpoint, has another translation on this node;
     - its VRF is missing, or the table is full;
     - it is not TCP or UDP, or it uses identity or twice-NAT mappings.
   - No create event goes to the NAT log: the node that made the session logged it.
3. **The sync carries NAT sessions beside the connections.** They travel in the same sealed
   messages on the sync link (ADR-0141 §2) as a `nat` list.
   - The schedule is the same: new sessions each second, all of them every 30 s.
   - A message holds at most 20,000 entries of both kinds.
   - A session whose TCP state changes counts as new and is sent again.
   - NAT sessions are synced on their own, separately from gfw's connections. Each table is
     rebuilt from its own export, and either can be missing.
4. **It degrades visibly.**
   - An active node whose data plane lacks patch 0013 still syncs its connections. The HA status
     shows that NAT sessions are not synced, and why.
   - A standby that lacks it refuses the NAT list, and the active node shows the peer's reason.
   - The HA page shows the counts under "NAT session sync".

## Consequences

- Masqueraded and port-forwarded TCP connections survive a failover with the same outside
  endpoint. Tested live with 2 workers and with the main thread only:
  - a held connection whose NAT session is removed and then imported keeps going, and the
    control without the import breaks (`TestLiveNATSync`);
  - re-imports refresh, and an outside endpoint already in use is refused.
- The standby's copy lives on after the active node ends a connection, until its timeout. The
  full sync every 30 s sets its last-heard time to the import time, not the active node's idle
  time. The copy holds its outside port that long: at most the established TCP timeout
  (2 h 4 min) for a connection that ended without a FIN seen. Sending the idle time would cost
  a resend of every session each second; it was left out.
- The standby logs a NAT session's end when its copy expires, so the NAT log of a pair shows
  the creation on one node and the end on the other.
- ICMP, twice-NAT, det44 (CGNAT, ADR-0140) and NAT64 sessions are not synced. det44's mapping is
  deterministic: a subscriber keeps its port block on the other node, but its sessions start
  again. An ICMP query is retried by its sender.
- The patch is carried, not upstreamed (product owner, 2026-12-02). It touches only nat44-ed's
  API and adds a function. The slow and fast paths are unchanged.
- Measured in the lab: nothing yet. The sync link's load at scale and a real two-appliance
  failover are still open (AGT-11).
