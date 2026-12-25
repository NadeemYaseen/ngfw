# ADR-0144: The CGNAT session limit is held by det44, per mapping

- Status: accepted
- Date: 2026-12-25
- Deciders: Gencore (product owner), Claude
- Supersedes: ADR-0140 §4 "Sessions" (the limit in gfw v2)

## Context

A cgnat rule's `session_limit` caps the connections one subscriber may hold (REQ-4, FW-11).
det44 itself holds at most 1000 per subscriber (`DET44_SES_PER_USER`, compile time).
ADR-0140 put a lower limit into gfw v2, as the subscriber zone's per-source limit (ADR-0134),
and ran v2 in shadow mode for it.

The live test failed when it ran again on the same VPP (2026-12-25). Under a limit of 100,
300 one-way UDP flows left 153 to 199 det44 sessions.

- **Cause.** gfw v2 counts its own SFDP sessions. A flow that gets no reply stays embryonic,
  and SFDP ends it after the short embryonic timeout. det44 keeps the same flow's session, and
  its port, for its UDP timeout (120 s by default).
- **Effect.** gfw admits new flows as its embryonic sessions end, while det44 accumulates
  them. A subscriber sending one-way traffic (a scan, P2P, DNS to dead servers) reaches det44's
  1000 whatever the configured limit. That traffic is what the limit is for.
- **The measurement in ADR-0140** ("300 flows left 100") was one quick run, before the first
  embryonic sessions ended.

## Decision

1. **det44 holds the limit, on each mapping** (VPP patch 0012).
   - `det44_map_set_session_limit` sets the sessions each subscriber of a mapping may hold:
     1 to 1000, or 0 for 1000.
   - A subscriber's sessions take the first slots of its range in det44's session table, so
     session creation searches only the first `limit` slots. Lookups are unchanged, and the
     limit costs no memory.
   - It counts exactly what holds the subscriber's ports, with det44's own timeouts. The RFC
     8158 quota event (natEvent 13) reports the limit.
   - `det44_map_v2_dump` reads the mappings back with their limit; the agent reconciles it.
2. **The agent renders the limit as a det44 object** (`det44-limit`).
   - It is set after its mapping, removed (back to 1000) before it, and changed without touching
     the mapping. Replacing the mapping would end every subscriber's sessions.
3. **gfw v2 no longer runs for a CGNAT limit.** A zone's own `max_sessions_per_source` (flood
   protection, ADR-0134) stays gfw's, independent of the mapping's.
4. **Lowering a limit** does not end sessions a subscriber holds above it: they expire.
   Ending them would cut working connections on a configuration change, and they free
   themselves within det44's timeouts.

## Alternatives considered

- **Keep gfw v2 and give embryonic sessions of a CGNAT zone det44's timeout.** Rejected: two
  tables would still count the same thing with different lifetimes. The firewall also cannot
  see det44 sessions that it does not create, such as replies or the appliance's own.
- **A counter per subscriber in det44.** Rejected: bounding the slot search gives the same
  limit with no extra state or atomic counter on the packet path.
- **Close a subscriber's sessions above a lowered limit at once.** Rejected (decision 4).

## Consequences

- *Measured (dev VPP, 2026-12-25):* the det44 plugin built from v26.10 with patches 0010 and
  0012 was loaded into the dev VPP. 300 one-way UDP flows left exactly 100 sessions, twice in
  a run, in three runs in a row on the same VPP. Before, they left 153 to 199.
- **Not yet in the packages:** the patch reaches them with the next dataplane CI build.
  - On a VPP without it, the agent's dump reads no limits.
  - Setting a limit fails with "this VPP has no per-subscriber session limit (patch 0012)".
  - TestLiveCGNAT skips its limit part on such a VPP.
- **Unit test:** TestCGNATSessionLimit (rendering, and order on the fake data plane). The live
  test is TestLiveCGNAT.
