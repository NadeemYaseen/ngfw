# ADR-0101: gdpi end-of-flow record and data-plane session ends

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)

## Context

DPI-05 (ADR-0032 §3) sends one gdpi IPFIX record per flow, when classification ends. The IPFIX
design (06-ipfix-design.md §5) also plans a record at session close. Without one:

- The correlation engine (ADR-0013) cannot know that a session ended. It closes sessions after
  5 idle minutes with the reason `timeout`, and `sessions.close_reason` (fin, rst, timeout,
  policy) is never anything else.
- A flow that ends before classification finishes (a few packets, then idle) never sends a gdpi
  record. Its session has no application, although nDPI could still guess one.
- gdpi keeps a closed TCP flow for its whole idle timeout (120 s). This wastes flow-table slots
  on busy links.

NGFWs and flow exporters commonly send an end record with an IPFIX `flowEndReason` (IE 136,
RFC 5102: idle timeout, active timeout, end detected, forced end, lack of resources) and
per-direction totals. Firewalls also expire a TCP session soon after FIN/RST.

## Decision

1. **gdpi tracks TCP ends.**
   - It records the FIN from each side and any RST.
   - A flow closed by FINs both ways, or by a RST, expires after `GDPI_TCP_END_TIMEOUT`
     (10 s). Late ACKs and retransmitted FINs still find it in that time.
   - A SYN on a closed flow clears the marks, because the tuple has been reused.
   - Other flows keep the idle timeout.
2. **gdpi sends an end record when it frees a flow.** The record goes out on the same stream
   (observation domain 2, port 4740), with its own template per family. It carries:
   - every classification record field;
   - `flowStartMilliseconds`, `flowEndMilliseconds`;
   - `flowEndReason`: 1 idle, 3 end detected;
   - `tcpControlBits`: FIN and/or RST as seen, so the reader can tell FINs from a RST;
   - `initiatorOctets`, `responderOctets`, `initiatorPackets` and `responderPackets`
     (IANA IEs 231, 232, 298, 299).

   A flow that ends before classification finished first gets `ndpi_detection_giveup`, so its
   end record names nDPI's guess.

   The records are written on the main thread during the existing expiry pass (every 2 s, under
   the barrier), then flushed. This adds one record per flow to the exporter's load. Measure
   the export cost in PERF-04, at the session rates of 04-performance-targets.md.
3. **The agent stores the ends.**
   - It decodes the record as `KindEnd`.
   - It refreshes the join context, which still serves flowprobe's last records of the flow.
   - It writes a row to `gencore.session_ends` (migration 008, kept 30 days like flows). The
     reason is:
     - `policy` if application control blocked the flow;
     - `rst` or `fin` for a detected end;
     - otherwise `idle`.
   - Central accepts the table from devices.
4. **The correlation engine closes ended sessions.**
   - A third statement per tick matches open sessions to ends by the initiator's tuple, with an
     end after the session's start and a start before its last flow.
   - It reads ends ingested in the last 15 minutes, so an end that arrives before its flows
     still closes the session.
   - The session takes the end's reason and end time, the end's application, category and SNI
     when the flows had none, and its risks. A `policy` end makes the verdict `deny`.
   - Sessions the data plane ended stay closed when flowprobe's late records add their counters.
     A session the engine closed for idleness (`timeout`) still reopens on new flows.
   - Session versions now step by three per tick. They are still above earlier releases'
     versions, and fit UInt32 until about 2071.
5. **The Sessions explorer** shows how a closed session ended: closed, reset, blocked, idle or
   ended.

## Alternatives considered

- **Use flowprobe's records for the end:** flowprobe has no end reason, and sends each direction
  separately on its own timers. Rejected.
- **Write the end into `flows`:** it would count bytes twice in every flow-based aggregate.
  Rejected.
- **Export from the workers at expiry:** expiry already runs on the main thread under the
  barrier (ADR-0032 §2), so moving it would be a larger change. Revisit if PERF-04 shows the
  barrier pass is too long at full tables.
- **A configurable TCP end timeout:** no need has been shown. The constant follows common
  firewall practice (seconds after FIN/RST) and can become a `gdpi { }` option later.

## Consequences

- Sessions close with real reasons within about 12 s of a TCP close, and applications are named
  for short flows.
- gdpi frees closed TCP flows more than ten times sooner, so the same table holds more live
  flows.
- UDP and ICMP flows still end only by the idle timeout.
- A flow gdpi never tracked (table full, or a protocol it ignores) has no end record. Its session
  still closes by the engine's timeout.
- Verified with the live test `TestLiveDPIEndRecord` against VPP (FIN and RST), the ClickHouse
  integration test `TestSessionEnds`, the collector test `TestGdpiEndRecord`, and 180 s of the
  gdpi fuzz target.
- Follow-up: the export cost in PERF-04.
