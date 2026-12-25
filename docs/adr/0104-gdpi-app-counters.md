# ADR-0104: Per-application counters in the stats segment and a live application view

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)

## Context

DPI-03 leaves two items open: per-application counters in VPP's stats segment, and an
application summary over the API.

What exists today:

- The Applications page reads ClickHouse.
- A flow reaches ClickHouse a minute or more after it ends, or every 30 s while it lasts.
- Nothing shows what the network is used for right now.
- Without ClickHouse (telemetry off) there is no per-application view at all.

Firewalls commonly offer a real-time "top applications" view next to the historical reports.
FortiView real-time and Palo Alto's ACC are examples. Both are built from counters in the data
plane, not from flow logs.

## Decision

1. **Counters in gdpi:**
   - a combined counter `/gdpi/app/traffic` (packets and bytes) and a simple counter
     `/gdpi/app/flows`, both indexed by nDPI protocol id;
   - a string vector `/gdpi/app/names` with the protocol names, in the stats segment.
   - They are created when gdpi first initialises, sized to nDPI's protocol count.
2. **What is counted:**
   - When a flow's classification ends, its application (the app protocol, else the master
     protocol; 0 for unknown) gets one flow plus the packets and bytes the flow had so far.
   - After that, each packet of the flow is counted as gdpi sees it, both directions, blocked
     flows included: they are traffic of that application.
   - That is one counter increment per packet on the worker that owns the flow.
   - Flows that end unclassified are counted at expiry with nDPI's guess (ADR-0101).
3. **The agent reads the counters:**
   - every 2 s through a fresh stats dump (ADR-0103 §5);
   - `livestats.AppSampler` keeps the totals and the rates of the last interval;
   - `GET /api/v1/firewall/applications/live` returns them, fastest first;
   - the Applications page shows a "Right now" card with the ten fastest.
4. The ClickHouse Applications view stays the history. The two views are not merged:
   - the live one counts packets as they pass, the history counts exported flow records;
   - over a window their totals agree only roughly, through export timing.

## Alternatives considered

- **Counting by category as well:** the category follows from the application, so the UI can
  group by it. No separate counter.
- **A binary API dump of per-app stats:** the stats segment is VPP's standard path for counters,
  costs no API round trip, and is what Prometheus exporters read. Rejected in favour of the
  segment.
- **Per-client per-app live counters:** a 2-D table per thread. Not needed yet; the client page
  has live rates (ADR-0064) and the history.

## Consequences

- Verified live: after an OpenSSL handshake through the dev VPP (2 workers), the TLS slot counts
  1 flow and at least the packets and bytes of the flow's end record (16 packets, 5477 bytes).
- Throughput cost: one more combined-counter increment per classified packet. This is the same
  operation as VPP's interface counters, but **not measured** yet (PERF-04).
- Memory: about 450 protocols × 16 bytes × threads for the traffic counter. Small.
- The counters restart at zero when VPP restarts; the sampler treats a decrease as a restart.
