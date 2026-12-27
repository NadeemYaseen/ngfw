# ADR-0060: Policy and alert-triggered capture, stage 1 (CAP-01..04)

- Status: accepted
- Date: 2026-12-05
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice
- Refines: ADR-0008 (forensics capture). Its goals stand; this records where the parts go in
  stage 1.

## Context

ADR-0008 decided selective capture (by policy, by alert, with a pre-alert window) into pcapng
segments indexed by session, instead of Arkime's full take. It left open where capture sits in
the graph, how packets leave VPP, and which process writes them. Since then:

- **gdpi** (ADR-0005, ADR-0057) tracks every flow of the DPI interfaces on its owner thread.
  - Each flow has a session id, which flow export carries, so the Sessions page and the alerts
    know it.
  - A flow's rule is known through the ACL entry and app segments; QoS classes use this.
- **Alerts reach gdpi per flow** (ADR-0054, `gdpi_flow_block`).
- **The agent has a memory cap** (ADR-0058) and must not do bulk disk I/O on its API path.
- **ClickHouse has `capture_index`** (schema v1): session id, file, offset, time, packets,
  bytes and trigger.

What products do:

- Palo Alto and Fortinet capture per policy rule and per threat, with a pre-trigger buffer,
  and offer a pcap per threat log.
- Suricata's own pcap-log writes everything or nothing.
- Arkime takes everything and indexes sessions.

Customers here expect "download the packets of this alert or this session".

## Decision

1. **Capture is part of gdpi, not a separate gcap node, in stage 1.**
   - gdpi already has the flow, its owner thread, its session id and its rule. A separate node
     would track flows a second time and need the rule mapping again.
   - The rule's capture profile becomes a field of its gdpi class, the per-rule treatment
     introduced for limits and priority (ADR-0057, ADR-0059).
   - FW-08 moves this into the session engine, as it does limits.
2. **Profiles** (`security.capture_profiles`, referenced by a rule's `capture_profile`):
   - `snaplen` (default 1600);
   - `on_alert_only`, which captures a flow only once an IDS alert names it.
   - Every capture is bounded:
     - `max_mb_per_day` per profile, enforced by the writer (item 5);
     - at most 10 000 packets per flow after an alert;
     - the appliance's capture disk budget (item 6).
3. **Pre-alert window.**
   - Each worker keeps the recent packets of on-alert flows in a ring in memory: 16 MB per
     thread by default, cut to the profile's snaplen.
   - When an alert names a flow (the agent calls `gdpi_capture_flow` with its 5-tuple, from
     the alert stream that ADR-0054 reads, rate-limited the same way), gdpi does three things:
     - writes out the flow's packets still in the window, in order;
     - marks the flow so that its following packets are captured too;
     - replies with what the window held.
   - The window is as long as the ring holds at the current traffic. The record of the capture
     says from when it starts.
4. **Transport: a shared-memory ring per thread, not memif.**
   - gdpi creates `/dev/shm/gencore-capture` (0600, root). The file has a header with a
     generation number, then one single-producer, single-consumer byte ring per thread (16 MB
     by default).
   - Each record holds:
     - the timestamp in nanoseconds;
     - the session id;
     - the interface;
     - the direction;
     - the trigger (policy or alert);
     - the original length;
     - the captured bytes.
   - The producer publishes with a store-release of its head. The consumer frees space with a
     store-release of its tail.
   - A full ring drops the record and counts the drop: capture never slows forwarding.
   - memif was rejected:
     - it carries frames, not records, so the metadata would need a made-up header;
     - it needs an interface, its plumbing and a Go memif client.
5. **Writer: `gencore-capd`, the agent binary's `capd` subcommand in its own systemd unit.**
   - The unit runs with `MemoryMax=256M`, `IOSchedulingClass=idle` and `Nice=10`.
   - It polls the rings (every millisecond when busy, backing off to 50 ms when idle).
   - It writes pcapng segments to `/var/lib/gencore/captures/<day>/`:
     - one interface description block per data-plane interface;
     - enhanced packet blocks;
     - the segment rotates at 64 MB or 5 minutes.
   - Each segment has a sidecar index: session id and offset of every packet.
   - Per segment and session it sends one `capture_index` row to ClickHouse when telemetry is
     configured.
   - It enforces `max_mb_per_day` per profile (counted, and dropped over it).
   - A separate process keeps disk I/O and its memory out of the agent (ADR-0058). One binary
     keeps packaging simple.
   - When VPP restarts, the generation changes and capd re-attaches.
6. **Retention.**
   - Segments older than `telemetry.retention.captures_days` (default 7) are deleted.
   - So are the oldest segments when captures use more than
     `security.capture_disk_percent` of the filesystem (default 20%).
7. **Access.**
   - `GET /api/v1/captures` lists captured sessions from the sidecars, so it works without
     ClickHouse.
   - `GET /api/v1/captures/{session_id}.pcap` streams one session's packets as pcap.
   - Both need `capture:read`, given to admin and operator. Downloads are audited: a capture
     holds traffic contents.
   - The UI offers a download on a session and on an alert, and a Captures page.
8. **IPv4 only in stage 1,** as gdpi.

## Alternatives considered

- **A separate gcap node (ADR-0008 literally).** A second flow table and rule mapping, and the
  session id would have to come from gdpi anyway.
- **memif to capd.** See item 4.
- **Writing pcap from VPP.** Disk I/O in a worker thread stalls forwarding.
- **Suricata's pcap-log.** It captures what Suricata sees (only the inspected traffic). It has
  no pre-alert window per flow and no rule-based selection.
- **Writer inside the agent process.** Its memory cap and API latency would carry bulk I/O.

## Consequences

- gdpi gains capture profiles, a capture field in its classes, the window and the ring, and
  `gdpi_capture_flow` / `gdpi_capture_get`.
- The agent gains:
  - the `capd` subcommand and its unit (installer, lab provisioning);
  - the capture API;
  - alert-triggered capture next to alert blocking.
- The UI gains capture profiles, the Captures page and download buttons.
- Memory per worker is ring plus window: 32 MB by default. The 4 GB lab appliance has room;
  hardware profiles size it (OS-07).
- Captures hold traffic contents.
  - Access is limited to roles with `capture:read`, and every download is audited.
  - Encryption at rest is SEC-05.

## Addendum: implementation (2026-12-05)

Built as decided, with these refinements:

- **The agent, not capd, sends `capture_index` rows.** A telemetry source of the agent reads each
  closed segment's summary and pushes one row per session. capd then needs no ClickHouse or
  Central credentials, and rows go through the agent's buffered, retried pipeline like every
  other table.
- **capd's configuration is `capd.json`**, written by the agent into the capture directory when
  it changes:
  - the profiles by index, with their daily limits;
  - the data-plane interface names (for the pcapng interface blocks);
  - the retention days and the disk share.

  capd reads no appliance configuration of its own.
- **Profile indexes** are the profiles' positions in name order (at most 64). gdpi, capd and
  the agent share them.
- **Segment files**, per segment, in `<data_dir>/captures/<UTC day>/`:
  - `<start ns>.pcapng`: LINKTYPE_RAW, nanosecond timestamps, direction in `epb_flags`;
  - `.idx`: 48 bytes per packet (session, offset, time, lengths, initiator 5-tuple, trigger,
    profile, direction);
  - `.sum.json`, written on close: the sessions. capd rebuilds a missing one from the index
    after a crash.

  Listing reads the summaries, and the index of the segment being written.
- **Counters** (records, drops, alerts, window packets) start again when gdpi makes the rings,
  as the rings themselves do.
- **The window scan runs under the worker barrier**, as every gdpi API handler does. It costs one
  pass over the window's records (16 MB) per alert, and the trigger is limited to 20 alerts a
  second. Measure on the lab appliance (CAP-01 open item).
- **Rollback safety.**
  - The installer records `gencore-capd.service` as absent when updating from a release
    without it, so a rollback removes the unit.
  - The agent now refuses an unknown subcommand instead of starting a second agent.
  - Captures are not part of the update snapshot (too large); a rollback moves them back like
    the telemetry spool.
- **Live test** (`TestLiveCapture`, dev VPP, 0 and 2 workers):
  - a policy-captured TCP exchange: 11 packets, both directions;
  - an on-alert UDP flow: the 5 packets held in the window plus the 3 after the alert, and
    nothing of a second flow on the same rule without an alert;
  - capd's segment exports a pcap that holds the server's answer.

## Addendum 2026-12-27: IPv6 sessions in the capture index

The segment index read IPv4 headers only. IPv6 sessions were kept, but listed as 0.0.0.0 with
protocol 0 and could not be found by address. The lab check over IPv6 found this.

- **Index format.** The index is now `GCIDX02`: 72-byte entries, with addresses in 16 bytes
  (IPv4 as IPv4-mapped).
  - capd reads IPv6 headers, stepping over the extension headers (hop-by-hop, routing,
    destination options, fragment) to the ports. A later fragment has no ports.
  - Segments in `GCIDX01` (48-byte entries) are still read, so captures from before the update
    stay listed.
- **Address filter.** It compares parsed addresses, so an IPv6 address matches in any spelling,
  with or without a port.
