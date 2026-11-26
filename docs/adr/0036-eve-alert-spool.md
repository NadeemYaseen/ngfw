# ADR-0036: Suricata alerts reach the agent through a file spool, protocol events over the socket

- Status: accepted
- Date: 2026-11-26
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

Suricata writes EVE records to the agent's unix stream socket (IDS-05). When the agent
restarts (upgrade, crash, configuration of the agent itself), Suricata loses the record it is
writing and every record until it reconnects. The lab measured one lost alert of five on a quick
restart (ADR-0033 addendum). A longer outage loses everything written during it. Alerts are the
security record; DNS, TLS and HTTP events are high-volume metadata.

Suricata's `eve-log` can write regular files with time-based rotation (`rotate-interval`,
strftime in `filename`), and several `eve-log` outputs can run side by side.

## Decision

1. **Alerts go to a spool directory.**
   - The agent-managed Suricata gets a second `eve-log`, `filetype: regular`, writing only
     `alert` records to `<data_dir>/eve-alerts/alerts-%Y-%m-%d-%H%M%S.json` with
     `rotate-interval: 10m`.
   - The socket output no longer carries alerts.
   - An operator-run Suricata (Demo A, renderers off) keeps sending alerts over the socket; the
     consumer accepts alerts from both.
2. **The agent reads the spool from a cursor.**
   - The consumer reads files in name order, from `{file, offset}` in `.cursor`, which it
     saves after each read.
   - Only complete lines are taken; a partial last line waits for the next poll (250 ms).
   - A file is finished once a newer file exists and it has stopped growing for one poll.
     Then it is deleted. A partial line left in a finished file is counted (`partial`).
3. **Delivery is at least once.** Records read after the last saved cursor can be read again
   after a crash; alerts are not deduplicated in stage 1.
4. **The spool is bounded.**
   - Unread files over 256 MiB are deleted oldest first, never the newest file.
   - Each deletion is counted (`gencore_eve_errors_total{reason="spool_dropped"}`) and logged.

## Alternatives considered

- **Spool every event type.** DNS, TLS and HTTP can be hundreds of records per second. Writing
  them all to disk costs SSD wear for data that is sampled metadata anyway.
- **Agent-side rotation (rename and SIGHUP).** It needs a signal path into the unit and races
  between the rename and Suricata's reopen. Suricata's own rotation needs neither.
- **A separate relay process owning the socket.** It moves the problem: the relay must then
  never restart, and it is one more component to ship and update.
- **Redis output.** It adds a server to the appliance only to buffer alerts.

## Consequences

- An agent restart or upgrade no longer loses alerts. Lab: four alerts written while the agent
  was stopped arrived when it started again. Real rotation was checked with a 30 s interval.
- Alerts reach ClickHouse up to one poll (250 ms) later than over the socket.
- Disk: alert files are small in normal operation, and the 256 MiB bound caps an outage.
- The protocol events are still lost while the agent restarts.
- Follow-ups: deduplicate alerts on a stable key in ClickHouse, and run the same reader for an
  operator's Suricata.

## Addendum 2026-11-26: validation runs and the spool

- Every `suricata -T` (the commit's configuration check, the ruleset check) opened the spool
  output and created an empty `alerts-*.json`. The consumer took that newer file for a
  rotation and deleted the file the running Suricata was writing.
- Two fixes:
  - validation runs disable the spool output (`--set outputs.0.eve-log.enabled=no`);
  - the consumer finishes a file only once a newer file has data. Empty files in between are
    removed as strays.
