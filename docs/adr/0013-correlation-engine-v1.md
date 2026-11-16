# ADR-0013: Session correlation v1 runs incrementally inside ClickHouse

- Status: accepted
- Date: 2026-11-16
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

TEL-06 builds one `gencore.sessions` row per session from flow records (IPFIX, both directions
and several export intervals per session), IDS alerts and client identity, for the session and
client explorers (UI-06) and client analytics (TEL-07). Flow rates reach 200 k records/s on the
datacenter tier (`04-performance-targets.md`), so re-aggregating hours of flows on every run is
not affordable, and telemetry can arrive late (the agent's disk buffer replays after outages,
ADR-0010).

## Decision

1. Correlation is a pair of `INSERT … SELECT` statements executed by the agent against the
   ClickHouse instance that holds the flows (local on large tiers, Central otherwise), every
   minute. No flow data is pulled into the agent.
2. Incremental and exactly-once: migration 002 adds `flows.ingested_at` (server default
   `now64(3)`, minmax skip index). Each tick processes the flows ingested in
   `(watermark, now − lateness]`, aggregates them per session, merges them with the session's
   current row (sums add, first-seen context such as zones and NAT is kept, the latest DPI
   verdict wins) and inserts the result with a higher `version`; `ReplacingMergeTree(version)`
   keeps the latest. The watermark is persisted in `<data_dir>/correlate.json` and only advances
   after both statements succeed. Late rows are therefore counted once, whatever their event time,
   as long as their session is younger than the lookback (6 h).
3. Session key: the gfw session id when the data plane provides it (FW-02); until then a hash of
   the direction-normalised 5-tuple, VRF and a 15-minute start bucket. Flowprobe direction
   (`fwd`/`rev`) is used to orient client and server.
4. Alerts and identity are small, so they are recomputed for every touched session instead of
   merged: alert count, most severe Suricata severity and `ips_action` (drop / alert / none) by the
   unordered 4-tuple within the lookback; client MAC, host name, user and device type by the latest
   `client_identity` row of the client address. Rule names come from the running policy.
5. A first statement re-inserts open sessions without flows for the idle timeout (5 min) as
   `closed = 1, close_reason = 'timeout'`. Session versions are seconds since 2026-01-01 times two,
   so both statements of a tick get distinct versions within `UInt32` until 2094.

## Alternatives considered

- **Streaming join in the agent** (consume flows/alerts in memory, emit sessions): lowest latency,
  but duplicates ClickHouse's aggregation, needs its own state persistence and memory bounds per
  tier, and cannot see rows that went through the disk buffer. Deferred to v2 if latency below a
  minute becomes a requirement.
- **Materialized views**: run per insert block, cannot merge with previous state across blocks for
  the same session or join alerts that arrive in other blocks. Rejected.
- **Full recomputation over the lookback every run**: simple and self-healing, but scans up to
  ~10⁹ rows per minute on the datacenter tier. Rejected.

## Consequences

- `agent/internal/correlate` (engine, watermark, metrics `gencore_correlate_*`), migration
  `central/migrations/clickhouse/002_ingested_at.sql`, `telemetry.correlate` process setting.
- Verified against a real ClickHouse server (`agent/internal/integration`): direction
  normalisation, merge without double counting across export intervals, empty windows, identity
  and alert joins, rule names, idle close.
- Known v1 limits: sessions spanning a 15-minute bucket boundary without a gfw id are split; alerts
  that arrive after a session's last flow update are attached only if another flow update follows;
  `capture_ref` and GeoIP fields stay empty until CAP-03 and TEL-08.
