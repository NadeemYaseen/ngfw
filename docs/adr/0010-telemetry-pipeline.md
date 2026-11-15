# ADR-0010: Telemetry pipeline — ClickHouse HTTP writer with disk-backed buffering

- Status: accepted
- Date: 2026-11-15
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

AGT-05 needs one path from every telemetry source on the appliance (VPP stats, IPFIX flows,
Suricata EVE, DHCP leases, later correlation output) into ClickHouse, either the local instance
(tiers with ≥16 GB RAM, `hwprofile.Plan.RunClickHouse`) or Central's cluster. Requirements from
`01-architecture.md` and `04-performance-targets.md`: tens of thousands of rows per second at
peak, no data loss across short ClickHouse outages, bounded disk and memory use, and explicit
backpressure so flows never starve alerts.

## Decision

1. **Transport: ClickHouse HTTP interface, `INSERT … FORMAT JSONEachRow`, gzip-compressed, one
   request per batch.** No client library is added: the standard library covers it, the format
   is self-describing (schema evolution with `input_format_skip_unknown_fields`), the same code
   talks to a local server and to Central behind TLS, and the batches are human-readable when
   spilled. The native protocol (`clickhouse-go`/`ch-go`) would save CPU at the server, not on the
   appliance; revisit when a tier measures JSON encoding as a bottleneck (expected well above
   100 k rows/s per appliance, which exceeds the flow-export targets).
2. **Batching per table** with a policy of max rows / max bytes / max age (defaults 10 000 rows,
   4 MiB, 2 s). Sources push typed Go structs whose JSON tags are the column names; encoding
   happens at push time so a malformed row fails at its source, not in the writer.
3. **Spill to disk, replay in order.** When a write fails for a retryable reason (network, 5xx,
   429) the batch is written as a segment file under `<data_dir>/telemetry/<table>/` and the sink
   is backed off exponentially (1 s … 60 s). Replay drains segments oldest-first once a probe
   succeeds. The buffer has one byte quota for the appliance (default 512 MiB).
4. **Backpressure is a per-table policy, decided by the table owner.** `DropNewest` (flows,
   health samples): when the quota is reached, new batches are dropped and counted. Evict-oldest
   (alerts, protocol events): the oldest segments are deleted to make room. In-memory queues are
   capped per table as well; beyond the cap the oldest rows are dropped. Dropping is always
   counted (`gencore_telemetry_rows_total{outcome="dropped"}`) and never silent.
5. **Non-retryable failures discard the batch.** A 4xx with a ClickHouse exception means the rows
   do not fit the schema; retrying cannot help, so the batch is logged and dropped instead of
   blocking the queue behind it.
6. **Readiness semantics**: a down ClickHouse keeps the appliance *ready* while the disk buffer
   has room; the `telemetry` check fails only when data is being lost (spilling disabled or
   buffer over 90 %).
7. **Device identity**: rows carry `device_id`, a UUIDv4 generated once into
   `<data_dir>/device-id` (`agent/internal/deviceid`); Central enrollment (AGT-07) reuses it.

## Alternatives considered

- **clickhouse-go native protocol**: faster server-side parsing, but adds a large dependency and
  its own connection pooling; our bottleneck is the data plane, not the writer. Deferred.
- **Async inserts (`async_insert=1`) instead of our own batching**: moves buffering into
  ClickHouse memory and loses data on a server restart; our disk buffer must exist anyway for
  outages. Rejected.
- **Kafka/NATS between agent and ClickHouse**: operational weight on an appliance; Central may
  still front its cluster with NATS (ADR-0006) without changing this writer.
- **Write-ahead log for every row** (log first, batch from the log): maximal durability but
  doubles disk writes at flow-export rates; segment-per-failed-batch covers the outage case
  without touching the fast path.

## Consequences

- `agent/internal/telemetry`: `Pipeline`, `Table`, `Policy`, `Sink` (+ `ClickHouseHTTP`),
  `Source`, `HealthSource` (device_health from VPP stats and agent runtime). Metrics:
  rows/batches by outcome, flush latency, disk-buffer bytes, sink up.
- TEL-03 (IPFIX collector), IDS-05 (EVE consumer) and TEL-05 (identity) implement `Source` and
  register their tables with the policy above; TEL-06 writes `sessions` through the same path.
- Process config `telemetry` section in `agentcfg` (URL, database, credentials file, batch and
  buffer limits); the appliance document keeps only user-facing retention settings.
