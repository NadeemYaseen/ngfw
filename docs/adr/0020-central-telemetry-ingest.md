# ADR-0020: Telemetry from Central-managed devices goes through an ingest gateway

- Status: accepted
- Date: 2026-11-16
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

ADR-0010 defined the agent's telemetry writer: batched `JSONEachRow` over the ClickHouse HTTP
interface with a disk buffer. It left open whether a device without local ClickHouse writes
straight to Central's cluster. Writing straight to the cluster means:

- every appliance holds ClickHouse credentials able to insert into every table;
- a compromised device could write rows under another device's `device_id`, which is threat
  model `threat-model-central.md` TB2;
- nothing between device and database can apply quotas or backpressure per device.

Devices already have a strong identity on the mTLS device channel (ADR-0015).

## Decision

1. **Ingest gateway on the device listener.** `POST /device/v1/telemetry/{table}` takes one batch
   as the agent's writer produces it: newline-delimited JSON, optionally gzip. Central forwards
   it to ClickHouse with its own credentials. Devices hold no database credentials.
2. **Table allow-list.** Devices may write only these tables: `flows`, `ids_alerts`,
   `dns_events`, `tls_events`, `http_events`, `client_identity`, `capture_index` and
   `device_health`. Derived tables (`sessions`, the `*_1m` rollups) are written only by Central.
3. **Identity stamping.** Every row must be a JSON object. Its `device_id` is set to the
   certificate's device id. A row naming a different device fails the whole batch with 422, and
   the gateway counts the failure, since it suggests tampering. A row without `device_id` gets
   one.
4. **Limits and backpressure.**
   - A batch may be at most 8 MiB compressed and 64 MiB uncompressed, with rows of at most
     1 MiB.
   - Each device may have two batches in flight. Beyond that it gets 429.
   - An unreachable ClickHouse or a ClickHouse 5xx gives 503 with `Retry-After`.
   - A ClickHouse 4xx (rows that do not fit the schema) gives 422.

   The agent's existing retry rules apply unchanged: 5xx and 429 are retried from the disk
   buffer, and 4xx is dropped and counted.
5. **Agent mode.** `telemetry.via_central: true` in the agent process config makes an enrolled
   agent use the gateway sink instead of ClickHouse HTTP. In this mode the appliance runs no
   correlation (TEL-06) and its local analytics API answers 503. Correlation for these devices
   moves to Central in a later CEN-06 step.

## Alternatives considered

- **Per-device ClickHouse users with row policies.** ClickHouse can restrict inserts per user,
  but provisioning thousands of database users, rotating their credentials and keeping them in
  step with enrolment duplicates the device identity we already have.
- **NATS JetStream in front of ClickHouse.** It is the likely next step for very large fleets
  (CEN-10 targets 200 k flows/s). The gateway contract (a table and a batch of rows) is what a
  NATS consumer would also need, so it can be added behind the gateway later.
- **gRPC streaming.** It would cut per-batch overhead slightly. HTTP/2 over the existing
  listener already multiplexes, and batches are large.

## Consequences

- The gateway re-encodes every row to stamp the identity. That costs CPU in Central. A
  benchmark is part of CEN-10, and the fallback is to verify `device_id` without re-encoding.
- Central's ClickHouse credentials and URL are Central configuration:
  `GENCORE_CENTRAL_CLICKHOUSE_URL`, `GENCORE_CENTRAL_CLICKHOUSE_USER` and
  `GENCORE_CENTRAL_CLICKHOUSE_PASSWORD_FILE`.
