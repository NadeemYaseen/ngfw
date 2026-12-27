# ADR-0164: NATS JetStream buffer between the ingest gateway and ClickHouse

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore engineering (Claude)

## Context

The ingest gateway (ADR-0020) writes each device batch to ClickHouse before it answers.
That couples every device to ClickHouse:

- A ClickHouse outage or slow merge turns into 503s for the whole fleet. Each device then
  keeps its batches in its own buffer, and all of them retry at once when ClickHouse returns.
- Every device batch is one insert. ClickHouse works best with fewer, larger inserts, and a
  large fleet of small appliances sends many small batches.

ADR-0020 named NATS JetStream as the next step for very large fleets, behind the same gateway
contract. CEN-06 lists it as open, and CEN-10 targets 200 k flows/s.

## Decision

1. **Optional, off by default.** `GENCORE_CENTRAL_INGEST_NATS_URL` (Helm `ingest.nats.url`)
   turns it on. Small installations keep the direct path and run no extra service.
   - The NATS server runs as a separate service (for example the upstream nats Helm chart with
     JetStream), as ClickHouse and PostgreSQL do. Central uses the Go client only.
2. **The gateway still checks everything first.** That covers the table allow-list, size
   limits, gzip, row parsing and the `device_id` stamped from the certificate.
   - The stamped rows are then stored in one work-queue stream, `GENCORE_INGEST`, with one
     subject per table (`GENCORE_INGEST.<table>`), gzip-compressed.
   - A batch larger than the server's maximum message size is split at row boundaries.
   - The device is answered once JetStream has acknowledged the store.
3. **No silent loss.**
   - The stream is bounded (default 10 GiB) and refuses new batches when full (DiscardNew).
     The device gets the same retryable 503 as when ClickHouse is down and keeps the batch.
   - Messages older than MaxAge (default 72 h) are dropped by JetStream. This is a stated
     limit: ClickHouse down for three days.
   - Stream replicas are configurable (1 to 5; 3 on a three-node NATS cluster).
4. **Duplicates.**
   - Each message id hashes the device, the table and the content, and JetStream keeps one copy
     within its 2-minute duplicate window. A device that retries a batch after a lost answer
     therefore stores it once.
   - Each insert carries `insert_deduplication_token`, a hash of its messages' ids. A writer
     that dies after the insert but before its acks leads to a second insert with the same
     token, which ClickHouse drops on tables with insert deduplication on (all Replicated
     tables). Stream sequences are not used for the token, because they restart with a new
     stream.
5. **Writers.**
   - Every Central replica runs one writer on a shared durable pull consumer, so each message
     goes to one replica, and any replica can take over.
   - A writer fetches up to 4 MiB of messages, waiting up to 1 s for them. It joins the messages
     of one table into inserts of up to 16 MiB, then acknowledges them.
   - When ClickHouse is unavailable, the messages are put back with a 5 s delay.
   - When ClickHouse rejects a joined insert, the messages are written one by one. Only the
     message ClickHouse rejects on its own is removed and counted. This is what a direct
     rejection does today (4xx, dropped and counted).
6. **Credentials** come from a NATS credentials file (JWT and NKey seed), mounted from a
   Secret.

## Alternatives considered

- **Kafka.** Kafka is heavier to run (ZooKeeper or KRaft, partitions to size) for the same
  role. ADR-0006 already chose NATS for Central.
- **ClickHouse async inserts.** These cut the number of parts, but the gateway still waits on
  ClickHouse, so an outage still reaches devices.
- **A spool on each Central replica's disk.** It needs no new service, but a replica that dies
  strands its spool, and replicas cannot share the work.
- **gRPC streaming from devices.** It addresses per-request overhead, not decoupling
  (ADR-0020).

## Consequences

- Rows reach ClickHouse up to about a second later than now. Correlation and analytics read
  ClickHouse and are unaffected beyond that delay.
- Operators run a NATS server with JetStream storage sized for the outage they want to ride
  out. At 200 k flows/s and about 60 bytes of compressed row each, 10 GiB holds about 15
  minutes. The figure is an estimate (unverified); CEN-10 measures it.
- Central has no Prometheus endpoint yet. The buffer's counters (stored, written, retried,
  rejected) are registered only when a registerer is passed, as the gateway's own counters
  are.
- New dependency: nats.go (Apache-2.0). nats-server (Apache-2.0) is used in tests only.

## Tests

`TestBuffer`, against an in-process JetStream server and a fake ClickHouse, checks that:

- batches are accepted while ClickHouse is down and written once it is back;
- a retried batch is stored once;
- two writers share the work;
- inserts carry a deduplication token;
- a rejected batch is removed without its neighbours;
- identity is still checked.

`TestBufferChunks` checks the split of a batch above the message limit.
