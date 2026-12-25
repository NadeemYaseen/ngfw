# ADR-0107: ClickHouse cluster schema for Central (sharding and replication)

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: CEN-06 "cluster schema"

## Context

Central stores fleet telemetry in ClickHouse: flows, sessions, alerts, DNS/TLS/HTTP events,
rollups and L2 events (ADR-0020). The schema is written for one server, and appliances apply
the same migrations to their local ClickHouse. A fleet beyond one server's ingest rate or
disk, or one that must survive a server loss, needs a sharded, replicated cluster. The
queries must keep working unchanged:

- the agent's analytics catalogue, run by Central for gateway-fed devices;
- the correlation engine's INSERT…SELECT with JOINs (`pkg/correlate`);
- the ingest gateway's inserts.

## Decision

1. **One set of migrations, rewritten for a cluster at apply time** (`pkg/chschema`), when
   `GENCORE_CENTRAL_CLICKHOUSE_CLUSTER` names a `remote_servers` cluster:

   | Statement | On a cluster |
   | --- | --- |
   | `CREATE TABLE gencore.t … ENGINE = XMergeTree(args)` | `gencore_local.t ON CLUSTER` with `ReplicatedXMergeTree('/clickhouse/tables/{uuid}/{shard}', '{replica}', args)`, plus `gencore.t ON CLUSTER AS gencore_local.t ENGINE = Distributed(cluster, gencore_local, t, cityHash64(device_id))` (`rand()` for a table without `device_id`) |
   | `CREATE MATERIALIZED VIEW gencore.v TO gencore.t AS … FROM gencore.s` | in `gencore_local`, ON CLUSTER: each shard aggregates its own inserts |
   | `ALTER TABLE gencore.t …` | the local tables ON CLUSTER; column changes also on the Distributed table |
   | `DROP VIEW/TABLE` | ON CLUSTER, SYNC |
   | `INSERT INTO gencore.t SELECT …` (backfills) | unchanged, through the Distributed tables |
   | anything else | **refused**: a unit test rewrites every shipped statement, so a new migration kind fails CI instead of diverging |

   The migration ledger is a `ReplicatedReplacingMergeTree` spanning every node.
2. **Shard by device.** `cityHash64(device_id)` keeps all of a device's rows, aggregates and
   sessions on one shard. The following all stay correct per shard:
   - ReplacingMergeTree deduplication (keys start with `device_id`);
   - `FINAL`;
   - the materialized views;
   - correlation joins.

   Queries and inserts keep using `gencore.<table>`. Nothing in the agent's or Central's query
   code changes.
3. **Required session settings,** in the profile of the user Central connects as. Central
   checks them and the cluster's existence at start, and refuses to start without them:
   - `distributed_product_mode = local`: a JOIN or IN over a Distributed table reads the
     co-located local table on each shard. This is correct because of (2).
   - `distributed_foreground_insert = 1`: an insert is acknowledged once stored on its shard.
     The gateway's retry statuses rely on this.
   - `load_balancing = in_order`: a Central instance reads the replica it writes to, so the
     correlator sees its own merges.
4. **A reference deployment,** `central/deploy/clickhouse-cluster/`: `remote_servers` for
   2 shards × 2 replicas with `internal_replication`, per-node macros, the profile, and one
   Keeper. Production uses three Keeper nodes. `tools/ch-cluster/ch-cluster.sh` starts it in
   Docker for tests and CI.

## Alternatives considered

- **A second, hand-written set of cluster migrations:** two schemas to keep in step. They
  would drift. Rejected for the checked rewrite.
- **The `Replicated` database engine** (DDL replicated without ON CLUSTER): it still needs
  Distributed tables to shard, and it changes how operators run ad-hoc DDL. ON CLUSTER with
  Keeper is the documented, widely deployed pattern.
- **Shard by `rand()` or by time:** this spreads one device across shards. Correlation joins
  and ReplacingMergeTree deduplication would then need GLOBAL joins and cross-shard merges.
  Rejected.
- **Hot devices:** one very large device stays on one shard. Its size is bounded by an
  appliance's export rate (PERF targets), well below a shard's capacity.

## Consequences

- **Tested on a real 25.8 cluster** (2 shards × 2 replicas, one Keeper):
  - every migration applies, and applying again is a no-op;
  - 40 devices spread over both shards, no device is split, and each row exists on both
    replicas;
  - the materialized view aggregates through the Distributed table;
  - the agent's analytics, correlation, session-end, NAT log and L2 integration tests pass
    unchanged;
  - so does Central's gateway end-to-end test.

  CI runs all of this (job `clickhouse-cluster`).
- ON CLUSTER DDL needs every node up. A migration waits up to `distributed_ddl_task_timeout`
  and then fails. Central applies migrations at start, so an upgrade needs a healthy cluster.
- **Not measured:** ingest throughput on a cluster (CEN-10 benchmark). Resharding an existing
  cluster (adding shards) is ClickHouse's usual manual procedure. New devices land on the new
  shards' share of the hash.
- Appliances keep the single-server schema; only Central uses the rewrite.
