-- L2 guard alerts (FW-14, ADR-0103): ARP/ND spoofing, address conflicts and loops seen by the
-- appliance. One row per alert: an address whose MAC changed (or flip-flops between two MACs),
-- a gateway or protected address that changed MAC, a host using an address leased to another
-- MAC, a host claiming the appliance's own address, a broadcast storm on a port and MAC
-- flapping on a bridge. addr and the MACs are empty for the port-level kinds. Kept 180 days
-- like IDS alerts.
CREATE TABLE IF NOT EXISTS gencore.l2_events
(
    ts          DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id   LowCardinality(String),
    kind        LowCardinality(String),
    severity    LowCardinality(String),
    interface   LowCardinality(String),
    addr        String,
    mac         String,
    prev_mac    String,
    rate        UInt64,
    text        String CODEC(ZSTD(3)),
    ingested_at DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (device_id, ts)
TTL toDateTime(ts) + INTERVAL 180 DAY
SETTINGS ttl_only_drop_parts = 1;
