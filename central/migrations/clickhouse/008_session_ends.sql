-- Session ends from the data plane (ADR-0101): gdpi's end-of-flow record, one row per flow it
-- freed, with why (fin, rst, policy, idle) and each direction's totals. The correlation engine
-- closes the matching session with this reason instead of guessing from idle time, and names the
-- application of short flows that ended before their classification record. src is the
-- initiator. Kept like flows.
CREATE TABLE IF NOT EXISTS gencore.session_ends
(
    ts             DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id      LowCardinality(String),
    session_id     UInt64,
    start_ts       DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    reason         LowCardinality(String),
    ip_version     UInt8,
    proto          UInt8,
    src_addr       IPv6,
    src_port       UInt16,
    dst_addr       IPv6,
    dst_port       UInt16,
    app            LowCardinality(String),
    app_category   LowCardinality(String),
    app_confidence UInt8,
    sni            String CODEC(ZSTD(3)),
    dpi_risks      Array(LowCardinality(String)),
    bytes_fwd      UInt64,
    bytes_rev      UInt64,
    pkts_fwd       UInt64,
    pkts_rev       UInt64,
    exporter       LowCardinality(String),
    ingested_at    DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (device_id, ts, src_addr, src_port)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;
