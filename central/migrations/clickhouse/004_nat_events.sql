-- NAT event log (RFC 8158 information model; ADR-0039). One row per NAT session create/delete
-- and per exhaustion/quota event, as exported by VPP nat44-ed ("nat ipfix logging"). It answers
-- "which inside client used public address X, port Y at time T", the question operators are
-- asked by law enforcement and abuse desks, after the connection has ended. Ordered by the
-- public side so that lookup reads few granules; the inside address has a bloom filter for the
-- reverse question ("which public ports did this client use").
CREATE TABLE IF NOT EXISTS gencore.nat_events
(
    ts            DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id     LowCardinality(String),
    event         Enum8('other' = 0, 'create' = 1, 'delete' = 2, 'addresses_exhausted' = 3, 'ports_exhausted' = 4, 'quota_exceeded' = 5),
    ip_version    UInt8,
    proto         UInt8,
    vrf           UInt32,
    src_addr      IPv6,
    src_port      UInt16,
    nat_src_addr  IPv6,
    nat_src_port  UInt16,
    dst_addr      IPv6,
    dst_port      UInt16,
    nat_dst_addr  IPv6,
    nat_dst_port  UInt16,
    pool_id       UInt32,
    `limit`       UInt32,
    exporter      LowCardinality(String),
    ingested_at   DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1)),
    INDEX idx_nat_src src_addr TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (device_id, nat_src_addr, nat_src_port, ts)
TTL toDateTime(ts) + INTERVAL 180 DAY
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;
