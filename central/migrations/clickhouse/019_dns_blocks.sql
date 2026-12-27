-- The DNS filter log (ENG-04, ADR-0153).
--
-- dns_blocks: one row per lookup the appliance's resolver blocked, from Unbound's rpz-log
-- lines: the client that asked, the name and type, what blocked it (list_kind feed or
-- category, and its name), the rule that matched (the feed's entry, e.g. *.bad.example) and the
-- action (nxdomain, nodata, drop, ...). Kept like the other protocol events (retention data set
-- "web").
CREATE TABLE IF NOT EXISTS gencore.dns_blocks
(
    ts          DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id   LowCardinality(String),
    client      IPv6,
    qname       String,
    qtype       LowCardinality(String),
    list_kind   LowCardinality(String),
    list        LowCardinality(String),
    rule        String,
    action      LowCardinality(String),
    ingested_at DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (device_id, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;
