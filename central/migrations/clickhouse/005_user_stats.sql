-- User identity in flows (TEL-13, ADR-0055). The collector stamps each flow with the user
-- logged in at its client address (a new column: older rows read as no user). user_stats_1m sums
-- the stamped flows per minute, user, client address and application, so user reports do not
-- scan flows; flows without a user are not counted there.
ALTER TABLE gencore.flows ADD COLUMN IF NOT EXISTS client_user LowCardinality(String) AFTER dst_asn;

CREATE TABLE IF NOT EXISTS gencore.user_stats_1m
(
    ts DateTime('UTC'), device_id LowCardinality(String), user LowCardinality(String),
    client_addr IPv6, app LowCardinality(String),
    bytes SimpleAggregateFunction(sum, UInt64), packets SimpleAggregateFunction(sum, UInt64),
    flows SimpleAggregateFunction(sum, UInt64)
)
ENGINE = AggregatingMergeTree PARTITION BY toYYYYMM(ts) ORDER BY (device_id, ts, user, client_addr, app)
TTL ts + INTERVAL 365 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.user_stats_1m_mv TO gencore.user_stats_1m AS
SELECT toStartOfMinute(toDateTime(ts)) AS ts, device_id, client_user AS user,
       if(direction = 'fwd', src_addr, dst_addr) AS client_addr, app,
       sum(bytes) AS bytes, sum(packets) AS packets, count() AS flows
FROM gencore.flows
WHERE client_user != ''
GROUP BY ts, device_id, user, client_addr, app;
