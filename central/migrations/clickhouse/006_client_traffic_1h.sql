-- Per-client traffic by hour for long periods (client page: month, year, all; customer request
-- 2026-12-09). client_stats_1m does not split upload from download and keeps a year at minute
-- resolution; this table keeps two years at hour resolution, per client address and
-- application, upload (fwd: from the client) and download (rev: to the client) apart.
CREATE TABLE IF NOT EXISTS gencore.client_traffic_1h
(
    ts DateTime('UTC'), device_id LowCardinality(String), client_addr IPv6, app LowCardinality(String),
    bytes_up SimpleAggregateFunction(sum, UInt64), bytes_down SimpleAggregateFunction(sum, UInt64),
    flows SimpleAggregateFunction(sum, UInt64)
)
ENGINE = AggregatingMergeTree PARTITION BY toYYYYMM(ts) ORDER BY (device_id, client_addr, ts, app)
TTL ts + INTERVAL 730 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.client_traffic_1h_mv TO gencore.client_traffic_1h AS
SELECT toStartOfHour(toDateTime(ts)) AS ts, device_id,
       if(direction = 'fwd', src_addr, dst_addr) AS client_addr, app,
       sumIf(bytes, direction = 'fwd') AS bytes_up, sumIf(bytes, direction = 'rev') AS bytes_down,
       count() AS flows
FROM gencore.flows
GROUP BY ts, device_id, client_addr, app;

-- History from the flows still kept (30 days), once: only hours before the earliest the view
-- has written, so running this file again (every install and upgrade does) adds nothing.
-- Flows of the hour the view was created in, before its creation, are not carried over.
INSERT INTO gencore.client_traffic_1h
SELECT toStartOfHour(toDateTime(ts)) AS ts, device_id,
       if(direction = 'fwd', src_addr, dst_addr) AS client_addr, app,
       sumIf(bytes, direction = 'fwd') AS bytes_up, sumIf(bytes, direction = 'rev') AS bytes_down,
       count() AS flows
FROM gencore.flows
WHERE toStartOfHour(toDateTime(ts)) < (SELECT if(count() = 0, toStartOfHour(now()), min(ts)) FROM gencore.client_traffic_1h)
GROUP BY ts, device_id, client_addr, app;
