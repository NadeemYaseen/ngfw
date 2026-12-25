-- Traffic by country per minute (UI-05, the dashboard's countries card): the bytes and
-- connections of each minute by the country of the far end, from the flow records' GeoIP
-- enrichment (TEL-08). The far end is the destination of a forward record and the source of a
-- reverse one; when that address is private (an inbound connection's server side), the other
-- side's country is used. Flows without a public address have no country and are not counted.
-- Kept with the other per-minute statistics (retention "stats", like app_stats_1m).
CREATE TABLE IF NOT EXISTS gencore.country_stats_1m
(
    ts DateTime('UTC'), device_id LowCardinality(String), country LowCardinality(String),
    bytes SimpleAggregateFunction(sum, UInt64), flows SimpleAggregateFunction(sum, UInt64)
)
ENGINE = AggregatingMergeTree PARTITION BY toYYYYMM(ts) ORDER BY (device_id, ts, country)
TTL ts + INTERVAL 365 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.country_stats_1m_mv TO gencore.country_stats_1m AS
SELECT toStartOfMinute(toDateTime(ts)) AS ts, device_id,
       replaceAll(toString(multiIf(direction = 'fwd' AND dst_country != toFixedString('', 2), dst_country,
                                   direction = 'rev' AND src_country != toFixedString('', 2), src_country,
                                   dst_country != toFixedString('', 2), dst_country, src_country)), '\0', '') AS country,
       sum(bytes) AS bytes, countIf(direction = 'fwd') AS flows
FROM gencore.flows
WHERE country != ''
GROUP BY ts, device_id, country;

-- History from the flows still kept, once: only minutes before the earliest the view has
-- written (running this file again, as every install and upgrade does, adds nothing).
INSERT INTO gencore.country_stats_1m
SELECT toStartOfMinute(toDateTime(ts)) AS ts, device_id,
       replaceAll(toString(multiIf(direction = 'fwd' AND dst_country != toFixedString('', 2), dst_country,
                                   direction = 'rev' AND src_country != toFixedString('', 2), src_country,
                                   dst_country != toFixedString('', 2), dst_country, src_country)), '\0', '') AS country,
       sum(bytes) AS bytes, countIf(direction = 'fwd') AS flows
FROM gencore.flows
WHERE country != ''
  AND toStartOfMinute(toDateTime(ts)) < (SELECT if(count() = 0, toStartOfMinute(now()), min(ts)) FROM gencore.country_stats_1m)
GROUP BY ts, device_id, country;
