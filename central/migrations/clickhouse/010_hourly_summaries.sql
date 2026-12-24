-- Hourly summaries for reports and long periods (TEL-15, ADR-0110, ADR-0111). Flows are kept 30
-- days and web events 30; these tables keep each hour's usage per client, user, zone and
-- application, and per site and web category, for two years, so daily, weekly, monthly and
-- yearly reports (with client, user or zone filters) read summaries rather than raw records,
-- and their days begin at midnight in the appliance's time zone (hours, not UTC days).
-- zone and client are the client side of the flow: fwd flows come from the client (in_zone,
-- src), rev flows go to it (out_zone, dst).
CREATE TABLE IF NOT EXISTS gencore.usage_1h
(
    ts DateTime('UTC'), device_id LowCardinality(String), zone LowCardinality(String), user LowCardinality(String),
    client_addr IPv6, app LowCardinality(String), app_category LowCardinality(String),
    bytes_up SimpleAggregateFunction(sum, UInt64), bytes_down SimpleAggregateFunction(sum, UInt64),
    flows SimpleAggregateFunction(sum, UInt64), denied SimpleAggregateFunction(sum, UInt64)
)
ENGINE = AggregatingMergeTree PARTITION BY toYYYYMM(ts) ORDER BY (device_id, ts, zone, user, client_addr, app, app_category)
TTL ts + INTERVAL 730 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.usage_1h_mv TO gencore.usage_1h AS
SELECT toStartOfHour(toDateTime(ts)) AS ts, device_id, if(direction = 'fwd', in_zone, out_zone) AS zone, client_user AS user,
       if(direction = 'fwd', src_addr, dst_addr) AS client_addr, app, app_category,
       sumIf(bytes, direction = 'fwd') AS bytes_up, sumIf(bytes, direction = 'rev') AS bytes_down,
       count() AS flows, countIf(verdict IN ('deny', 'reject')) AS denied
FROM gencore.flows
GROUP BY ts, device_id, zone, user, client_addr, app, app_category;

-- Sites: the registrable domain of the TLS SNI, with the web categories the flow matched (as
-- an array, so a site's bytes count once; the categories report expands it with arrayJoin).
CREATE TABLE IF NOT EXISTS gencore.sites_1h
(
    ts DateTime('UTC'), device_id LowCardinality(String), zone LowCardinality(String), user LowCardinality(String),
    client_addr IPv6, site String, categories Array(LowCardinality(String)),
    bytes SimpleAggregateFunction(sum, UInt64), flows SimpleAggregateFunction(sum, UInt64),
    denied SimpleAggregateFunction(sum, UInt64)
)
ENGINE = AggregatingMergeTree PARTITION BY toYYYYMM(ts) ORDER BY (device_id, ts, zone, user, client_addr, site, categories)
TTL ts + INTERVAL 730 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.sites_1h_mv TO gencore.sites_1h AS
SELECT toStartOfHour(toDateTime(ts)) AS ts, device_id, if(direction = 'fwd', in_zone, out_zone) AS zone, client_user AS user,
       if(direction = 'fwd', src_addr, dst_addr) AS client_addr,
       cutToFirstSignificantSubdomain(sni) AS site,
       arraySort(web_categories) AS categories,
       sum(bytes) AS bytes, count() AS flows, countIf(verdict IN ('deny', 'reject')) AS denied
FROM gencore.flows
WHERE sni != ''
GROUP BY ts, device_id, zone, user, client_addr, site, categories;

-- History from the flows still kept, once: only hours before the earliest each view has written
-- (running this file again, as every install and upgrade does, adds nothing). Flows of the hour
-- the view was created in, before its creation, are not carried over.
INSERT INTO gencore.usage_1h
SELECT toStartOfHour(toDateTime(ts)) AS ts, device_id, if(direction = 'fwd', in_zone, out_zone) AS zone, client_user AS user,
       if(direction = 'fwd', src_addr, dst_addr) AS client_addr, app, app_category,
       sumIf(bytes, direction = 'fwd') AS bytes_up, sumIf(bytes, direction = 'rev') AS bytes_down,
       count() AS flows, countIf(verdict IN ('deny', 'reject')) AS denied
FROM gencore.flows
WHERE toStartOfHour(toDateTime(ts)) < (SELECT if(count() = 0, toStartOfHour(now()), min(ts)) FROM gencore.usage_1h)
GROUP BY ts, device_id, zone, user, client_addr, app, app_category;

INSERT INTO gencore.sites_1h
SELECT toStartOfHour(toDateTime(ts)) AS ts, device_id, if(direction = 'fwd', in_zone, out_zone) AS zone, client_user AS user,
       if(direction = 'fwd', src_addr, dst_addr) AS client_addr,
       cutToFirstSignificantSubdomain(sni) AS site,
       arraySort(web_categories) AS categories,
       sum(bytes) AS bytes, count() AS flows, countIf(verdict IN ('deny', 'reject')) AS denied
FROM gencore.flows
WHERE sni != '' AND toStartOfHour(toDateTime(ts)) < (SELECT if(count() = 0, toStartOfHour(now()), min(ts)) FROM gencore.sites_1h)
GROUP BY ts, device_id, zone, user, client_addr, site, categories;
