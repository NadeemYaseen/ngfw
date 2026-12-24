-- Daily summaries for reports and long periods (TEL-15, ADR-0110). Flows are kept 30 days and
-- web events 30; these tables keep a day's usage per client, user, zone and application, and
-- per site and web category, for two years, so daily, weekly, monthly and yearly reports
-- (with client, user or zone filters) read a few thousand rows a day rather than raw records.
-- zone and client are the client side of the flow: fwd flows come from the client (in_zone,
-- src), rev flows go to it (out_zone, dst).
CREATE TABLE IF NOT EXISTS gencore.usage_1d
(
    ts Date, device_id LowCardinality(String), zone LowCardinality(String), user LowCardinality(String),
    client_addr IPv6, app LowCardinality(String), app_category LowCardinality(String),
    bytes_up SimpleAggregateFunction(sum, UInt64), bytes_down SimpleAggregateFunction(sum, UInt64),
    flows SimpleAggregateFunction(sum, UInt64), denied SimpleAggregateFunction(sum, UInt64)
)
ENGINE = AggregatingMergeTree PARTITION BY toYYYYMM(ts) ORDER BY (device_id, ts, zone, user, client_addr, app, app_category)
TTL ts + INTERVAL 730 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.usage_1d_mv TO gencore.usage_1d AS
SELECT toDate(ts) AS ts, device_id, if(direction = 'fwd', in_zone, out_zone) AS zone, client_user AS user,
       if(direction = 'fwd', src_addr, dst_addr) AS client_addr, app, app_category,
       sumIf(bytes, direction = 'fwd') AS bytes_up, sumIf(bytes, direction = 'rev') AS bytes_down,
       count() AS flows, countIf(verdict IN ('deny', 'reject')) AS denied
FROM gencore.flows
GROUP BY ts, device_id, zone, user, client_addr, app, app_category;

-- Sites: the registrable domain of the TLS SNI, with the web categories the flow matched
-- ('' when none).
CREATE TABLE IF NOT EXISTS gencore.sites_1d
(
    ts Date, device_id LowCardinality(String), zone LowCardinality(String), user LowCardinality(String),
    client_addr IPv6, site String, category LowCardinality(String),
    bytes SimpleAggregateFunction(sum, UInt64), flows SimpleAggregateFunction(sum, UInt64),
    denied SimpleAggregateFunction(sum, UInt64)
)
ENGINE = AggregatingMergeTree PARTITION BY toYYYYMM(ts) ORDER BY (device_id, ts, zone, user, client_addr, site, category)
TTL ts + INTERVAL 730 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.sites_1d_mv TO gencore.sites_1d AS
SELECT toDate(ts) AS ts, device_id, if(direction = 'fwd', in_zone, out_zone) AS zone, client_user AS user,
       if(direction = 'fwd', src_addr, dst_addr) AS client_addr,
       cutToFirstSignificantSubdomain(sni) AS site,
       arrayJoin(if(empty(web_categories), [''], web_categories)) AS category,
       sum(bytes) AS bytes, count() AS flows, countIf(verdict IN ('deny', 'reject')) AS denied
FROM gencore.flows
WHERE sni != ''
GROUP BY ts, device_id, zone, user, client_addr, site, category;

-- History from the flows still kept, once: only days before the earliest each view has written
-- (running this file again, as every install and upgrade does, adds nothing). The day the view
-- was created is not carried over.
INSERT INTO gencore.usage_1d
SELECT toDate(ts) AS ts, device_id, if(direction = 'fwd', in_zone, out_zone) AS zone, client_user AS user,
       if(direction = 'fwd', src_addr, dst_addr) AS client_addr, app, app_category,
       sumIf(bytes, direction = 'fwd') AS bytes_up, sumIf(bytes, direction = 'rev') AS bytes_down,
       count() AS flows, countIf(verdict IN ('deny', 'reject')) AS denied
FROM gencore.flows
WHERE toDate(ts) < (SELECT if(count() = 0, today(), min(ts)) FROM gencore.usage_1d)
GROUP BY ts, device_id, zone, user, client_addr, app, app_category;

INSERT INTO gencore.sites_1d
SELECT toDate(ts) AS ts, device_id, if(direction = 'fwd', in_zone, out_zone) AS zone, client_user AS user,
       if(direction = 'fwd', src_addr, dst_addr) AS client_addr,
       cutToFirstSignificantSubdomain(sni) AS site,
       arrayJoin(if(empty(web_categories), [''], web_categories)) AS category,
       sum(bytes) AS bytes, count() AS flows, countIf(verdict IN ('deny', 'reject')) AS denied
FROM gencore.flows
WHERE sni != '' AND toDate(ts) < (SELECT if(count() = 0, today(), min(ts)) FROM gencore.sites_1d)
GROUP BY ts, device_id, zone, user, client_addr, site, category;
