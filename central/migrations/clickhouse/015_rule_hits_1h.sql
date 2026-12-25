-- Rule hit history (FW-05): each hour's connections, denials, bytes and last hit per policy
-- rule, from the flow records' rule_id (the rule that decided the connection: stage 1, or gfw
-- v2's zone pair, ADR-0145). Kept two years with the other summaries, so "rules not hit in 90
-- days" and a rule's use over time read this, not raw flows (kept 30 days).
-- A connection has several flow records (one per active timeout and direction); it counts once
-- per hour it was seen: the forward records' (addresses, ports, protocol, start) are counted
-- distinct (uniq, merged across inserts and parts). A denied attempt has one record (deny log,
-- ADR-0056).
CREATE TABLE IF NOT EXISTS gencore.rule_hits_1h
(
    ts DateTime('UTC'), device_id LowCardinality(String), rule_id LowCardinality(String),
    connections AggregateFunction(uniq, UInt64), denied AggregateFunction(uniq, UInt64),
    bytes SimpleAggregateFunction(sum, UInt64), last_hit SimpleAggregateFunction(max, DateTime('UTC'))
)
ENGINE = AggregatingMergeTree PARTITION BY toYYYYMM(ts) ORDER BY (device_id, ts, rule_id)
TTL ts + INTERVAL 730 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.rule_hits_1h_mv TO gencore.rule_hits_1h AS
SELECT toStartOfHour(toDateTime(ts)) AS ts, device_id, rule_id,
       uniqStateIf(cityHash64(src_addr, dst_addr, src_port, dst_port, proto, flow_start), direction = 'fwd' AND verdict NOT IN ('deny', 'reject')) AS connections,
       uniqStateIf(cityHash64(src_addr, dst_addr, src_port, dst_port, proto, flow_start), verdict IN ('deny', 'reject')) AS denied,
       sum(bytes) AS bytes, max(toDateTime(flow_end)) AS last_hit
FROM gencore.flows
WHERE rule_id != ''
GROUP BY ts, device_id, rule_id;

-- History from the flows still kept, once: only hours before the earliest the view has written
-- (running this file again, as every install and upgrade does, adds nothing).
INSERT INTO gencore.rule_hits_1h
SELECT toStartOfHour(toDateTime(ts)) AS ts, device_id, rule_id,
       uniqStateIf(cityHash64(src_addr, dst_addr, src_port, dst_port, proto, flow_start), direction = 'fwd' AND verdict NOT IN ('deny', 'reject')) AS connections,
       uniqStateIf(cityHash64(src_addr, dst_addr, src_port, dst_port, proto, flow_start), verdict IN ('deny', 'reject')) AS denied,
       sum(bytes) AS bytes, max(toDateTime(flow_end)) AS last_hit
FROM gencore.flows
WHERE rule_id != ''
  AND toStartOfHour(toDateTime(ts)) < (SELECT if(count() = 0, toStartOfHour(now()), min(ts)) FROM gencore.rule_hits_1h)
GROUP BY ts, device_id, rule_id;
