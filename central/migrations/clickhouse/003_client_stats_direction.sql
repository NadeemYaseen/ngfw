-- Fix: client_stats_1m counted the source address of every flow, so reverse-direction flows
-- (server -> client) made servers appear as clients. Attribute both directions to the client:
-- the source of fwd flows and the destination of rev flows. Rows written before this migration
-- keep the old attribution and age out with the table TTL.
DROP VIEW IF EXISTS gencore.client_stats_1m_mv;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.client_stats_1m_mv TO gencore.client_stats_1m AS
SELECT toStartOfMinute(toDateTime(ts)) AS ts, device_id,
       if(direction = 'fwd', src_addr, dst_addr) AS src_addr, app,
       sum(bytes) AS bytes, sum(packets) AS packets, count() AS flows
FROM gencore.flows
GROUP BY ts, device_id, src_addr, app;
