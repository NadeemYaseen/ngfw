-- Third-party flows (TEL-09, ADR-0125): NetFlow v5/v9, IPFIX and sFlow from registered routers
-- and switches, collected by Central. Not mixed into gencore.flows, which is the firewall's own
-- record (zones, verdicts, applications). bytes and packets are scaled by sampling_rate (the
-- source's override, else what the exporter announced, else 1). Interface names are those
-- known at ingest (manual or SNMP). Kept 30 days like flows; ext_interface_1h keeps each
-- hour's load per source and interface for a year.
CREATE TABLE IF NOT EXISTS gencore.ext_flows
(
    ts            DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    flow_start    DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    flow_end      DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    source_id     LowCardinality(String),
    exporter      IPv6,
    flow_type     LowCardinality(String),
    sampling_rate UInt32,
    in_if         UInt32,
    out_if        UInt32,
    in_if_name    LowCardinality(String),
    out_if_name   LowCardinality(String),
    ip_version    UInt8,
    proto         UInt8,
    src_addr      IPv6,
    dst_addr      IPv6,
    src_port      UInt16,
    dst_port      UInt16,
    tcp_flags     UInt8,
    tos           UInt8,
    vlan          UInt16,
    src_as        UInt32,
    dst_as        UInt32,
    next_hop      IPv6,
    packets       UInt64,
    bytes         UInt64,
    ingested_at   DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (source_id, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

-- Hourly load per source and interface: in counts flows that entered on the interface, out
-- those that left on it.
CREATE TABLE IF NOT EXISTS gencore.ext_interface_1h
(
    ts DateTime('UTC'), source_id LowCardinality(String), if_index UInt32, if_name LowCardinality(String),
    bytes_in SimpleAggregateFunction(sum, UInt64), bytes_out SimpleAggregateFunction(sum, UInt64),
    packets_in SimpleAggregateFunction(sum, UInt64), packets_out SimpleAggregateFunction(sum, UInt64),
    flows SimpleAggregateFunction(sum, UInt64)
)
ENGINE = AggregatingMergeTree PARTITION BY toYYYYMM(ts) ORDER BY (source_id, ts, if_index, if_name)
TTL ts + INTERVAL 365 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.ext_interface_1h_mv TO gencore.ext_interface_1h AS
SELECT toStartOfHour(toDateTime(ts)) AS ts, source_id, tupleElement(d, 1) AS if_index, tupleElement(d, 2) AS if_name,
       if(tupleElement(d, 3), bytes, 0) AS bytes_in, if(tupleElement(d, 3), 0, bytes) AS bytes_out,
       if(tupleElement(d, 3), packets, 0) AS packets_in, if(tupleElement(d, 3), 0, packets) AS packets_out,
       1 AS flows
FROM gencore.ext_flows
ARRAY JOIN [(in_if, in_if_name, true), (out_if, out_if_name, false)] AS d
WHERE tupleElement(d, 1) != 0;
