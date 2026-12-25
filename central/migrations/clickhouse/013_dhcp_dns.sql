-- DHCP fingerprints and DNS answers from gdpi (TEL-07, ADR-0129).
--
-- dhcp_events: one row per DHCP message gdpi exported: a client's discover, request or inform
-- (its host name, vendor class and parameter request list, the fingerprint), or a server's ack
-- (the address it gave the MAC). os_family and device_type are the agent's classification of
-- the message when it was stored (agent/internal/devclass); the client page classifies again
-- when it is read. Kept like the other protocol events (retention data set "web").
CREATE TABLE IF NOT EXISTS gencore.dhcp_events
(
    ts             DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id      LowCardinality(String),
    session_id     UInt64,
    mac            String,
    msg_type       LowCardinality(String),               -- discover, request, inform, ack
    hostname       String,
    vendor_class   LowCardinality(String),
    fingerprint    LowCardinality(String),               -- option 55 in order: "1,3,6,15"
    addr           IPv6,                                 -- the ack's address, or the client's (ciaddr); :: unknown
    requested_addr IPv6,                                 -- option 50; :: absent
    src_addr       IPv6,
    dst_addr       IPv6,
    os_family      LowCardinality(String),
    device_type    LowCardinality(String),
    exporter       LowCardinality(String),
    ingested_at    DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (device_id, mac, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

-- dhcp_devices: per appliance and MAC, when it was first and last seen and its latest DHCP
-- identity. Client messages give the name and fingerprint, any message with an address gives
-- the address. Read with -Merge (argMaxMerge) and GROUP BY device_id, mac. Kept a year after a
-- device was last seen (retention data set "stats").
CREATE TABLE IF NOT EXISTS gencore.dhcp_devices
(
    device_id    LowCardinality(String),
    mac          String,
    first_seen   SimpleAggregateFunction(min, DateTime64(3, 'UTC')),
    last_seen    SimpleAggregateFunction(max, DateTime64(3, 'UTC')),
    hostname     AggregateFunction(argMax, String, DateTime64(3, 'UTC')),
    vendor_class AggregateFunction(argMax, String, DateTime64(3, 'UTC')),
    fingerprint  AggregateFunction(argMax, String, DateTime64(3, 'UTC')),
    os_family    AggregateFunction(argMax, String, DateTime64(3, 'UTC')),
    device_type  AggregateFunction(argMax, String, DateTime64(3, 'UTC')),
    addr         AggregateFunction(argMax, IPv6, DateTime64(3, 'UTC')),
    messages     SimpleAggregateFunction(sum, UInt64)
)
ENGINE = AggregatingMergeTree
ORDER BY (device_id, mac)
TTL toDateTime(last_seen) + INTERVAL 365 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.dhcp_devices_mv TO gencore.dhcp_devices AS
SELECT e.device_id AS device_id, e.mac AS mac, min(e.ts) AS first_seen, max(e.ts) AS last_seen,
       argMaxStateIf(e.hostname, e.ts, e.msg_type != 'ack' AND e.hostname != '') AS hostname,
       argMaxStateIf(toString(e.vendor_class), e.ts, e.msg_type != 'ack') AS vendor_class,
       argMaxStateIf(toString(e.fingerprint), e.ts, e.msg_type != 'ack' AND e.fingerprint != '') AS fingerprint,
       argMaxStateIf(toString(e.os_family), e.ts, e.msg_type != 'ack' AND (e.fingerprint != '' OR e.vendor_class != '')) AS os_family,
       argMaxStateIf(toString(e.device_type), e.ts, e.msg_type != 'ack' AND (e.fingerprint != '' OR e.vendor_class != '')) AS device_type,
       argMaxStateIf(e.addr, e.ts, e.addr != toIPv6('::')) AS addr,
       count() AS messages
FROM gencore.dhcp_events AS e
WHERE e.mac != ''
GROUP BY e.device_id, e.mac;

-- dns_answers: one row per DNS response to an A or AAAA question gdpi saw over UDP: who asked,
-- which server answered, the name, the response code, the addresses (IPv4 mapped), the CNAME
-- chain's last target and the lowest TTL. The source for FQDN address objects. Kept like the
-- other protocol events (retention data set "web").
CREATE TABLE IF NOT EXISTS gencore.dns_answers
(
    ts          DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id   LowCardinality(String),
    session_id  UInt64,
    client_addr IPv6,
    client_port UInt16,
    server_addr IPv6,
    query       String CODEC(ZSTD(3)),
    qtype       LowCardinality(String),                  -- A, AAAA
    rcode       LowCardinality(String),                  -- NOERROR, NXDOMAIN, SERVFAIL, ...
    answers     Array(IPv6),
    cname       String CODEC(ZSTD(3)),
    ttl         UInt32,
    exporter    LowCardinality(String),
    ingested_at DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (device_id, ts, query)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;
