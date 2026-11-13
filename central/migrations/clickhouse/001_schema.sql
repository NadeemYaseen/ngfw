-- Gencore ClickHouse schema v1 (TEL-04). Applied by gencore-agent (local) and Central (cluster).
-- Conventions: ts = event time (DateTime64(3, 'UTC')), device_id = appliance UUID string,
-- partitions by day, TTL from retention settings (defaults below; overridden per tier).

CREATE DATABASE IF NOT EXISTS gencore;

-- Raw flow records: VPP flowprobe IPFIX + gdpi enrichment, one row per (flow, export interval).
CREATE TABLE IF NOT EXISTS gencore.flows
(
    ts            DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    flow_start    DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    flow_end      DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id     LowCardinality(String),
    session_id    UInt64 CODEC(ZSTD(1)),              -- gfw session id (0 if unknown)
    vrf           UInt32,
    in_if         LowCardinality(String),
    out_if        LowCardinality(String),
    in_zone       LowCardinality(String),
    out_zone      LowCardinality(String),
    direction     Enum8('fwd' = 1, 'rev' = 2),
    ip_version    UInt8,
    proto         UInt8,
    src_addr      IPv6,                                -- IPv4 mapped as ::ffff:a.b.c.d
    dst_addr      IPv6,
    src_port      UInt16,
    dst_port      UInt16,
    nat_src_addr  IPv6,
    nat_dst_addr  IPv6,
    nat_src_port  UInt16,
    nat_dst_port  UInt16,
    tcp_flags     UInt8,
    packets       UInt64 CODEC(T64, ZSTD(1)),
    bytes         UInt64 CODEC(T64, ZSTD(1)),
    tos           UInt8,
    rule_id       LowCardinality(String),
    verdict       Enum8('allow' = 1, 'deny' = 2, 'reject' = 3, 'bypass' = 4),
    app           LowCardinality(String),              -- nDPI master.app name
    app_category  LowCardinality(String),
    app_confidence UInt8,
    sni           String CODEC(ZSTD(3)),
    ja4           LowCardinality(String),
    dpi_risks     Array(LowCardinality(String)),
    src_country   LowCardinality(FixedString(2)),
    dst_country   LowCardinality(FixedString(2)),
    src_asn       UInt32,
    dst_asn       UInt32,
    exporter      LowCardinality(String)               -- 'vpp' | third-party exporter IP
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (device_id, ts, src_addr, dst_addr, dst_port)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;

-- Correlated sessions: one row per session (updated by the correlation engine; latest version wins).
CREATE TABLE IF NOT EXISTS gencore.sessions
(
    session_id    UInt64,
    device_id     LowCardinality(String),
    version       UInt32,                              -- correlation engine revision (ReplacingMergeTree)
    start_ts      DateTime64(3, 'UTC'),
    end_ts        DateTime64(3, 'UTC'),
    closed        UInt8,
    close_reason  LowCardinality(String),              -- fin, rst, timeout, policy, failover
    in_zone       LowCardinality(String),
    out_zone      LowCardinality(String),
    vrf           UInt32,
    ip_version    UInt8,
    proto         UInt8,
    src_addr      IPv6,
    dst_addr      IPv6,
    src_port      UInt16,
    dst_port      UInt16,
    nat_src_addr  IPv6,
    nat_src_port  UInt16,
    nat_dst_addr  IPv6,
    nat_dst_port  UInt16,
    rule_id       LowCardinality(String),
    rule_name     LowCardinality(String),
    verdict       Enum8('allow' = 1, 'deny' = 2, 'reject' = 3, 'bypass' = 4),
    app           LowCardinality(String),
    app_category  LowCardinality(String),
    sni           String CODEC(ZSTD(3)),
    ja4           LowCardinality(String),
    dpi_risks     Array(LowCardinality(String)),
    client_mac    LowCardinality(String),
    client_host   String,
    client_user   LowCardinality(String),
    client_device_type LowCardinality(String),
    dst_country   LowCardinality(FixedString(2)),
    dst_asn       UInt32,
    pkts_fwd      UInt64, pkts_rev UInt64,
    bytes_fwd     UInt64, bytes_rev UInt64,
    ids_alert_count UInt32,
    ids_max_severity UInt8,
    ips_action    LowCardinality(String),              -- none, alert, drop, bypass
    capture_ref   String                               -- capture_index key, empty if none
)
ENGINE = ReplacingMergeTree(version)
PARTITION BY toDate(start_ts)
ORDER BY (device_id, start_ts, session_id)
TTL toDateTime(start_ts) + INTERVAL 90 DAY
SETTINGS ttl_only_drop_parts = 1;

-- Suricata EVE alerts.
CREATE TABLE IF NOT EXISTS gencore.ids_alerts
(
    ts            DateTime64(3, 'UTC'),
    device_id     LowCardinality(String),
    session_id    UInt64,
    flow_id       UInt64,                              -- Suricata flow_id
    in_zone       LowCardinality(String),
    out_zone      LowCardinality(String),
    src_addr      IPv6, dst_addr IPv6,
    src_port      UInt16, dst_port UInt16,
    proto         LowCardinality(String),
    app_proto     LowCardinality(String),
    sid           UInt32,
    gid           UInt32,
    rev           UInt32,
    signature     String,
    category      LowCardinality(String),
    severity      UInt8,
    action        Enum8('allowed' = 1, 'blocked' = 2),
    ruleset       LowCardinality(String),
    metadata      Map(LowCardinality(String), String),
    payload_printable String CODEC(ZSTD(3)),
    raw           String CODEC(ZSTD(3))                -- full EVE JSON for forensics
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (device_id, ts, severity, sid)
TTL toDateTime(ts) + INTERVAL 180 DAY
SETTINGS ttl_only_drop_parts = 1;

-- Protocol event tables (from Suricata EVE and/or gdpi).
CREATE TABLE IF NOT EXISTS gencore.dns_events
(
    ts DateTime64(3, 'UTC'), device_id LowCardinality(String), session_id UInt64,
    src_addr IPv6, dst_addr IPv6, client_user LowCardinality(String),
    query String, qtype LowCardinality(String), rcode LowCardinality(String),
    answers Array(String), ttl UInt32, blocked UInt8, block_list LowCardinality(String)
)
ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (device_id, ts, query)
TTL toDateTime(ts) + INTERVAL 30 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS gencore.tls_events
(
    ts DateTime64(3, 'UTC'), device_id LowCardinality(String), session_id UInt64,
    src_addr IPv6, dst_addr IPv6, dst_port UInt16,
    sni String, version LowCardinality(String), cipher LowCardinality(String),
    ja4 LowCardinality(String), ja4s LowCardinality(String), ja3 LowCardinality(String),
    cert_subject String, cert_issuer String, cert_fingerprint FixedString(40),
    cert_not_before DateTime('UTC'), cert_not_after DateTime('UTC'), risks Array(LowCardinality(String))
)
ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (device_id, ts, sni)
TTL toDateTime(ts) + INTERVAL 30 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS gencore.http_events
(
    ts DateTime64(3, 'UTC'), device_id LowCardinality(String), session_id UInt64,
    src_addr IPv6, dst_addr IPv6, dst_port UInt16,
    host String, url String CODEC(ZSTD(3)), method LowCardinality(String), status UInt16,
    user_agent String CODEC(ZSTD(3)), content_type LowCardinality(String), bytes_req UInt64, bytes_resp UInt64,
    category LowCardinality(String), blocked UInt8
)
ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (device_id, ts, host)
TTL toDateTime(ts) + INTERVAL 30 DAY SETTINGS ttl_only_drop_parts = 1;

-- Client identity (latest wins per device+ip).
CREATE TABLE IF NOT EXISTS gencore.client_identity
(
    device_id    LowCardinality(String),
    ip           IPv6,
    updated_at   DateTime64(3, 'UTC'),
    mac          LowCardinality(String),
    hostname     String,
    user         LowCardinality(String),
    user_source  LowCardinality(String),               -- dhcp, arp, radius, ldap, portal, static
    vlan         UInt16,
    zone         LowCardinality(String),
    dhcp_fingerprint String,
    device_type  LowCardinality(String),
    vendor       LowCardinality(String),
    valid_until  DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY (device_id, ip);

-- Packet capture index: which pcapng segment holds which session/time range.
CREATE TABLE IF NOT EXISTS gencore.capture_index
(
    device_id   LowCardinality(String),
    profile     LowCardinality(String),
    file_id     UUID,
    file_path   String,
    seq         UInt64,
    first_ts    DateTime64(6, 'UTC'),
    last_ts     DateTime64(6, 'UTC'),
    session_id  UInt64,
    offset      UInt64,
    packets     UInt32,
    bytes       UInt64,
    trigger     LowCardinality(String)                 -- policy, alert:<sid>, manual
)
ENGINE = MergeTree
PARTITION BY toDate(first_ts)
ORDER BY (device_id, session_id, first_ts)
TTL toDateTime(first_ts) + INTERVAL 14 DAY SETTINGS ttl_only_drop_parts = 1;

-- Device health samples (from VPP stats segment and OS).
CREATE TABLE IF NOT EXISTS gencore.device_health
(
    ts DateTime('UTC'), device_id LowCardinality(String),
    metric LowCardinality(String), labels Map(LowCardinality(String), String), value Float64
)
ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (device_id, metric, ts)
TTL ts + INTERVAL 90 DAY SETTINGS ttl_only_drop_parts = 1;

-- Benchmark results (PERF-01).
CREATE TABLE IF NOT EXISTS gencore.perf_runs
(
    ts DateTime('UTC'), git_commit String, platform LowCardinality(String), test LowCardinality(String),
    frame_size LowCardinality(String), workers UInt8, ndr_mpps Float64, pdr_mpps Float64, ndr_gbps Float64,
    lat_p50_us Float64, lat_p99_us Float64, notes String
)
ENGINE = MergeTree ORDER BY (test, platform, ts);

-- Materialized aggregates for dashboards.
CREATE TABLE IF NOT EXISTS gencore.client_stats_1m
(
    ts DateTime('UTC'), device_id LowCardinality(String), src_addr IPv6, app LowCardinality(String),
    bytes SimpleAggregateFunction(sum, UInt64), packets SimpleAggregateFunction(sum, UInt64),
    flows SimpleAggregateFunction(sum, UInt64)
)
ENGINE = AggregatingMergeTree PARTITION BY toYYYYMM(ts) ORDER BY (device_id, ts, src_addr, app)
TTL ts + INTERVAL 365 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.client_stats_1m_mv TO gencore.client_stats_1m AS
SELECT toStartOfMinute(toDateTime(ts)) AS ts, device_id, src_addr, app,
       sum(bytes) AS bytes, sum(packets) AS packets, count() AS flows
FROM gencore.flows
GROUP BY ts, device_id, src_addr, app;

CREATE TABLE IF NOT EXISTS gencore.app_stats_1m
(
    ts DateTime('UTC'), device_id LowCardinality(String), in_zone LowCardinality(String), app LowCardinality(String),
    app_category LowCardinality(String),
    bytes SimpleAggregateFunction(sum, UInt64), packets SimpleAggregateFunction(sum, UInt64),
    flows SimpleAggregateFunction(sum, UInt64)
)
ENGINE = AggregatingMergeTree PARTITION BY toYYYYMM(ts) ORDER BY (device_id, ts, in_zone, app, app_category)
TTL ts + INTERVAL 365 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.app_stats_1m_mv TO gencore.app_stats_1m AS
SELECT toStartOfMinute(toDateTime(ts)) AS ts, device_id, in_zone, app, app_category,
       sum(bytes) AS bytes, sum(packets) AS packets, count() AS flows
FROM gencore.flows
GROUP BY ts, device_id, in_zone, app, app_category;
