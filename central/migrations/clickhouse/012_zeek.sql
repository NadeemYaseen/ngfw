-- Zeek network sensor logs (IDS-10, ADR-0126): one table per Zeek log the appliance keeps (conn,
-- dns, http, ssl, files, notice, weird), written by the agent's collector from Zeek's JSON
-- logs. uid is Zeek's connection id: it joins the logs of one connection. Addresses are IPv6
-- (IPv4 mapped) like the other tables. Kept 30 days like the other protocol events (retention
-- data set "zeek", ADR-0110).
CREATE TABLE IF NOT EXISTS gencore.zeek_conn
(
    ts            DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id     LowCardinality(String),
    uid           String,
    src_addr      IPv6, src_port UInt16, dst_addr IPv6, dst_port UInt16,
    proto         LowCardinality(String),
    service       LowCardinality(String),
    duration      Float64,
    orig_bytes    UInt64, resp_bytes UInt64,
    conn_state    LowCardinality(String),
    local_orig    UInt8, local_resp UInt8,
    missed_bytes  UInt64,
    history       String,
    orig_pkts     UInt64, orig_ip_bytes UInt64, resp_pkts UInt64, resp_ip_bytes UInt64,
    ingested_at   DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (device_id, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS gencore.zeek_dns
(
    ts            DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id     LowCardinality(String),
    uid           String,
    src_addr      IPv6, src_port UInt16, dst_addr IPv6, dst_port UInt16,
    proto         LowCardinality(String),
    trans_id      UInt16,
    rtt           Float64,
    query         String,
    qtype         LowCardinality(String),
    rcode         LowCardinality(String),
    aa UInt8, tc UInt8, rd UInt8, ra UInt8,
    answers       Array(String),
    ttls          Array(Float64),
    rejected      UInt8,
    ingested_at   DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (device_id, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS gencore.zeek_http
(
    ts            DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id     LowCardinality(String),
    uid           String,
    src_addr      IPv6, src_port UInt16, dst_addr IPv6, dst_port UInt16,
    trans_depth   UInt16,
    method        LowCardinality(String),
    host          String,
    uri           String CODEC(ZSTD(3)),
    referrer      String CODEC(ZSTD(3)),
    version       LowCardinality(String),
    user_agent    String CODEC(ZSTD(3)),
    request_body_len UInt64, response_body_len UInt64,
    status_code   UInt16,
    status_msg    LowCardinality(String),
    resp_mime_types Array(LowCardinality(String)),
    resp_fuids    Array(String),
    ingested_at   DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (device_id, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS gencore.zeek_ssl
(
    ts            DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id     LowCardinality(String),
    uid           String,
    src_addr      IPv6, src_port UInt16, dst_addr IPv6, dst_port UInt16,
    version       LowCardinality(String),
    cipher        LowCardinality(String),
    curve         LowCardinality(String),
    server_name   String,
    resumed       UInt8,
    established   UInt8,
    next_protocol LowCardinality(String),
    validation_status LowCardinality(String),
    ssl_history   String,
    cert_chain_fps Array(String),
    ingested_at   DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (device_id, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS gencore.zeek_files
(
    ts            DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id     LowCardinality(String),
    uid           String,
    src_addr      IPv6, src_port UInt16, dst_addr IPv6, dst_port UInt16,
    fuid          String,
    source        LowCardinality(String),
    analyzers     Array(LowCardinality(String)),
    mime_type     LowCardinality(String),
    filename      String,
    duration      Float64,
    is_orig       UInt8,
    seen_bytes    UInt64, total_bytes UInt64, missing_bytes UInt64,
    timedout      UInt8,
    md5           String, sha1 String, sha256 String,
    ingested_at   DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (device_id, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS gencore.zeek_notice
(
    ts            DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id     LowCardinality(String),
    uid           String,
    src_addr      IPv6, src_port UInt16, dst_addr IPv6, dst_port UInt16,
    proto         LowCardinality(String),
    fuid          String,
    note          LowCardinality(String),
    msg           String,
    sub           String,
    actions       Array(LowCardinality(String)),
    suppress_for  Float64,
    ingested_at   DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (device_id, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS gencore.zeek_weird
(
    ts            DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id     LowCardinality(String),
    uid           String,
    src_addr      IPv6, src_port UInt16, dst_addr IPv6, dst_port UInt16,
    name          LowCardinality(String),
    addl          String,
    notice        UInt8,
    peer          LowCardinality(String),
    source        LowCardinality(String),
    ingested_at   DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (device_id, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY SETTINGS ttl_only_drop_parts = 1;
