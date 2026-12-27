-- File transfer metadata from Suricata's file tracking (IDS-05, ADR-0150).
--
-- file_events: one row per file Suricata saw in clear text (HTTP bodies, SMTP attachments, FTP,
-- SMB, NFS): who sent it to whom, its name, type, size, completion state and SHA-256, and the
-- HTTP host/URL or the SMTP envelope sender. No file content is kept. The hash is of the part
-- Suricata saw: complete only when state is CLOSED (HTTP bodies are tracked up to 100 KiB).
-- Kept like the other protocol events (retention data set "web").
CREATE TABLE IF NOT EXISTS gencore.file_events
(
    ts           DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id    LowCardinality(String),
    session_id   UInt64,
    flow_id      UInt64,
    src_addr     IPv6,                                   -- the sender of the file
    src_port     UInt16,
    dst_addr     IPv6,                                   -- the receiver
    dst_port     UInt16,
    proto        LowCardinality(String),                 -- TCP, UDP
    app_proto    LowCardinality(String),                 -- http, smtp, ftp-data, smb, nfs, ...
    filename     String,
    magic        LowCardinality(String),                 -- libmagic's file type
    size         UInt64,                                 -- bytes Suricata saw
    state        LowCardinality(String),                 -- CLOSED, TRUNCATED, ERROR, ...
    gaps         UInt8,                                  -- 1: packets were missing
    sha256       FixedString(64),                        -- empty when Suricata gave none
    host         String,                                 -- HTTP host
    url          String CODEC(ZSTD(3)),                  -- HTTP URL
    content_type LowCardinality(String),                 -- HTTP content type
    mail_from    String,                                 -- SMTP envelope sender, without <>
    ingested_at  DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1)),
    -- Look-ups by client (either side) and by hash.
    INDEX idx_file_src src_addr TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_file_dst dst_addr TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_file_sha256 sha256 TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (device_id, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;

