-- The TLS inspection log (DPI-10, ADR-0181 §6).
--
-- web_requests: one row per connection the inspection proxy passed through, refused or began
-- decrypting (method empty), and one per request it decrypted (method, url, status, bytes).
-- url is the full URL with security.tls_inspection.log_urls, else the scheme and host only:
-- paths and queries can carry personal data. Kept like the other protocol events (retention
-- data set "web").
CREATE TABLE IF NOT EXISTS gencore.web_requests
(
    ts          DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id   LowCardinality(String),
    client      IPv6,
    client_port UInt16,
    server      IPv6,
    server_port UInt16,
    sni         String,
    action      LowCardinality(String),
    reason      String,
    category    LowCardinality(String),
    method      LowCardinality(String),
    url         String CODEC(ZSTD(3)),
    status      UInt16,
    bytes       UInt64,
    ingested_at DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (device_id, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;
