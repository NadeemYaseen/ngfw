-- E-mail metadata from Suricata's SMTP parser (TEL-14, ADR-0149).
--
-- email_events: one row per SMTP transaction Suricata saw in clear text (SMTP without
-- STARTTLS, or on a port Suricata parses): the envelope (HELO, MAIL FROM, RCPT TO) and the
-- message's From, To, Cc, Subject, Message-ID and attachment names. Encrypted mail (STARTTLS,
-- SMTPS, IMAPS, webmail) has no row; its flows and TLS records show the server only. Kept like
-- the other protocol events (retention data set "web").
CREATE TABLE IF NOT EXISTS gencore.email_events
(
    ts          DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    device_id   LowCardinality(String),
    session_id  UInt64,
    flow_id     UInt64,
    src_addr    IPv6,                                    -- the sending client
    src_port    UInt16,
    dst_addr    IPv6,                                    -- the mail server
    dst_port    UInt16,
    helo        String,
    mail_from   String,                                  -- envelope sender, without <>
    rcpt_to     Array(String),                           -- envelope recipients, without <>
    hdr_from    String,                                  -- the From header as written
    hdr_to      Array(String),
    hdr_cc      Array(String),
    subject     String CODEC(ZSTD(3)),
    message_id  String,
    attachments Array(String),
    status      LowCardinality(String),                  -- Suricata's MIME parse status
    ingested_at DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1))
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (device_id, src_addr, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY
SETTINGS ttl_only_drop_parts = 1;
