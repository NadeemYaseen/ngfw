-- IPDR (ADR-0183): who held which address when, port blocks, mappings and collection gaps.

-- The user logged in at the inside address when the translation was created, so that the name
-- lives as long as the translation.
ALTER TABLE gencore.nat_events ADD COLUMN IF NOT EXISTS user String DEFAULT '' CODEC(ZSTD(1));

-- logins: one row per login. Rewritten while the login lasts (latest updated_at wins; read with
-- FINAL). stop_ts is 1970-01-01 while the login is open; last_seen is its last confirmation.
-- addr is the IPv4 address (mapped) or the IPv6 address; prefix6 and pd6 are the WAN and the
-- delegated IPv6 prefixes ("" when none). A DHCP lease is a login without a user.
CREATE TABLE IF NOT EXISTS gencore.logins
(
    device_id    LowCardinality(String),
    login_id     String,
    user         String,
    mac          String,
    addr         IPv6,
    prefix6      String,
    pd6          String,
    source       LowCardinality(String),               -- pppoe, radius, portal, ipsec, openvpn, dhcp, mikrotik
    nas          LowCardinality(String),               -- the access server or service that reported it
    nas_port     String,
    profile      LowCardinality(String),
    hostname     String,
    start_ts     DateTime64(3, 'UTC'),
    stop_ts      DateTime64(3, 'UTC'),
    last_seen    DateTime64(3, 'UTC'),
    start_exact  UInt8,                                -- 0: derived or first observed, not reported
    stop_cause   LowCardinality(String),
    bytes_in     UInt64,
    bytes_out    UInt64,
    updated_at   DateTime64(3, 'UTC'),
    INDEX idx_user lower(user) TYPE bloom_filter(0.01) GRANULARITY 1,
    INDEX idx_mac mac TYPE bloom_filter(0.01) GRANULARITY 1
)
ENGINE = ReplacingMergeTree(updated_at)
PARTITION BY toYYYYMM(start_ts)
ORDER BY (device_id, addr, start_ts, login_id)
TTL toDateTime(last_seen) + INTERVAL 365 DAY;

-- nat_blocks: a block of public ports given to one inside address (port block allocation, or a
-- deterministic mapping a router reported per subscriber).
CREATE TABLE IF NOT EXISTS gencore.nat_blocks
(
    device_id    LowCardinality(String),
    kind         LowCardinality(String),               -- pba, deterministic
    inside       IPv6,
    public       IPv6,
    first_port   UInt16,
    last_port    UInt16,
    user         String,
    start_ts     DateTime64(3, 'UTC'),
    stop_ts      DateTime64(3, 'UTC'),                 -- 1970-01-01 while in force
    updated_at   DateTime64(3, 'UTC'),
    INDEX idx_inside inside TYPE bloom_filter(0.01) GRANULARITY 1
)
ENGINE = ReplacingMergeTree(updated_at)
PARTITION BY toYYYYMM(start_ts)
ORDER BY (device_id, public, first_port, start_ts, inside)
TTL toDateTime(updated_at) + INTERVAL 365 DAY;

-- nat_mappings: deterministic NAT (RFC 7422) and when each mapping was in force: the
-- appliance's own (ADR-0140) and those Juniper routers report. Every subscriber of host_first to
-- host_last owns block_size ports, in order, on the addresses of public_ranges ("a-b,c-d").
-- Few rows; the writer refreshes updated_at while a mapping is in force.
CREATE TABLE IF NOT EXISTS gencore.nat_mappings
(
    device_id     LowCardinality(String),
    name          String,                              -- the rule or the router's pool
    host_first    IPv6,
    host_last     IPv6,
    public_ranges String,
    port_first    UInt16,
    port_last     UInt16,
    block_size    UInt16,
    start_ts      DateTime64(3, 'UTC'),
    stop_ts       DateTime64(3, 'UTC'),                -- 1970-01-01 while in force
    updated_at    DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY (device_id, name, host_first, public_ranges, start_ts)
TTL toDateTime(updated_at) + INTERVAL 730 DAY;

-- ipdr_gaps: periods in which records may be missing.
CREATE TABLE IF NOT EXISTS gencore.ipdr_gaps
(
    device_id    LowCardinality(String),
    kind         LowCardinality(String),               -- lost_messages, not_collecting
    start_ts     DateTime64(3, 'UTC'),
    end_ts       DateTime64(3, 'UTC'),
    lost         UInt64,                               -- messages or records lost, when known
    detail       String
)
ENGINE = MergeTree
ORDER BY (device_id, start_ts)
TTL toDateTime(end_ts) + INTERVAL 730 DAY;
