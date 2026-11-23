-- Central release service (CEN-05, ADR-0022): TUF metadata mirror and the online key.

-- Central's snapshot/timestamp key; the Ed25519 seed is sealed with the ADR-0016 key file.
CREATE TABLE release_online_key (
    id          smallint PRIMARY KEY CHECK (id = 1),
    key_id      text NOT NULL CHECK (key_id ~ '^[0-9a-f]{64}$'),
    seed_sealed text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Every accepted version of every role, byte for byte as served to devices. Root, targets and
-- the class delegations come from the release runner and were verified on import; snapshot and
-- timestamp are signed here.
CREATE TABLE tuf_metadata (
    role       text NOT NULL CHECK (role IN ('root', 'targets', 'snapshot', 'timestamp', 'os', 'rulesets', 'feeds', 'geoip')),
    version    bigint NOT NULL CHECK (version > 0),
    data       bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by text NOT NULL,
    PRIMARY KEY (role, version)
);
