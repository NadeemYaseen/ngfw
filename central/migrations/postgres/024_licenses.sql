-- DOC-04, ADR-0132: licence files Gencore issued, held by Central and assigned to devices.
-- Central verifies each file offline when it is uploaded and stores it as given (raw); the
-- columns repeat the signed payload for listing. A device receives the raw file of its
-- assignment over the device channel and verifies it again with its own keys.
CREATE TABLE licenses (
    id          text PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
    kind        text NOT NULL CHECK (kind IN ('appliance', 'fleet')),
    customer    text NOT NULL CHECK (length(customer) BETWEEN 1 AND 200),
    tier        text NOT NULL CHECK (tier IN ('edge', 'enterprise', 'datacenter', 'virtual')),
    appliances  integer NOT NULL CHECK (appliances BETWEEN 1 AND 100000),
    device_ids  text[] NOT NULL DEFAULT '{}',
    features    text[] NOT NULL DEFAULT '{}',
    issued_at   timestamptz NOT NULL,
    not_before  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    grace_days  integer NOT NULL CHECK (grace_days BETWEEN 0 AND 90),
    dev         boolean NOT NULL DEFAULT false,
    dev_key     boolean NOT NULL DEFAULT false,
    key_id      text NOT NULL,
    sha256      text NOT NULL UNIQUE CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    raw         text NOT NULL CHECK (length(raw) BETWEEN 2 AND 65536),
    uploaded_at timestamptz NOT NULL DEFAULT now(),
    uploaded_by text NOT NULL DEFAULT ''
);

-- One licence per device. Removing a device removes its assignment; a licence with
-- assignments cannot be deleted.
CREATE TABLE license_assignments (
    device_id   uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    license_id  text NOT NULL REFERENCES licenses(id) ON DELETE RESTRICT,
    assigned_at timestamptz NOT NULL DEFAULT now(),
    assigned_by text NOT NULL DEFAULT ''
);
CREATE INDEX license_assignments_license_idx ON license_assignments (license_id);
