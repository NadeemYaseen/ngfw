-- Third-party flow sources (TEL-09, ADR-0125): routers and switches whose NetFlow, IPFIX or
-- sFlow Central accepts. Packets from addresses not listed here are dropped.
CREATE TABLE flow_sources (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name             text NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$'),
    description      text NOT NULL DEFAULT '' CHECK (length(description) <= 256),
    group_id         uuid REFERENCES device_groups(id) ON DELETE SET NULL,
    sampling_rate    integer NOT NULL DEFAULT 0 CHECK (sampling_rate BETWEEN 0 AND 1000000), -- 0: as exported
    enabled          boolean NOT NULL DEFAULT true,
    interfaces       jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(interfaces) = 'object'),  -- manual: ifIndex -> name
    snmp             jsonb CHECK (snmp IS NULL OR jsonb_typeof(snmp) = 'object'),             -- settings, secrets sealed
    snmp_interfaces  jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(snmp_interfaces) = 'object'),
    snmp_polled_at   timestamptz,
    snmp_error       text NOT NULL DEFAULT '',
    last_seen        timestamptz,
    last_flow_types  text[] NOT NULL DEFAULT '{}',
    last_sampling    integer NOT NULL DEFAULT 0,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

-- The export addresses of each source (1 to 16, checked by the store); an address belongs to
-- one source.
CREATE TABLE flow_source_addresses (
    address   inet PRIMARY KEY,
    source_id uuid NOT NULL REFERENCES flow_sources(id) ON DELETE CASCADE
);
