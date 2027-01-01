-- Routers as sources of IPDR records (ADR-0183 §10): what each flow source also sends, what came
-- from it, and the names of devices that were removed, whose records stay searchable.
ALTER TABLE flow_sources ADD COLUMN ipdr jsonb CHECK (ipdr IS NULL OR jsonb_typeof(ipdr) = 'object');

CREATE TABLE router_status (
    source_id     uuid PRIMARY KEY REFERENCES flow_sources(id) ON DELETE CASCADE,
    tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    last_nat      timestamptz,                    -- last message about translations
    last_login    timestamptz,                    -- last message about logins
    records       bigint NOT NULL DEFAULT 0,      -- records stored
    ignored       bigint NOT NULL DEFAULT 0,      -- messages about other things
    unreadable    bigint NOT NULL DEFAULT 0,
    unreadable_at timestamptz,
    last_unread   text NOT NULL DEFAULT '',       -- the last message that could not be read
    polled_at     timestamptz,
    poll_error    text NOT NULL DEFAULT '',
    sessions      integer NOT NULL DEFAULT 0,
    leases        integer NOT NULL DEFAULT 0
);

CREATE TABLE ipdr_former (
    tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id         uuid NOT NULL,
    name       text NOT NULL,
    removed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

CREATE FUNCTION ipdr_remember() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO ipdr_former (tenant_id, id, name) VALUES (OLD.tenant_id, OLD.id, OLD.name)
        ON CONFLICT (tenant_id, id) DO UPDATE SET name = excluded.name, removed_at = now();
    RETURN OLD;
END $$;
CREATE TRIGGER devices_ipdr_remember AFTER DELETE ON devices FOR EACH ROW EXECUTE FUNCTION ipdr_remember();
CREATE TRIGGER flow_sources_ipdr_remember AFTER DELETE ON flow_sources FOR EACH ROW EXECUTE FUNCTION ipdr_remember();

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['router_status', 'ipdr_former']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (gencore_row_visible(tenant_id)) WITH CHECK (gencore_row_visible(tenant_id))', t);
    END LOOP;
END $$;
