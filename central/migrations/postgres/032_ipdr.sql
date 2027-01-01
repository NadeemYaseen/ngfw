-- IPDR in Central (ADR-0183): cases, searches, customer details and portal settings per tenant,
-- the role ipdr, and a reminder for cases that are due.

-- The role gives the IPDR operations and the user's own account, nothing else. It is fleet-wide:
-- a request about a public address cannot be limited to a device group.
ALTER TABLE role_bindings DROP CONSTRAINT IF EXISTS role_bindings_role_check;
ALTER TABLE role_bindings ADD CONSTRAINT role_bindings_role_check
    CHECK (role IN ('ipdr', 'auditor', 'operator', 'admin') AND (role <> 'ipdr' OR group_id IS NULL));
ALTER TABLE api_tokens DROP CONSTRAINT IF EXISTS api_tokens_role_check;
ALTER TABLE api_tokens ADD CONSTRAINT api_tokens_role_check CHECK (role IN ('ipdr', 'auditor', 'operator', 'admin'));

ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_kind_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_kind_check
    CHECK (kind IN ('device_offline', 'config_failed', 'config_drift', 'cert_expiring', 'license_expiring', 'ipdr_case_due', 'ids_alerts', 'audit_denied',
        'local_override', 'telemetry_query', 'telemetry_anomaly'));

CREATE TABLE ipdr_cases (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    id        text NOT NULL CHECK (id ~ '^[a-z0-9]{8,40}$'),
    number    text NOT NULL,
    status    text NOT NULL CHECK (status IN ('open', 'closed')),
    people    text[] NOT NULL,             -- the owner and the assignees
    due       bigint NOT NULL DEFAULT 0,   -- unix ms, 0: none
    created   bigint NOT NULL,             -- unix ms
    revision  integer NOT NULL,
    search    text NOT NULL,               -- what the list's search looks in, lower case
    doc       jsonb NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, number)
);
CREATE INDEX ipdr_cases_created_idx ON ipdr_cases (tenant_id, created DESC);

CREATE TABLE ipdr_searches (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    id        text NOT NULL CHECK (id ~ '^[a-z0-9]{8,40}$'),
    by_name   text NOT NULL,
    case_id   text NOT NULL DEFAULT '',
    created   bigint NOT NULL,
    doc       jsonb NOT NULL,              -- without the evidence
    evidence  bytea,                       -- the signed bytes, exactly
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX ipdr_searches_created_idx ON ipdr_searches (tenant_id, created DESC);
CREATE INDEX ipdr_searches_case_idx ON ipdr_searches (tenant_id, case_id) WHERE case_id <> '';

CREATE TABLE ipdr_contacts (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    username  text NOT NULL,               -- the subscriber name, lower case
    search    text NOT NULL,
    doc       jsonb NOT NULL,
    PRIMARY KEY (tenant_id, username)
);

CREATE TABLE ipdr_settings (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE RESTRICT,
    doc       jsonb NOT NULL
);

-- Nothing of a case or a search is deleted (ADR-0183 §9).
CREATE FUNCTION ipdr_no_delete() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN RAISE EXCEPTION '% keeps every row', TG_TABLE_NAME; END $$;
CREATE TRIGGER ipdr_cases_no_delete BEFORE DELETE OR TRUNCATE ON ipdr_cases FOR EACH STATEMENT EXECUTE FUNCTION ipdr_no_delete();
CREATE TRIGGER ipdr_searches_no_delete BEFORE DELETE OR TRUNCATE ON ipdr_searches FOR EACH STATEMENT EXECUTE FUNCTION ipdr_no_delete();

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['ipdr_cases', 'ipdr_searches', 'ipdr_contacts', 'ipdr_settings']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (gencore_row_visible(tenant_id)) WITH CHECK (gencore_row_visible(tenant_id))', t);
    END LOOP;
END $$;
