-- Multi-tenancy (CEN-09, ADR-0136): one Central serves several customer organisations.
--
-- * tenants, with the default tenant 00000000-0000-0000-0000-000000000001 that every existing
--   row moves into, so a single-tenant installation sees no change.
-- * tenant_id on every tenant-owned table. Columns are added with the default tenant as their
--   default, so existing rows take it without a table rewrite. The default stays until the
--   store sets the tenant on every insert of a table (CEN-09 continues); a later migration then
--   drops it, so that an insert forgetting the tenant fails instead of landing in the default
--   tenant.
-- * Names are unique per tenant, not per installation.
-- * References between tenant objects are composite foreign keys (tenant_id, x_id): the
--   database itself refuses a device in tenant A that uses a group, template or package of
--   tenant B.
-- * Users, API tokens, audit entries and identity providers have a nullable tenant: NULL is the
--   provider (the MSSP operating Central). Existing users and tokens become provider users and
--   tokens, keeping every right they had; existing audit entries belong to the default tenant.
-- * Row-level security on every tenant table, forced for the owner, as defence in depth behind
--   the store's own tenant filter. The store sets gencore.tenant (the scope's tenant, '' for all)
--   and gencore.provider ('on' for provider scopes) on each connection; an unset tenant sees
--   every row (migrations, psql, jobs spanning tenants). Superusers and BYPASSRLS roles are not
--   subject to it: Central should connect as an ordinary owner role (Central guide).

CREATE TABLE tenants (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'),
    description text NOT NULL DEFAULT '' CHECK (length(description) <= 256),
    disabled    boolean NOT NULL DEFAULT false,
    created_by  text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX tenants_name_uq ON tenants (lower(name));
INSERT INTO tenants (id, name, description, created_by)
    VALUES ('00000000-0000-0000-0000-000000000001', 'default', 'The organisation that existed before multi-tenancy', 'migration');

-- Tenant-owned tables: NOT NULL tenant.
ALTER TABLE device_groups     ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE devices           ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE enrollment_tokens ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE config_templates  ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE policy_packages   ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE alert_channels    ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE alert_rules       ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE alert_events      ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE report_templates  ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE rollouts          ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE central_secrets   ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE flow_sources      ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE licenses          ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE license_assignments ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants(id) ON DELETE RESTRICT;

-- Provider-or-tenant tables: NULL = provider. Existing users and tokens are the provider's.
ALTER TABLE users          ADD COLUMN tenant_id uuid REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE api_tokens     ADD COLUMN tenant_id uuid REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE oidc_providers ADD COLUMN tenant_id uuid REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE saml_providers ADD COLUMN tenant_id uuid REFERENCES tenants(id) ON DELETE RESTRICT;
-- The audit log keeps its entries after a tenant is deleted, so no foreign key. Existing
-- entries read the default tenant (no rewrite of the append-only table).
ALTER TABLE audit_log      ADD COLUMN tenant_id uuid DEFAULT '00000000-0000-0000-0000-000000000001';

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['device_groups', 'devices', 'enrollment_tokens', 'config_templates', 'policy_packages', 'alert_channels',
        'alert_rules', 'alert_events', 'report_templates', 'rollouts', 'central_secrets', 'flow_sources', 'licenses', 'license_assignments', 'audit_log']
    LOOP
        IF t <> 'audit_log' THEN
            EXECUTE format('CREATE INDEX %I ON %I (tenant_id)', t || '_tenant_idx', t);
        END IF;
    END LOOP;
END $$;
-- Each tenant's audit entries form their own hash chain; appends look up its last entry.
CREATE INDEX audit_log_tenant_seq_idx ON audit_log (tenant_id, seq);
CREATE INDEX users_tenant_idx ON users (tenant_id);
CREATE INDEX api_tokens_tenant_idx ON api_tokens (tenant_id);

-- Licence assignments take their device's tenant (one tenant today: the default).
UPDATE license_assignments a SET tenant_id = d.tenant_id FROM devices d WHERE d.id = a.device_id;

-- Names unique per tenant.
ALTER TABLE device_groups    DROP CONSTRAINT device_groups_name_key,    ADD CONSTRAINT device_groups_tenant_name_key    UNIQUE (tenant_id, name);
ALTER TABLE devices          DROP CONSTRAINT devices_name_key,          ADD CONSTRAINT devices_tenant_name_key          UNIQUE (tenant_id, name);
ALTER TABLE config_templates DROP CONSTRAINT config_templates_name_key, ADD CONSTRAINT config_templates_tenant_name_key UNIQUE (tenant_id, name);
ALTER TABLE policy_packages  DROP CONSTRAINT policy_packages_name_key,  ADD CONSTRAINT policy_packages_tenant_name_key  UNIQUE (tenant_id, name);
ALTER TABLE alert_channels   DROP CONSTRAINT alert_channels_name_key,   ADD CONSTRAINT alert_channels_tenant_name_key   UNIQUE (tenant_id, name);
ALTER TABLE alert_rules      DROP CONSTRAINT alert_rules_name_key,      ADD CONSTRAINT alert_rules_tenant_name_key      UNIQUE (tenant_id, name);
ALTER TABLE report_templates DROP CONSTRAINT report_templates_name_key, ADD CONSTRAINT report_templates_tenant_name_key UNIQUE (tenant_id, name);
ALTER TABLE flow_sources     DROP CONSTRAINT flow_sources_name_key,     ADD CONSTRAINT flow_sources_tenant_name_key     UNIQUE (tenant_id, name);
ALTER TABLE central_secrets  DROP CONSTRAINT central_secrets_pkey,      ADD PRIMARY KEY (tenant_id, name);
ALTER TABLE api_tokens       DROP CONSTRAINT api_tokens_name_key;
CREATE UNIQUE INDEX api_tokens_scope_name_uq ON api_tokens (coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), name);
DROP INDEX rollouts_one_active_per_class;
CREATE UNIQUE INDEX rollouts_one_active_per_class ON rollouts (tenant_id, class) WHERE status IN ('running', 'paused');

-- Targets of composite references.
ALTER TABLE device_groups     ADD CONSTRAINT device_groups_tenant_id_key     UNIQUE (tenant_id, id);
ALTER TABLE devices           ADD CONSTRAINT devices_tenant_id_key           UNIQUE (tenant_id, id);
ALTER TABLE enrollment_tokens ADD CONSTRAINT enrollment_tokens_tenant_id_key UNIQUE (tenant_id, id);
ALTER TABLE config_templates  ADD CONSTRAINT config_templates_tenant_id_key  UNIQUE (tenant_id, id);
ALTER TABLE policy_packages   ADD CONSTRAINT policy_packages_tenant_id_key   UNIQUE (tenant_id, id);
ALTER TABLE licenses          ADD CONSTRAINT licenses_tenant_id_key          UNIQUE (tenant_id, id);

-- References stay inside their tenant (the column lists of SET NULL keep tenant_id).
ALTER TABLE devices DROP CONSTRAINT devices_group_id_fkey,
    ADD CONSTRAINT devices_group_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES device_groups (tenant_id, id) ON DELETE SET NULL (group_id);
ALTER TABLE devices DROP CONSTRAINT devices_template_id_fkey,
    ADD CONSTRAINT devices_template_fkey FOREIGN KEY (tenant_id, template_id) REFERENCES config_templates (tenant_id, id) ON DELETE RESTRICT;
ALTER TABLE devices DROP CONSTRAINT devices_package_id_fkey,
    ADD CONSTRAINT devices_package_fkey FOREIGN KEY (tenant_id, package_id) REFERENCES policy_packages (tenant_id, id) ON DELETE RESTRICT;
ALTER TABLE devices DROP CONSTRAINT devices_enrolled_via_fkey,
    ADD CONSTRAINT devices_enrolled_via_tenant_fkey FOREIGN KEY (tenant_id, enrolled_via) REFERENCES enrollment_tokens (tenant_id, id) ON DELETE SET NULL (enrolled_via);
ALTER TABLE device_groups DROP CONSTRAINT device_groups_template_id_fkey,
    ADD CONSTRAINT device_groups_template_fkey FOREIGN KEY (tenant_id, template_id) REFERENCES config_templates (tenant_id, id) ON DELETE RESTRICT;
ALTER TABLE device_groups DROP CONSTRAINT device_groups_package_id_fkey,
    ADD CONSTRAINT device_groups_package_fkey FOREIGN KEY (tenant_id, package_id) REFERENCES policy_packages (tenant_id, id) ON DELETE RESTRICT;
ALTER TABLE enrollment_tokens DROP CONSTRAINT enrollment_tokens_group_id_fkey,
    ADD CONSTRAINT enrollment_tokens_group_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES device_groups (tenant_id, id) ON DELETE SET NULL (group_id);
ALTER TABLE alert_rules DROP CONSTRAINT alert_rules_group_id_fkey,
    ADD CONSTRAINT alert_rules_group_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES device_groups (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE report_templates DROP CONSTRAINT report_templates_group_id_fkey,
    ADD CONSTRAINT report_templates_group_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES device_groups (tenant_id, id) ON DELETE RESTRICT;
ALTER TABLE rollouts DROP CONSTRAINT rollouts_group_id_fkey,
    ADD CONSTRAINT rollouts_group_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES device_groups (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE flow_sources DROP CONSTRAINT flow_sources_group_id_fkey,
    ADD CONSTRAINT flow_sources_group_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES device_groups (tenant_id, id) ON DELETE SET NULL (group_id);
ALTER TABLE license_assignments
    ADD CONSTRAINT license_assignments_device_tenant_fkey FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE,
    ADD CONSTRAINT license_assignments_license_tenant_fkey FOREIGN KEY (tenant_id, license_id) REFERENCES licenses (tenant_id, id) ON DELETE RESTRICT;

-- Row-level security (defence in depth; the store filters every query itself).
CREATE FUNCTION gencore_scope_tenant() RETURNS uuid LANGUAGE sql STABLE AS
$$ SELECT nullif(current_setting('gencore.tenant', true), '')::uuid $$;

-- A row is visible when no tenant is set, when it is the set tenant's, or when it is a provider
-- row (NULL tenant) and the scope is a provider's.
CREATE FUNCTION gencore_row_visible(t uuid) RETURNS boolean LANGUAGE sql STABLE AS
$$ SELECT gencore_scope_tenant() IS NULL OR t = gencore_scope_tenant()
       OR (t IS NULL AND coalesce(current_setting('gencore.provider', true), '') = 'on') $$;

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['device_groups', 'devices', 'enrollment_tokens', 'config_templates', 'policy_packages', 'alert_channels',
        'alert_rules', 'alert_events', 'report_templates', 'rollouts', 'central_secrets', 'flow_sources', 'licenses', 'license_assignments',
        'users', 'api_tokens', 'audit_log', 'oidc_providers', 'saml_providers']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (gencore_row_visible(tenant_id)) WITH CHECK (gencore_row_visible(tenant_id))', t);
    END LOOP;
END $$;

-- Rows of devices are visible through their device (the policy's subquery is itself filtered).
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['device_configs', 'correlation_state', 'rollout_devices']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (device_id IN (SELECT id FROM devices)) WITH CHECK (device_id IN (SELECT id FROM devices))', t);
    END LOOP;
END $$;
ALTER TABLE alert_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_state FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON alert_state USING (rule_id IN (SELECT id FROM alert_rules)) WITH CHECK (rule_id IN (SELECT id FROM alert_rules));
