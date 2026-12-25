-- Multi-tenancy (CEN-09, ADR-0136), continued: the store now sets tenant_id on every insert of
-- a tenant table, so the column defaults that migration 025 used to move existing rows into the
-- default tenant are dropped. An insert that forgets the tenant now fails (NOT NULL) instead of
-- landing in the default tenant. The audit log's tenant is nullable (NULL = the provider's
-- chain); without the default, the store names the chain of every entry.

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['device_groups', 'devices', 'enrollment_tokens', 'config_templates', 'policy_packages', 'alert_channels',
        'alert_rules', 'alert_events', 'report_templates', 'rollouts', 'central_secrets', 'flow_sources', 'licenses', 'license_assignments', 'audit_log']
    LOOP
        EXECUTE format('ALTER TABLE %I ALTER COLUMN tenant_id DROP DEFAULT', t);
    END LOOP;
END $$;
