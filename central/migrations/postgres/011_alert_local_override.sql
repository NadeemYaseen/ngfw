-- ADR-0023: alert on appliances left in local override.
ALTER TABLE alert_rules DROP CONSTRAINT alert_rules_kind_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_kind_check
    CHECK (kind IN ('device_offline', 'config_failed', 'config_drift', 'cert_expiring', 'ids_alerts', 'audit_denied', 'local_override'));
