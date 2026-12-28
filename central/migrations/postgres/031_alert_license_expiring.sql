-- Licence reminders: devices whose assigned licence expires soon or has expired (DOC-04, ADR-0173).
ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_kind_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_kind_check
    CHECK (kind IN ('device_offline', 'config_failed', 'config_drift', 'cert_expiring', 'license_expiring', 'ids_alerts', 'audit_denied', 'local_override', 'telemetry_query', 'telemetry_anomaly'));
