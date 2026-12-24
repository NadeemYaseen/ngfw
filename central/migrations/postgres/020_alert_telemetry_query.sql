-- ADR-0117: user-defined alert rules over telemetry (structured queries).
ALTER TABLE alert_rules DROP CONSTRAINT alert_rules_kind_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_kind_check
    CHECK (kind IN ('device_offline', 'config_failed', 'config_drift', 'cert_expiring', 'ids_alerts', 'audit_denied', 'local_override', 'telemetry_query'));
