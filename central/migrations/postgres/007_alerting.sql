-- Central alerting (CEN-07, ADR-0021).

CREATE TABLE alert_channels (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'),
    kind          text NOT NULL CHECK (kind IN ('webhook', 'email', 'syslog')),
    config        jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(config) = 'object'),
    secret_sealed text,
    enabled       boolean NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE alert_rules (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'),
    kind        text NOT NULL CHECK (kind IN ('device_offline', 'config_failed', 'config_drift', 'cert_expiring', 'ids_alerts', 'audit_denied')),
    params      jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(params) = 'object'),
    group_id    uuid REFERENCES device_groups(id) ON DELETE CASCADE,
    severity    text NOT NULL DEFAULT 'warning' CHECK (severity IN ('critical', 'warning', 'info')),
    channel_ids uuid[] NOT NULL DEFAULT '{}',
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Currently firing (rule, subject) pairs; a subject is a device id or 'fleet'.
CREATE TABLE alert_state (
    rule_id      uuid NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
    subject      text NOT NULL,
    subject_name text NOT NULL DEFAULT '',
    value        double precision NOT NULL DEFAULT 0,
    firing_since timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rule_id, subject)
);

-- Notification history (kept 90 days; survives rule deletion).
CREATE TABLE alert_events (
    id           bigserial PRIMARY KEY,
    ts           timestamptz NOT NULL DEFAULT now(),
    rule_id      uuid,
    rule_name    text NOT NULL,
    subject      text NOT NULL,
    subject_name text NOT NULL DEFAULT '',
    transition   text NOT NULL CHECK (transition IN ('firing', 'resolved', 'test')),
    severity     text NOT NULL,
    message      text NOT NULL,
    channel_id   uuid,
    channel_name text NOT NULL DEFAULT '',
    delivered    boolean NOT NULL,
    error        text NOT NULL DEFAULT ''
);
CREATE INDEX alert_events_ts_idx ON alert_events (ts DESC);
