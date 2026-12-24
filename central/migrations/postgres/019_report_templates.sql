-- ADR-0116: fleet report templates. The content mirrors the appliance's report templates
-- (ADR-0111); the scope is a device group (NULL: the whole fleet), optionally narrowed to
-- listed devices; delivery goes to alerting email channels. last_period is the slug of the
-- last period mailed (or, for a new schedule, the period before its first).
CREATE TABLE report_templates (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name            text NOT NULL UNIQUE CHECK (name ~ '^[a-zA-Z0-9_-]{1,32}$'),
    title           text NOT NULL DEFAULT '' CHECK (length(title) <= 100),
    sections        text[] NOT NULL DEFAULT '{}',
    clients         text[] NOT NULL DEFAULT '{}',
    users           text[] NOT NULL DEFAULT '{}',
    zones           text[] NOT NULL DEFAULT '{}',
    top             integer NOT NULL DEFAULT 10 CHECK (top BETWEEN 1 AND 100),
    formats         text[] NOT NULL DEFAULT '{pdf}',
    group_id        uuid REFERENCES device_groups(id) ON DELETE RESTRICT,
    device_ids      uuid[] NOT NULL DEFAULT '{}',
    schedule        text NOT NULL DEFAULT '' CHECK (schedule IN ('', 'daily', 'weekly', 'monthly')),
    timezone        text NOT NULL DEFAULT 'UTC',
    channel_ids     uuid[] NOT NULL DEFAULT '{}',
    paused          boolean NOT NULL DEFAULT false,
    created_by      text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    last_period     text NOT NULL DEFAULT '',
    last_attempt_at timestamptz,
    last_sent_at    timestamptz,
    last_error      text NOT NULL DEFAULT ''
);
