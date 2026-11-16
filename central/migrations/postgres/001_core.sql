-- Gencore Central core schema v1 (CEN-01): device inventory, groups, enrolment tokens, API
-- tokens and the hash-chained audit log. Enrolment PKI (CEN-02) and IAM users (CEN-03) build on it.

CREATE TABLE device_groups (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'),
    description text NOT NULL DEFAULT '' CHECK (length(description) <= 256),
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE devices (
    id              uuid PRIMARY KEY,                 -- the agent's device id (<data_dir>/device-id)
    name            text NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$'),
    serial          text NOT NULL DEFAULT '' CHECK (length(serial) <= 128),
    group_id        uuid REFERENCES device_groups(id) ON DELETE SET NULL,
    labels          jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(labels) = 'object'),
    status          text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disabled')),
    agent_version   text NOT NULL DEFAULT '',
    running_version bigint NOT NULL DEFAULT 0,
    last_seen       timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX devices_group_idx ON devices (group_id);
CREATE INDEX devices_labels_idx ON devices USING gin (labels);

CREATE TABLE enrollment_tokens (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    token_hash bytea NOT NULL UNIQUE,               -- sha256 of the token; the token is shown once
    group_id   uuid REFERENCES device_groups(id) ON DELETE SET NULL,
    max_uses   integer NOT NULL DEFAULT 1 CHECK (max_uses > 0),
    uses       integer NOT NULL DEFAULT 0 CHECK (uses >= 0),
    expires_at timestamptz NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);

CREATE TABLE api_tokens (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name         text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64),
    role         text NOT NULL CHECK (role IN ('admin', 'operator', 'auditor')),
    token_hash   bytea NOT NULL UNIQUE,
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz,
    revoked_at   timestamptz,
    last_used_at timestamptz
);

CREATE TABLE audit_log (
    seq       bigserial PRIMARY KEY,
    ts        timestamptz NOT NULL DEFAULT now(),
    actor     text NOT NULL,
    method    text NOT NULL,
    action    text NOT NULL,
    target    text NOT NULL DEFAULT '',
    result    text NOT NULL CHECK (result IN ('success', 'failure', 'denied')),
    status    integer NOT NULL DEFAULT 0,
    src_ip    text NOT NULL DEFAULT '',
    detail    jsonb NOT NULL DEFAULT '{}'::jsonb,
    prev_hash text NOT NULL,
    hash      text NOT NULL UNIQUE
);
-- The audit log is append-only for the application role.
CREATE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END $$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
