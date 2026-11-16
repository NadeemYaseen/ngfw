-- Central IAM v1 (CEN-03, ADR-0016): users, group-scoped role bindings, sessions, TOTP.

CREATE TABLE users (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username            text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9][a-z0-9._@-]{0,63}$'),
    display_name        text NOT NULL DEFAULT '' CHECK (length(display_name) <= 128),
    email               text NOT NULL DEFAULT '' CHECK (length(email) <= 254),
    source              text NOT NULL DEFAULT 'local' CHECK (source IN ('local', 'oidc', 'saml')),
    password_hash       text,                       -- NULL for federated users
    disabled            boolean NOT NULL DEFAULT false,
    totp_sealed         text,                       -- AES-GCM sealed secret (active)
    totp_pending_sealed text,                       -- awaiting confirmation
    totp_last_step      bigint NOT NULL DEFAULT 0,  -- replay guard shared by all replicas
    failed_logins       integer NOT NULL DEFAULT 0,
    locked_until        timestamptz,
    last_login          timestamptz,
    password_changed_at timestamptz,
    created_by          text NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE role_bindings (
    user_id  uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role     text NOT NULL CHECK (role IN ('auditor', 'operator', 'admin')),
    group_id uuid REFERENCES device_groups(id) ON DELETE CASCADE  -- NULL = global
);
CREATE UNIQUE INDEX role_bindings_scope_uq ON role_bindings (user_id, coalesce(group_id, '00000000-0000-0000-0000-000000000000'::uuid));

CREATE TABLE sessions (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash  bytea NOT NULL UNIQUE,
    csrf_hash   bytea NOT NULL,
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    mfa         boolean NOT NULL,                   -- second factor verified at login
    src_ip      text NOT NULL DEFAULT '',
    user_agent  text NOT NULL DEFAULT '' CHECK (length(user_agent) <= 256),
    created_at  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL                -- absolute lifetime
);
CREATE INDEX sessions_user_idx ON sessions (user_id);

CREATE TABLE settings (
    key   text PRIMARY KEY,
    value jsonb NOT NULL
);
INSERT INTO settings (key, value) VALUES ('require_admin_mfa', 'false'::jsonb);
