-- Central config management (CEN-04, ADR-0018).

CREATE TABLE config_templates (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'),
    description text NOT NULL DEFAULT '' CHECK (length(description) <= 512),
    document    jsonb NOT NULL CHECK (jsonb_typeof(document) = 'object'),
    defaults    jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(defaults) = 'object'),
    revision    integer NOT NULL DEFAULT 1,
    updated_by  text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE policy_packages (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'),
    description text NOT NULL DEFAULT '' CHECK (length(description) <= 512),
    document    jsonb NOT NULL CHECK (jsonb_typeof(document) = 'object'),
    revision    integer NOT NULL DEFAULT 1,
    updated_by  text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    created_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE device_groups
    ADD COLUMN template_id uuid REFERENCES config_templates(id) ON DELETE RESTRICT,
    ADD COLUMN package_id  uuid REFERENCES policy_packages(id) ON DELETE RESTRICT,
    ADD COLUMN variables   jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(variables) = 'object');

ALTER TABLE devices
    ADD COLUMN template_id       uuid REFERENCES config_templates(id) ON DELETE RESTRICT,
    ADD COLUMN package_id        uuid REFERENCES policy_packages(id) ON DELETE RESTRICT,
    ADD COLUMN variables         jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(variables) = 'object'),
    ADD COLUMN overrides         jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN desired_version   integer NOT NULL DEFAULT 0,
    ADD COLUMN applied_version   integer NOT NULL DEFAULT 0,
    ADD COLUMN applied_hash      text NOT NULL DEFAULT '',
    ADD COLUMN running_hash      text NOT NULL DEFAULT '',
    ADD COLUMN apply_status      text NOT NULL DEFAULT 'none' CHECK (apply_status IN ('none', 'pending', 'applied', 'failed')),
    ADD COLUMN apply_error       text NOT NULL DEFAULT '',
    ADD COLUMN apply_reported_at timestamptz;

CREATE TABLE device_configs (
    device_id        uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    version          integer NOT NULL CHECK (version > 0),
    document         jsonb NOT NULL,
    content_hash     text NOT NULL,
    author           text NOT NULL,
    message          text NOT NULL DEFAULT '' CHECK (length(message) <= 512),
    template_id      uuid,
    template_rev     integer NOT NULL DEFAULT 0,
    package_id       uuid,
    package_rev      integer NOT NULL DEFAULT 0,
    redeploy_of      integer,
    not_before       timestamptz NOT NULL DEFAULT now(),
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, version)
);
