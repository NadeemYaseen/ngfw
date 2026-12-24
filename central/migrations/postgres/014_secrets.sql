-- ADR-0106: secrets Central distributes to devices. Configuration documents keep referencing
-- them as secret://<name>; the device channel delivers the values a device's document
-- references. Values are sealed (AES-256-GCM under Central's seal key, bound to the name).
-- epoch changes on every write, so devices learn from the heartbeat that a value changed.
CREATE SEQUENCE central_secrets_epoch;

CREATE TABLE central_secrets (
    name        text PRIMARY KEY CHECK (name ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$'),
    sealed      text NOT NULL CHECK (length(sealed) BETWEEN 1 AND 16384),
    description text NOT NULL DEFAULT '' CHECK (length(description) <= 200),
    version     integer NOT NULL DEFAULT 1,
    epoch       bigint NOT NULL DEFAULT nextval('central_secrets_epoch'),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    updated_by  text NOT NULL DEFAULT ''
);
