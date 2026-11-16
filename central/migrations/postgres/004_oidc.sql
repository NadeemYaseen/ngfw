-- OIDC federation (CEN-03 step 2, ADR-0017).

CREATE TABLE oidc_providers (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name                 text NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'),
    issuer               text NOT NULL CHECK (issuer ~ '^https?://'),
    client_id            text NOT NULL CHECK (length(client_id) BETWEEN 1 AND 256),
    client_secret_sealed text,
    scopes               text[] NOT NULL DEFAULT ARRAY['openid', 'profile', 'email'],
    username_claim       text NOT NULL DEFAULT 'preferred_username',
    groups_claim         text NOT NULL DEFAULT 'groups',
    mappings             jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(mappings) = 'array'),
    trust_idp_mfa        boolean NOT NULL DEFAULT false,
    enabled              boolean NOT NULL DEFAULT true,
    created_at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE oidc_states (
    state_hash  bytea PRIMARY KEY,
    provider_id uuid NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    nonce       text NOT NULL,
    verifier    text NOT NULL,
    return_to   text NOT NULL,
    expires_at  timestamptz NOT NULL
);

ALTER TABLE users
    ADD COLUMN external_issuer  text,
    ADD COLUMN external_subject text,
    ADD COLUMN provider_id      uuid REFERENCES oidc_providers(id) ON DELETE SET NULL;
CREATE UNIQUE INDEX users_external_uq ON users (external_issuer, external_subject) WHERE external_issuer IS NOT NULL;
