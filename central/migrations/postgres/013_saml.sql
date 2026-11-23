-- ADR-0025: SAML 2.0 federation.

CREATE TABLE saml_providers (
    id                     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name                   text NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'),
    metadata_xml           text NOT NULL CHECK (length(metadata_xml) BETWEEN 1 AND 262144),
    entity_id              text NOT NULL UNIQUE CHECK (length(entity_id) BETWEEN 1 AND 1024),
    username_attribute     text NOT NULL DEFAULT '' CHECK (length(username_attribute) <= 256),
    email_attribute        text NOT NULL DEFAULT 'email' CHECK (length(email_attribute) <= 256),
    display_name_attribute text NOT NULL DEFAULT 'displayName' CHECK (length(display_name_attribute) <= 256),
    groups_attribute       text NOT NULL DEFAULT 'groups' CHECK (length(groups_attribute) <= 256),
    mappings               jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(mappings) = 'array'),
    trust_idp_mfa          boolean NOT NULL DEFAULT false,
    enabled                boolean NOT NULL DEFAULT true,
    created_at             timestamptz NOT NULL DEFAULT now()
);

-- One row per started sign-in; consumed once at the ACS (DELETE ... RETURNING) or expired.
CREATE TABLE saml_requests (
    relay_hash   bytea PRIMARY KEY,
    request_id   text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 256),
    provider_id  uuid NOT NULL REFERENCES saml_providers(id) ON DELETE CASCADE,
    binding_hash bytea NOT NULL,
    return_to    text NOT NULL,
    expires_at   timestamptz NOT NULL
);
CREATE INDEX saml_requests_expiry ON saml_requests (expires_at);

-- The service provider's own key pair (single row); the private key is sealed.
CREATE TABLE saml_sp (
    id          smallint PRIMARY KEY CHECK (id = 1),
    key_sealed  text NOT NULL,
    certificate text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE users ADD COLUMN saml_provider_id uuid REFERENCES saml_providers(id) ON DELETE SET NULL;
