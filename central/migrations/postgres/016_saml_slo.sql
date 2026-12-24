-- ADR-0109: SAML single logout. A session started by a SAML sign-in remembers the IdP's
-- NameID and SessionIndex, so a LogoutRequest from the IdP ends it and Central's sign-out can
-- end the IdP session too.
ALTER TABLE sessions ADD COLUMN saml_provider_id uuid REFERENCES saml_providers(id) ON DELETE SET NULL;
ALTER TABLE sessions ADD COLUMN saml_name_id text CHECK (length(saml_name_id) <= 1024);
ALTER TABLE sessions ADD COLUMN saml_name_id_format text CHECK (length(saml_name_id_format) <= 256);
ALTER TABLE sessions ADD COLUMN saml_session_index text CHECK (length(saml_session_index) <= 256);
CREATE INDEX sessions_saml_idx ON sessions (saml_provider_id, saml_name_id) WHERE saml_provider_id IS NOT NULL;

-- LogoutRequests Central sent; the IdP's LogoutResponse must answer one (consumed once).
CREATE TABLE saml_logout_requests (
    request_id  text PRIMARY KEY CHECK (length(request_id) BETWEEN 1 AND 256),
    provider_id uuid NOT NULL REFERENCES saml_providers(id) ON DELETE CASCADE,
    expires_at  timestamptz NOT NULL
);
