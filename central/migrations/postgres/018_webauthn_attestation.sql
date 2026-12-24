-- ADR-0115: authenticator attestation policy. Each credential records the model it proved
-- (AAGUID, attestation type, the model's name from the FIDO metadata); NULL for credentials
-- registered before (they asked for no attestation).
ALTER TABLE webauthn_credentials
    ADD COLUMN aaguid           uuid,
    ADD COLUMN attestation_type text CHECK (attestation_type IS NULL OR length(attestation_type) BETWEEN 1 AND 32),
    ADD COLUMN authenticator    text CHECK (authenticator IS NULL OR length(authenticator) <= 200);

-- The FIDO Metadata Service blob (one row), stored only after its signature verified; a blob
-- replaces it only with a greater number (no rollback).
CREATE TABLE fido_metadata (
    id          smallint PRIMARY KEY CHECK (id = 1),
    blob        bytea NOT NULL,
    number      integer NOT NULL CHECK (number > 0),
    next_update date NOT NULL,
    source      text NOT NULL CHECK (source IN ('download', 'upload')),
    loaded_at   timestamptz NOT NULL DEFAULT now()
);
