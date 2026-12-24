-- ADR-0114: rotation of the SAML service-provider key. Besides the current pair, a prepared
-- next pair (published in the metadata, not yet used for signing) and the previous pair (kept
-- for decryption for 30 days after activation). generation rises with every change, so each
-- replica knows when to re-open the keys.
ALTER TABLE saml_sp
    ADD COLUMN next_key_sealed      text,
    ADD COLUMN next_certificate     text,
    ADD COLUMN next_created_at      timestamptz,
    ADD COLUMN previous_key_sealed  text,
    ADD COLUMN previous_certificate text,
    ADD COLUMN previous_created_at  timestamptz,
    ADD COLUMN rotated_at           timestamptz,
    ADD COLUMN generation           bigint NOT NULL DEFAULT 1,
    ADD CONSTRAINT saml_sp_next_check CHECK ((next_key_sealed IS NULL) = (next_certificate IS NULL) AND (next_key_sealed IS NULL) = (next_created_at IS NULL)),
    ADD CONSTRAINT saml_sp_previous_check CHECK ((previous_key_sealed IS NULL) = (previous_certificate IS NULL) AND (previous_key_sealed IS NULL OR rotated_at IS NOT NULL));
