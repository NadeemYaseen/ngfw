-- ADR-0108: passwordless sign-in with passkeys. A credential registered as a passkey
-- (discoverable, user verification required) may sign in without a password; other security
-- keys stay second factors. A passkey sign-in ceremony starts without a user.
ALTER TABLE webauthn_credentials ADD COLUMN passkey boolean NOT NULL DEFAULT false;

ALTER TABLE webauthn_challenges ALTER COLUMN user_id DROP NOT NULL;
ALTER TABLE webauthn_challenges DROP CONSTRAINT webauthn_challenges_purpose_check;
ALTER TABLE webauthn_challenges ADD CONSTRAINT webauthn_challenges_purpose_check
    CHECK (purpose IN ('register', 'register_passkey', 'login', 'passkey_login'));
ALTER TABLE webauthn_challenges ADD CONSTRAINT webauthn_challenges_user_check
    CHECK ((user_id IS NULL) = (purpose = 'passkey_login'));
