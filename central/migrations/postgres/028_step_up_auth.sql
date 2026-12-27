-- Step-up re-authentication (CEN-05, ADR-0159): when the session's user last proved a credential.
-- A local sign-in or a re-authentication sets it to now; an SSO sign-in to the identity
-- provider's authentication time (OIDC auth_time, SAML AuthnInstant), so a silent SSO sign-in
-- does not count as a fresh one. Sessions open at migration count from when they began.
ALTER TABLE sessions ADD COLUMN authenticated_at timestamptz;
UPDATE sessions SET authenticated_at = created_at;
ALTER TABLE sessions ALTER COLUMN authenticated_at SET NOT NULL;
ALTER TABLE sessions ALTER COLUMN authenticated_at SET DEFAULT now();
