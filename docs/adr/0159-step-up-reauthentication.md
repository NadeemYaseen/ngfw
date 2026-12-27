# ADR-0159: Step-up re-authentication for sensitive changes in Central

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore engineering (Claude)

## Context

CEN-05 leaves one gap in the release service: a rollout with `allow_downgrade` lets devices
install an older version than they run. The update framework refuses that otherwise, because
a downgrade can bring back fixed vulnerabilities (a rollback attack, ADR-0022). An open browser
session of an administrator, or a stolen session cookie, was enough to start one. Creating API
tokens and changing identity providers have the same shape: they hand out or redirect
credentials.

How others do it:

- GitHub "sudo mode" asks for the password, a security key or the second factor again before
  sensitive actions, and then trusts the session for a short time. Personal access tokens are
  not asked.
- OWASP ASVS (V3.7) asks for re-authentication before sensitive transactions.
- OpenID Connect has `max_age` and `prompt=login` to force a fresh sign-in at the provider,
  and the ID token's `auth_time` says when the user really authenticated. SAML has
  `ForceAuthn` and the assertion's `AuthnInstant`.

## Decision

1. **The session's authentication time.** A session records `authenticated_at`, when its user
   last proved a credential (PostgreSQL migration 028).
   - A local sign-in, with a password and the second factor, a security key or a passkey,
     sets it to now.
   - An SSO sign-in sets it to the provider's time: OIDC `auth_time`, SAML `AuthnInstant`.
     The provider may only have reused its own session, so a silent SSO sign-in is not a fresh
     authentication. If the provider gives no time, the session counts as authenticated long
     ago.
   - A time in the future is clamped to now.
2. **Step-up.** A sensitive change needs `authenticated_at` within the last **five minutes**,
   the same window GitHub uses. Otherwise it answers `403 auth.reauth_required`, listing
   `reauth_methods`:
   - `password`, `totp` and `webauthn` for a local account;
   - `sso` for an account of an identity provider.
3. **The sensitive changes** are:
   - a rollout with `allow_downgrade`;
   - creating an API token, for the provider or a tenant;
   - adding, changing or removing an OIDC or SAML identity provider.

   A route says so with `StepUp`, and the OpenAPI description states it. The rollout checks
   in its handler, because the rule depends on the request body.
4. **Re-authenticating:**
   - `POST /api/v1/auth/reauth` takes the password, and the TOTP code when the account has
     one. It shares the sign-in's rate limit and lockout.
   - `POST /api/v1/auth/reauth/webauthn/begin` and `/finish` take a security key, with the
     password, or a passkey without it. Without the password the key must verify the user.
   - `GET /api/v1/auth/reauth/sso` forces a sign-in at the account's provider (`prompt=login`
     and `max_age=0`, or `ForceAuthn`) and returns to the page. The new session's time is the
     provider's.

   All of them need the session cookie and the CSRF header. They are audited.
5. **API tokens are not asked.** A token is not a browser session, and it cannot answer a
   prompt. An administrator's token is itself the credential, and every use is audited. This
   follows GitHub.
6. **The UI:**
   - Central's API client catches `auth.reauth_required`, opens one prompt for all the calls
     waiting on it, and sends each call once more after a successful re-authentication.
   - A local account confirms with the password (and the code) or a security key.
   - An SSO account goes to its provider and repeats the change afterwards.

## Consequences

- A stolen session cookie can no longer start a downgrade, mint an API token or redirect
  sign-in to another identity provider. The attacker would also need the password, the key
  or a fresh sign-in at the provider.
- An administrator who signed in more than five minutes ago confirms once for these changes.
  Reading is never asked.
- An identity provider that ignores `prompt=login` and `max_age`, and returns no `auth_time`,
  can never satisfy a step-up. Its users then need an API token for these changes. Every
  mainstream provider (Entra ID, Okta, Keycloak, Google) supports both parameters (unverified
  for each version).
- Sessions open at the upgrade count as authenticated when they began.
