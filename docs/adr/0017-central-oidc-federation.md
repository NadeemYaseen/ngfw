# ADR-0017: OIDC federation for Gencore Central

- Status: accepted
- Date: 2026-11-16
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

Enterprise and MSSP customers sign in with their own identity provider (Entra ID, Okta, Google,
Keycloak, ADFS). ADR-0016 defined local users, group-scoped role bindings and database-backed
sessions, and deferred federation. Central runs as several replicas behind a load balancer, so
a login that starts on one replica may finish on another. SAML is still needed by some customers.
It shares the user and binding model and follows in a later step.

## Decision

1. **Protocol.** OpenID Connect authorisation-code flow with PKCE (S256), `state` and `nonce`,
   using go-oidc (discovery, JWKS, ID token verification) and x/oauth2 (code exchange).
   - Only the ID token is used; no access token is stored.
   - Issuer, audience, expiry, nonce and signature are verified.
   - `email_verified=false` is not trusted for the user name.
2. **Providers are configuration in PostgreSQL**, managed by global admins:
   - name, issuer, client id, scopes;
   - the claim holding the user name (default `preferred_username`, then `email`);
   - the claim holding groups (default `groups`);
   - group mappings;
   - whether to trust the IdP's MFA.

   Client secrets are sealed with the Central secrets key (ADR-0016 §5) and never returned by
   the API. The redirect URI is `GENCORE_CENTRAL_PUBLIC_URL` plus `/api/v1/auth/oidc/callback`.
3. **Login state** (state hash, nonce, PKCE verifier, return path) is kept in PostgreSQL for
   10 minutes and consumed once, so any replica can complete the login. The return path must be a
   local path, which prevents open redirects.
4. **Users are provisioned just in time**, keyed by (issuer, subject), with the source `oidc`.
   - The user name comes from the configured claim, lower-cased and checked against the
     user-name rules.
   - A login is refused if the name belongs to a local user or to a user of another provider.
   - Disabling a federated user in Central blocks it, whatever the IdP says.
5. **Role bindings from claims.** When a provider has mappings (claim value → role, optional
   device group), the user's bindings are replaced at every login with the highest role per
   scope that the user's groups grant. The IdP is then the source of truth, and removing a user
   from an IdP group takes effect at the next login. Without mappings, admins assign bindings
   in Central.
6. **MFA.** Federated sessions count as MFA-verified for `require_admin_mfa` only if the provider
   is marked `trust_idp_mfa` and the ID token's `amr` claim includes `mfa`, `otp`, `hwk` or
   `swk`. Otherwise an admin must enrol TOTP in Central as well.
7. **The CSRF token reaches browsers** through a `gc_csrf` cookie set at login. It is readable by
   the page, `SameSite=Strict` and `Secure`, and the server still compares it with the hash
   stored with the session. A redirect-based login has no response body to carry it.

## Alternatives considered

- **Store login state in a signed cookie.** This avoids a table but needs a cookie-signing key
  shared by replicas, and it cannot enforce single use. The table is small and purged hourly.
- **Implicit or hybrid flow.** Deprecated by OAuth 2.0 Security BCP. Code with PKCE is the
  recommended flow, including for confidential clients.
- **SCIM provisioning.** Needed for large customers to remove users proactively. It is a later
  addition. Until then, disabling in Central and the 12-hour session cap bound the exposure.

## Consequences

- An IdP outage blocks federated logins. At least one local break-glass admin should remain,
  and the last-admin protection counts local and federated admins alike.
- Group claims can be large (Entra ID overage). v1 reads the claim from the ID token only. The
  Graph API fallback is deferred.
