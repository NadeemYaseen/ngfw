# ADR-0024: WebAuthn security keys as a second factor in Central

- Status: accepted
- Date: 2026-11-23
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

ADR-0016 gave Central local users with TOTP as the only second factor. TOTP can be phished: a
fake login page can relay the code. Enterprise customers expect hardware security keys and
platform passkeys, and CEN-03 lists WebAuthn as open. Central runs as several stateless
replicas behind a load balancer (ADR-0014). Any replica must therefore be able to finish a
ceremony that another one started.

## Decision

1. **Library: go-webauthn (`github.com/go-webauthn/webauthn`, BSD-3-Clause).** It covers
   attestation formats, COSE keys, sign counters and the clone warning. We use the
   parse-then-validate calls so that our request bodies can carry their own fields.
2. **A second factor, not passwordless.** Sign-in is still user name and password, followed by
   either a TOTP code or a security-key assertion. A user can have TOTP, keys, or both. A user
   counts as having MFA when either is set. Passwordless passkey login is a later decision: it
   changes account recovery and lockout.
3. **The relying party comes from `GENCORE_CENTRAL_PUBLIC_URL`.** The RP ID is its host and the
   only allowed origin is its scheme, host and port. Without the setting, WebAuthn is off and
   its routes answer 503 `webauthn.unavailable`, as OIDC does.
4. **Ceremonies are stored in PostgreSQL.** Challenges are kept in `webauthn_challenges` with
   the user, the purpose (`register` or `login`) and a 5-minute expiry. Each is consumed once,
   atomically (`DELETE … RETURNING`).
5. **Sign-in flow.**
   - `POST /auth/login` without a code answers `auth.mfa_required` and lists the user's
     methods (`mfa_methods`).
   - `POST /auth/login/webauthn/begin` checks the password, with the same rate limit, lockout
     and failure counting as password login. It returns the assertion options and a challenge
     id.
   - `POST /auth/login/webauthn/finish` validates the assertion against the user's stored keys.
     It updates the sign counter and last-used time, and creates a session marked
     second-factor verified.
   - An assertion whose counter goes backwards (clone warning) is refused.
6. **Key management is self-service.**
   - Registration has a begin and a finish step. Existing keys are excluded, and the user names
     each key.
   - Users can list their keys. Deleting one needs the password, as removing TOTP does.
   - While `require_admin_mfa` is on, an administrator cannot remove their last second factor.
   - An admin's `DELETE /users/{id}/mfa` clears both TOTP and keys, for a lost authenticator.
7. **The UI gets an Account security page.** It covers TOTP enrolment and security keys, and
   restricted administrators (those who must enrol MFA) can reach it.

## Alternatives considered

- **Writing the WebAuthn verification ourselves.** Rejected: attestation formats, COSE and
  CBOR parsing, and counter semantics are easy to get subtly wrong. The library is permissive
  and maintained.
- **Ceremony state in the session cookie or in replica memory.** Rejected: memory breaks with
  several replicas, and a cookie needs its own sealing and replay protection. PostgreSQL
  already provides atomic single use.
- **Passkeys as the only factor (passwordless).** Deferred, see Decision 2.

## Consequences

- New dependencies: go-webauthn and its modules, recorded in the licence register.
- Migration 012 adds `webauthn_credentials` and `webauthn_challenges`. The compliance view
  counts a key as MFA.
- Attestation is not enforced (`none` is accepted). Restricting key models through the FIDO
  Metadata Service is a follow-up for regulated customers.
