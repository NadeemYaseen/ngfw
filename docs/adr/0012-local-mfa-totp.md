# ADR-0012: Local second factor is TOTP (RFC 6238) with an admin enforcement policy

- Status: accepted
- Date: 2026-11-16
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

The security plan (`05-security-and-compliance.md`) and the agent threat model (TB1) require a
second factor for administrators of the local management plane. Appliances must work without
Central or an identity provider (standalone mode, air-gapped sites), so the factor has to be
verifiable on the box itself. ADR-0009 defined local accounts, sessions and API keys.

## Decision

1. The local second factor is TOTP (RFC 6238: HMAC-SHA1, 6 digits, 30 s step), the format every
   authenticator app supports. Verification accepts one step of clock skew and rejects any code
   whose step is not newer than the last accepted step for that user (replay protection).
2. Secrets are 160-bit random values stored like every other credential, as
   `secret://totp-<user>` in the agent secret store (SEC-05 adds TPM sealing). They are therefore
   included in encrypted backups with secrets and wiped by factory reset.
3. Enrolment is self-service and two-step: `POST /auth/mfa/enroll` returns the secret and an
   `otpauth://` URI once; `POST /auth/mfa/confirm` with a valid code stores it. Disabling needs the
   password and a current code. Administrators can reset another user's factor (lost device),
   which also revokes that user's sessions.
4. Login with an enrolled factor is two-step: a correct password without `otp` answers 401
   `auth.mfa_required` (not counted as a failure); a wrong code counts towards the account lockout.
   A wrong password is always reported as `auth.invalid_credentials`, so the MFA state of an
   account is only revealed to someone who knows its password.
5. `system.api.require_admin_mfa` enforces the factor for admins. An admin without one still logs
   in, but the session is restricted to the session and enrolment endpoints
   (`auth.mfa_enrollment_required` everywhere else) until enrolment is confirmed. Admins cannot
   disable their factor while the policy is on. The factory default is off so the first-boot
   setup wizard can complete; the wizard and the hardening guide recommend turning it on.
6. API keys are not subject to TOTP (automation cannot answer it); they are scoped, revocable and
   cannot take session-only actions such as secret-bearing backups (ADR-0009).

## Alternatives considered

- **WebAuthn / passkeys**: phishing resistant and preferable long term, but requires a stable
  origin and TLS certificate trusted by the browser, which self-signed appliance certificates do
  not give. Planned for Central (go-webauthn is already approved) and later for appliances with an
  operator certificate.
- **SMS or e-mail codes**: need outbound messaging from the appliance and are weaker. Rejected.
- **RADIUS/LDAP second factor only**: depends on external infrastructure; can be added as an
  additional method later without changing this design.

## Consequences

- `agent/internal/auth/totp.go` (RFC 6238 test vectors in the tests), `api/handlers_mfa.go`,
  routes `auth.mfa_*` and `users.reset_mfa`, `UserInfo.mfa`, `LoginRequest.otp`.
- UI: authenticator step at login, enrolment and disable on My account, 2FA column and reset on
  Users, restricted sessions are redirected to enrolment.
- SEC-04 progresses (MFA, lockout, CSP and TLS 1.3 exist); punt filters and nftables remain.
