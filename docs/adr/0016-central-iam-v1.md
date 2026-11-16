# ADR-0016: Central IAM v1: local users, group-scoped role bindings, sessions and TOTP

- Status: accepted
- Date: 2026-11-16
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

CEN-03 needs human access to Central. Requirements:

- users;
- roles scoped by device group, so a regional team manages only its sites;
- OIDC and SAML federation;
- TOTP and WebAuthn MFA;
- sessions and API keys.

CEN-01 shipped API tokens with three global roles (auditor < operator < admin) (ADR-0014).
Central runs as several stateless replicas, so nothing about a login may live in one process's
memory. The appliance already has Argon2id, the password policy and TOTP, now shared in
`pkg/authn`.

## Decision

1. **Principals** are users and API tokens. A user is local (password) or federated (OIDC/SAML,
   delivered in a second step of CEN-03). API tokens keep a single global role.
2. **Role bindings** give a user a role either globally or on one device group. The effective
   level for a device is the highest of the user's global binding and the binding on the
   device's group.
   - Fleet-wide operations need a global binding: users, API tokens, groups, the audit log and
     the CA.
   - Device operations (list, get, update, delete, approve, reset) are checked against the
     device's group. Lists are filtered to what the caller may read.
   - An enrolment token for a group needs operator on that group. A token without a group
     needs a global operator.
3. **Sessions** are random `gcs_` tokens stored as SHA-256 in PostgreSQL. Idle timeout is
   30 minutes; the absolute lifetime is 12 hours. Browsers get an `HttpOnly; Secure;
   SameSite=Strict` cookie plus a per-session CSRF token. Mutating requests authenticated by the
   cookie must echo it in `X-Gencore-CSRF`. API clients may send the session as a bearer token
   instead. Changing the password or an admin disabling the user revokes all of the user's
   sessions.
4. **Login hardening.**
   - Argon2id hashes with the NIST-style length policy.
   - Unknown user names burn the same verification time.
   - Five consecutive failures lock the account for 15 minutes; the counter lives in the
     database, so every replica sees it.
   - A per-address rate limit runs in each replica.
5. **TOTP MFA** (RFC 6238). Users enrol by confirming a first code. The last accepted time step
   is stored per user and updated with a conditional `UPDATE`, so a code cannot be replayed
   against another replica. Secrets are sealed with AES-256-GCM under a key file
   (`GENCORE_CENTRAL_SECRETS_KEY_FILE`). Without that key, MFA enrolment is refused rather than
   storing plaintext. `require_admin_mfa` restricts admin sessions without MFA to account
   self-service until the user enrols, mirroring the appliance (ADR-0012). WebAuthn arrives with
   federation.
6. **Bootstrap.** `gencore-central create-user --role admin` reads the password from stdin. It
   stands beside `create-token` for automation.

## Alternatives considered

- **JWT sessions.** They are stateless across replicas, but they cannot be revoked before expiry
  without a deny list, which brings the database back. Opaque tokens checked in PostgreSQL cost
  one indexed lookup per request.
- **Roles per policy package or per device.** Finer than needed for v1. Group scope matches how
  MSSP and regional teams are organised. Packages (CEN-04) can add scopes later.
- **An external IAM (Keycloak, Ory).** It is another stateful service to run and upgrade. We
  federate to the customer's IdP instead (step 2), and local users stay minimal.

## Consequences

- Every authenticated request reads the session and, for users, the bindings. Both are small
  indexed reads, cached per request.
- Losing the secrets key makes TOTP secrets unreadable, and users must enrol again. The key
  belongs in the same backup as the CA.
- Multi-tenancy (CEN-09) will add a tenant above groups. Bindings then gain a tenant column.
