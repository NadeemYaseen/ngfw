# ADR-0108: Passwordless sign-in to Central with passkeys

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: CEN-03 "passwordless passkeys"; follows up ADR-0024 decision 2, which deferred it

## Context

ADR-0024 added WebAuthn security keys as a second factor after the password. It deferred
passwordless sign-in. Passkeys are now the common sign-in method of major platforms (Google,
Microsoft, GitHub, Apple): a discoverable credential, unlocked on the device by PIN or
biometric. It cannot be phished, and it removes the password from the sign-in. NIST SP
800-63B treats a multi-factor cryptographic authenticator with user verification as AAL2/3
on its own.

## Decision

1. **A passkey is a credential registered as one.** `POST …/register/begin?passkey=true`
   requests a discoverable credential with user verification required (`residentKey` and
   `userVerification` set to `required`). The finish step names the ceremony's purpose
   (`register_passkey`). It is recorded server-side, so a client cannot turn a security-key
   ceremony into a passkey. The row is flagged `passkey`. Earlier keys stay second factors and
   never sign in alone. A user can add a passkey next to them.
2. **Sign-in without a user name** (`/api/v1/auth/login/passkey/begin|finish`):
   - The begin step returns discoverable-login options with `userVerification: required`, and
     the ceremony row has no user.
   - The finish step looks the user up from the assertion's user handle and verifies against
     that user's **passkey-flagged** credentials only. The library requires the UV flag.
   - The usual checks apply: single-use challenge, origin and RP ID, signature, clone counter,
     disabled or locked account, and the per-address rate limit on both steps.
   - Failures count toward the account lockout once the user is known.
   - The session counts as MFA: the passkey is possession plus PIN or biometric.
3. **Local accounts only.** Users who sign in through OIDC or SAML cannot register passkeys or
   sign in with one. Their identity provider stays the authority, so disabling them there
   still locks them out of Central.
4. **The login page** asks `GET /api/v1/auth/login-options` and shows "Sign in with a passkey"
   only when Central can offer it: the public URL is set, which WebAuthn needs, and the
   browser supports WebAuthn. The account page has "Add passkey" next to "Add security key",
   and marks passkeys in the list.

## Alternatives considered

- **Treat every registered key as a passkey:** security keys registered as second factors
  were not created discoverable or with UV required. Silently promoting them changes what
  their owners agreed to. Rejected.
- **Conditional UI (autofill passkeys in the user-name field):** a later refinement on the
  same endpoints (`mediation: conditional`). The explicit button works in every browser that
  supports WebAuthn.
- **Attestation policy (allow only certain authenticator models, FIDO MDS):** still open in
  CEN-03. It needs the FIDO metadata service and a policy model. Registration requests no
  attestation, as before.

## Consequences

- Admins under `require_admin_mfa` can sign in with one gesture and are not restricted.
- `TestPasskeySignIn` covers the server side with a software authenticator:
  - registration options;
  - the purpose binding;
  - second-factor keys refused;
  - missing user verification refused;
  - a wrong user handle refused;
  - sign-in, and a disabled account refused.

  The web tests cover the button, the hidden state and registration.
- Losing every passkey leaves the password and the other factors. An admin's MFA reset
  removes passkeys too (`ClearWebAuthn`).
