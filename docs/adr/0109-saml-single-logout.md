# ADR-0109: SAML single logout for Central

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: CEN-03 "SAML single logout"; extends ADR-0025

## Context

Central signs users in through SAML IdPs (ADR-0025), but signing out ended only Central's
session. Enterprises expect SAML Single Logout (saml-profiles-2.0 §4.4) for two reasons:

- signing out of the IdP portal (or an IdP-side "revoke sessions") ends the Central sessions
  it started;
- signing out of Central can end the IdP session.

ADFS, Entra ID, Okta, Keycloak and Shibboleth all support it over HTTP-Redirect or HTTP-POST.

## Decision

1. **Sessions remember their IdP session.** A SAML sign-in links the Central session to the
   provider, the NameID and its format, and the assertion's SessionIndex (migration 016).
2. **One single logout service,** `/api/v1/auth/saml/slo`, GET (HTTP-Redirect) and POST
   (HTTP-POST). Central's SP metadata advertises both.
   - **LogoutRequest from an IdP:** the request must validate against an enabled provider:
     its signing certificate, issuer, destination and time. Central then ends that
     provider's sessions with the NameID, limited to the listed SessionIndexes when there are
     any. It answers with a signed LogoutResponse over the IdP's redirect (or POST) SLO
     endpoint. A request no provider validates is refused and ends nothing.
   - **LogoutResponse to Central's request:** it must answer a request Central recorded. The
     request ID is kept server-side for 10 minutes, consumed once, and matched through a
     same-browser cookie. Central's session ended before the request was sent, so a refused
     response is logged, not shown. The browser lands on the login page.
3. **Signing out after a SAML sign-in.** `POST /api/v1/auth/logout` ends the Central session.
   When the IdP has a redirect SLO endpoint, it returns `redirect`: a LogoutRequest with
   - the NameID in the format the IdP issued;
   - the SessionIndex;
   - an RSA-SHA256 query signature.

   The UI follows the redirect. Without an SLO endpoint, signing out stays local, as before.

## Alternatives considered

- **SOAP back-channel logout:** few IdPs offer it to SPs, and it needs Central to be reachable
  from the IdP server-side. The front-channel bindings cover the products above.
- **Ignore SessionIndex (end all of the user's sessions):** this over-reaches when a user is
  signed in from several devices and the IdP ends one. The index is honoured when sent.

## Consequences

- `TestSAMLSingleLogout` covers single logout against a crewjam IdP with real signatures:
  - an IdP logout of one SessionIndex ends that session and not the other;
  - a request signed by another key is refused;
  - Central's sign-out returns a signed request with the issued NameID format and the
    SessionIndex;
  - the IdP's response is accepted, and its record consumed.
- Still open in CEN-03:
  - **SP key rotation:** the library decrypts with one key, so a rollover needs two
    certificates in the metadata and a switch-over step;
  - the FIDO MDS attestation policy.
