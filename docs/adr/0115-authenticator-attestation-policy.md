# ADR-0115: Authenticator attestation policy for Central (FIDO MDS)

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: CEN-03 "attestation policy (FIDO MDS)"; extends ADR-0024 and ADR-0108

## Context

Central accepts any security key or passkey (ADR-0024, ADR-0108): it asks for no attestation,
so it does not know what made a credential. Regulated customers (and the usual phishing-
resistant MFA guidance: NIST SP 800-63B AAL3, Microsoft Entra's "enforce attestation", Okta's
authenticator enrolment policy) want to restrict administrators to known hardware
authenticators, for example FIDO-certified keys, or one vendor's model, and to stop using a
model once its vendor reports it compromised.

The FIDO Alliance publishes this information as the Metadata Service (MDS3): a signed JWT
"blob" with an entry per authenticator model (AAGUID). Each entry has its description, its
attestation root certificates and its status reports (certification level, or compromise and
revocation). The blob can be downloaded without an account or fee (unverified against FIDO's legal terms; the licence register tracks the check). It is replaced about
monthly and names its next update date. Central may run without Internet access.

## Decision

1. **Policy, one shared setting** (`webauthn_attestation`, administrators, audited):
   - `require_attestation` (default off): a new key or passkey must prove its model. Central
     asks for direct attestation and accepts a credential only when:
     - its attestation verifies against the MDS entry for its AAGUID (the chain to the
       entry's attestation roots, and an attestation type the entry lists);
     - the entry's latest status is not a compromise or revocation status (the library's
       default undesired list: `REVOKED`, `USER_VERIFICATION_BYPASS`,
       `ATTESTATION_KEY_COMPROMISE`, `USER_KEY_REMOTE_COMPROMISE`,
       `USER_KEY_PHYSICAL_COMPROMISE`);
     - its attestation is not `none` or `self`. The library accepts `none` even with MDS
       configured, so Central checks this itself.
   - `allowed_aaguids` (optional, only with `require_attestation`): only these models. Without
     attestation an AAGUID is the client's claim, so a list without attestation would be
     security theatre, and validation refuses it.
   - `download_metadata` (default on): while attestation is required, Central downloads the
     blob itself. It is off for air-gapped sites, which upload it instead. With the policy off,
     Central makes no request to the FIDO Alliance.
2. **Synced passkeys** (iCloud Keychain, Google Password Manager) give no attestation, so
   requiring attestation excludes them. That is the purpose of the setting (device-bound keys
   only). The page says so before it is turned on.
3. **Existing credentials keep working** when the policy is tightened (as with Entra and Okta:
   the policy governs registration). The compliance summary counts credentials that would not
   pass the current policy, and administrators reset them (MFA reset, ADR-0016).
4. **Compromised models stop working:** each credential records its AAGUID, attestation type
   and model name when registered. A credential with verified attestation whose model's MDS
   status becomes undesired is refused at sign-in, with or without the policy. Unattested
   AAGUIDs are not trusted for this, in either direction.
5. **The blob:**
   - **Source:** downloaded from `https://mds3.fidoalliance.org/` (`GENCORE_CENTRAL_FIDO_MDS_URL`
     to change it) daily and at start, when attestation is required and `download_metadata` is
     on; on demand (`POST .../refresh`); or uploaded by an
     administrator (`PUT /api/v1/settings/fido-metadata`, the blob as downloaded).
   - **Verification:** the JWT signature and its chain to the FIDO root (GlobalSign Root R46,
     built into go-webauthn) are verified before anything is stored. A blob whose number is
     not greater than the stored one is ignored, so an attacker who can answer the download
     cannot roll Central back to an older blob. Revocation lookups of the blob's chain have a
     10 s timeout (the library's HTTP client otherwise waits for ever).
   - **Storage:** PostgreSQL (`fido_metadata`, one row: blob, number, next update, source). Every
     replica reloads it when the number changes (checked at most once a minute).
   - **Staleness:** with `require_attestation` on, registration is refused when Central has no
     blob or its next-update date is more than 30 days past. It is not accepted unchecked, and
     the error says how to fix it. Turning the policy on needs a current blob: with download
     on, Central fetches one at once.
6. **API:** `GET/PUT /api/v1/settings/webauthn-attestation`, `GET /api/v1/settings/fido-metadata`
   (number, next update, loaded at, source, entries), `PUT /api/v1/settings/fido-metadata`
   (upload) and `POST /api/v1/settings/fido-metadata/refresh`. The key list shows each key's
   model. **UI:** Sign-in providers › Security keys.

## Threat model

- **What it parses:** attestation statements (CBOR, X.509) by go-webauthn, as before. The MDS
  blob is a few megabytes of JSON parsed only after its signature verifies.
- **Who can change it:** global administrators; audited.
- **A forged blob:** refused by the signature check. A rolled-back blob is refused by number.
- **A blocked download:** the stored blob stays in use. Its age shows in the compliance
  summary, and registrations stop after 30 days past its next update (fail closed for the
  stricter mode only).

## Alternatives considered

- **AAGUID allow-list without attestation:** the AAGUID is self-asserted without attestation.
- **Ship a copy of the blob in the release:** it is updated monthly and its compromise reports
  matter most when new. It is also FIDO's to distribute, so customers download or upload it.
- **Enterprise attestation:** needs browser and authenticator policy per organisation;
  out of scope.

## Consequences

- One new dependency use: go-webauthn's `metadata` package (already registered, BSD-3). The
  FIDO MDS blob is recorded in the licence policy as data fetched at run time, not
  redistributed.
- `TestAttestationPolicy` builds a test MDS root, a test attestation root, signed blobs and a
  software key with packed attestation. It covers:
  - the policy off;
  - requiring attestation refused without current metadata;
  - an allow-list refused without attestation;
  - a blob signed under another root refused, and a rolled-back blob refused;
  - under the policy, refusals for: `none` attestation, a revoked model, a model not in the
    metadata, an attestation chain from a root the metadata does not list, and a model outside
    the allow-list;
  - an allowed model registered with its name, and its sign-in refused after a refreshed blob
    reports it compromised;
  - the compliance counts;
  - registration refused with a blob two months past its next update.

  `TestFIDOMetadataNoRollback` covers the store's number check.
