# ADR-0114: Rotation of Central's SAML service-provider key

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: CEN-03 "SAML SP key rotation"; extends ADR-0025

## Context

Central signs its SAML AuthnRequests and LogoutRequests with one RSA key, and IdPs encrypt
assertions to the same key (ADR-0025 §3). The key is generated on first use, sealed in
PostgreSQL and its self-signed certificate is valid for 10 years. There was no way to replace
it. A key must be replaceable when:

- it may have leaked (a backup of the database together with the secrets key, an
  administrator who left);
- an organisation's policy requires periodic rotation (often yearly), or the IdP warns about
  the certificate's age;
- the algorithm or key size has to change.

Replacing it in one step breaks sign-in: each IdP holds a copy of Central's metadata, and
until it fetches the new one it refuses requests signed with the new key and encrypts to the
old one. IdPs refresh SP metadata at very different speeds: some fetch the metadata URL daily,
and others (Entra ID, AD FS with pasted XML, many Okta set-ups) only when an administrator
uploads it.

## Decision

1. **Rotation in three steps, the usual SAML key rollover** (as Shibboleth, SimpleSAMLphp and
   Keycloak document it):
   1. **Prepare:** Central generates the next key (RSA 3072, same certificate shape). The
      metadata publishes it next to the current one, for signing and for encryption. Central
      still signs with the current key and decrypts with either. Administrators then refresh
      Central's metadata at every IdP, or wait for IdPs that fetch the metadata URL.
   2. **Activate:** the next key becomes the current one; the old current key becomes the
      previous key. Central signs with the new key; the metadata publishes only the new key.
      Assertions still encrypted to the previous key (an IdP that has not refreshed) are
      decrypted for 30 days.
   3. **Retire:** the previous key is deleted, by the administrator or automatically 30 days
      after activation, so an old private key does not stay in the database for ever.

   A prepared key can be cancelled. Preparing while a previous key is still kept is allowed:
   only one next and one previous key exist at a time.
2. **State in PostgreSQL** (`saml_sp`, one row): current, next and previous key pairs (private
   keys sealed with the secrets key, as before), the time each was created, and a generation
   number raised by every change. Each step is one conditional `UPDATE`, so two administrators
   or two replicas cannot rotate twice.
3. **Every replica follows the row:** a replica reads the row on each SAML request (one small
   row; SAML requests are rare) and re-opens the keys only when the generation changes.
4. **API and UI** (administrators, audited): `GET /api/v1/saml/sp-keys` lists the keys with their
   SHA-256 fingerprints, creation time and certificate expiry; `POST .../prepare`,
   `.../activate`, `.../cancel` and `.../retire`. The Sign-in providers page shows the keys,
   the step reached and what to do next. A certificate within 90 days of expiry is flagged
   there and in the compliance summary.

## Threat model

- **Who can rotate:** global administrators only; every step is in the audit log.
- **A leaked key:** after Activate the leaked key no longer signs anything Central sends. It
  can still decrypt assertions that were encrypted to it until Retire, so after a leak the
  administrator retires at once after refreshing the IdPs' metadata.
- **Lock-out:** activating before the IdPs have the new certificate makes those IdPs refuse
  Central's signed requests. Cancel is not possible after Activate (the old key is the
  previous key, not the current one), so the page warns before Activate and names the
  metadata URL; recovery is to refresh the IdP's metadata, which is the step that was skipped.

## Alternatives considered

- **Replace the key in one step:** breaks every IdP until its metadata is refreshed.
- **Separate signing and encryption keys:** more keys to rotate and nothing gained: both uses
  need the same rollover at the IdP.
- **Automatic periodic rotation:** Activate needs the IdPs to hold the new certificate, which
  Central cannot check for IdPs that do not fetch the metadata URL. Rotation stays an
  administrator's decision.

## Consequences

- crewjam/saml supports this directly: `DecryptionKeys` for the next and previous keys. The
  extra certificate is added to the metadata Central builds.
- `TestSAMLKeyRotation` signs in through an IdP that keeps the metadata it fetched during
  Prepare (an IdP that refreshed once): before and after Activate it works, and after Retire
  it fails until the IdP fetches the metadata again.
