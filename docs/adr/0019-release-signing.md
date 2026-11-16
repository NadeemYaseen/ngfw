# ADR-0019: Release signing: TUF for update metadata, RAUC X.509 for OS bundles, cosign for images

- Status: accepted
- Date: 2026-11-16
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

Appliances download several kinds of artefact:

- GencoreOS bundles;
- IDS rulesets;
- threat and DPI feeds;
- GeoIP data (TEL-08).

Customers also run Central's container images. The update-path threat model
(`docs/security/threat-model-update-path.md`) requires:

- no long-lived signing keys on CI runners;
- HSM-held keys with an offline root and online intermediates;
- protection against rollback, freeze and mix-and-match attacks;
- verification that does not depend on TLS or on Central being trustworthy;
- a key rotation and revocation story.

RAUC verifies bundles itself with a CMS signature over an X.509 keyring. Everything else needs a
metadata format that the agent verifies before handing files to RAUC, Suricata or the feed
loaders.

## Decision

1. **TUF (The Update Framework) for all update metadata.** We use go-tuf v2 (Apache-2.0) in the
   agent and in Central's release service (CEN-05).
   - *root*: offline, threshold 2 of 3 Ed25519 keys held by different people. It expires after
     one year and is re-signed at the annual key ceremony.
   - *targets*: held in the signing service HSM and expires after 90 days. It delegates per
     artefact class (`os/<tier>`, `rulesets`, `feeds`, `geoip`), so a compromised feed key
     cannot sign OS bundles.
   - *snapshot* and *timestamp*: online in Central's release service, expiring after 7 days and
     1 day. This gives freeze and replay protection even when Central is offline-hosted.
   - Every target carries `custom` fields: `compatible` (hardware tier, as in RAUC),
     `min_agent_version` and `channel` (stable or beta).
2. **OS bundles keep RAUC's own signature.** An offline *GencoreOS Root CA* (ECDSA P-384, 20
   years) issues an online *Release CA*, which issues short-lived (13 months) bundle signing
   certificates. The appliance keyring holds only the Root CA, and a CRL is checked
   (`check-crl=true`). An OS update must therefore pass both TUF (is this the bundle Gencore
   published for this tier?) and RAUC (is this bundle intact and signed by our CA?).
3. **Central container images** are signed with cosign using a Gencore key pair held in the
   signing service. We do not use keyless signing, so air-gapped customers can verify with our
   published public key. CycloneDX SBOM and SLSA v1 provenance are attached as cosign
   attestations.
4. **Signing service.** Signing runs only on a dedicated release runner that is not shared with
   CI builds, behind a protected environment with two-person approval. It reaches the HSM
   through PKCS#11. It signs only artefacts whose digest matches an independent second
   (reproducible) build. Every signature is appended to a hash-chained signing log, reviewed
   quarterly.
5. **Hardware.** Production keys live in a PKCS#11 HSM: Nitrokey HSM 2 (open hardware) or
   YubiHSM 2. These are hardware purchases, outside the software-licence rule, and listed as
   OPEN-QUESTIONS Q12. Development and CI tests use SoftHSM2 with throwaway keys, so
   every flow is exercised without hardware.
6. **Agent rules** (AGT-08):
   - TUF metadata is verified before any download is used.
   - Versions lower than the running one are refused unless an admin forces it with
     re-authentication.
   - `compatible` must match the device's tier.
   - The TUF root is updated only through the TUF root chain.

## Alternatives considered

- **Our own signed-manifest format.** It is simpler on day one, but it would reinvent
  delegation, threshold keys, expiry and freeze protection. TUF is the established design
  (Docker Content Trust, Sigstore, PyPI).
- **RAUC signatures for everything.** RAUC is built for OS images, not rulesets that change
  daily. It has no metadata expiry or snapshot semantics.
- **Sigstore keyless with public Fulcio and Rekor.** It ties verification to public
  infrastructure and identities. Many appliance customers are air-gapped. We may add it as an
  extra signal for containers.
- **Cloud KMS.** It may not be available to every customer or region, and it is a paid service.
  An HSM keeps signing self-hosted.

## Consequences

- Release engineering needs a key ceremony (SEC-02), two officers and HSMs before GA. The
  procedure is in `docs/plan/08-release-signing.md`.
- Central's release service must refresh timestamp metadata at least daily. A device that has
  not seen fresh metadata for longer than the timestamp expiry refuses new installs but keeps
  running.
- go-tuf, cosign and SoftHSM2 join the dependency register now, ahead of implementation.
