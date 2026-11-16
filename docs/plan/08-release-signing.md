# Release Signing Plan (INF-05)

Status: plan, 2026-11-16. Decision record: ADR-0019. Threat model: `docs/security/threat-model-update-path.md`.
Implementation tasks: OS-03 (RAUC), CEN-05 (release service), AGT-08 (agent updater), SEC-02 (key ceremony).

## 1. Artefacts and how each is verified

| Artefact | Built by | Signed with | Verified by | Rollback guard |
|---|---|---|---|---|
| GencoreOS bundle (`.raucb`) | CI (mkosi + RAUC) | RAUC CMS, bundle cert from Release CA; listed in TUF `os/<tier>` | agent (TUF) then RAUC (keyring = Root CA, CRL) | TUF version + bundle version ≥ running |
| IDS ruleset | ruleset pipeline (IDS-06) after review | TUF `rulesets` delegation | agent before Suricata reload | TUF version |
| Threat/DPI feeds | feed pipeline (DP-10, ENG-05) | TUF `feeds` delegation | agent before load | TUF version, expiry |
| GeoIP/ASN DB | monthly job (TEL-08) | TUF `geoip` delegation | agent and Central | TUF version |
| Central container images | CI | cosign (Gencore key) + SBOM + SLSA provenance attestations | customer (`cosign verify`), Helm chart docs | image digest pinned in chart |
| Source releases (tags) | release manager | SSH-signed tag | auditors | protected tags |

## 2. Key inventory

| Key | Algorithm | Where | Holders | Validity / rotation |
|---|---|---|---|---|
| TUF root (×3, threshold 2) | Ed25519 | offline HSMs, one per officer | 3 officers | metadata 1 year; keys rotated on officer change |
| TUF targets | Ed25519 | signing-service HSM | release service role | metadata 90 days; key yearly |
| TUF delegations (os, rulesets, feeds, geoip) | Ed25519 | signing-service HSM, separate key per class | pipeline roles | metadata 30 days (rulesets/feeds 7 days) |
| TUF snapshot, timestamp | Ed25519 | Central release service (sealed, ADR-0016 key) | Central | 7 days / 1 day, re-signed automatically |
| GencoreOS Root CA | ECDSA P-384 | offline HSM | 2 officers | 20 years |
| GencoreOS Release CA | ECDSA P-384 | signing-service HSM | release service role | 5 years; CRL published with each bundle |
| Bundle signing cert | ECDSA P-256 | signing-service HSM | release service role | 13 months |
| cosign image key | ECDSA P-256 | signing-service HSM | release service role | 2 years; old public keys stay published |

Development and CI use SoftHSM2 tokens with throwaway keys generated per run. A dev keyring is
never accepted by production agents, because the TUF root and RAUC keyring differ.

## 3. Release flow

```text
tag (signed) ─▶ CI build A ─┐
                            ├─ digests equal? ─▶ release runner (protected env, 2 approvals)
tag (signed) ─▶ CI build B ─┘                       │ PKCS#11 → HSM
                                                    ├─ RAUC sign bundle, cosign sign images (+ SBOM, provenance)
                                                    ├─ TUF: add targets to delegation, sign targets
                                                    └─ append to signing log
publish artefacts + TUF metadata ─▶ Central release service (CEN-05): snapshot + timestamp, staged rollout
appliance: agent fetches TUF timestamp → snapshot → targets → artefact; checks hashes, compatible, version
           ─▶ RAUC install (verifies CMS against Root CA keyring + CRL) ─▶ health check ─▶ mark good / rollback
```

## 4. Key ceremony outline (detail in SEC-02)

1. Two or more witnesses and a recording. An air-gapped laptop booted from verified live media.
2. Initialise the HSMs, generate the TUF root keys (one per officer HSM) and the OS Root CA.
3. Sign root metadata v1, issue the Release CA, and export the public keys and certificates.
4. Write the ceremony log: hashes of every public artefact, signed by the witnesses.
5. Store HSMs and recovery shares in separate safes. Exercise recovery yearly.

## 5. Revocation and rotation

- **Compromised delegation or targets key:** sign a new targets or delegation key with the next
  higher role and bump versions. Agents reject the old key at once.
- **Compromised snapshot or timestamp key:** rotate through targets/root. The short expiry caps
  the exposure at one day.
- **Compromised Release CA or bundle cert:** publish a CRL from the Root CA. Every bundle carries
  the current CRL, and agents also fetch it as a TUF target.
- **Root key loss:** two of three keys remain, so the threshold still holds. Replace the lost key
  at the next ceremony.

## 6. Verification tests (QA-04 upgrade matrix)

Negative cases that must fail:

- tampered bundle;
- bundle signed by the dev CA;
- expired timestamp;
- replayed old snapshot;
- target hash mismatch;
- downgrade without force;
- wrong `compatible`;
- revoked bundle cert;
- feed signed with the rulesets key.

All of them run in CI against SoftHSM2-signed fixtures.

## 7. Open items

- HSM model and purchase (OPEN-QUESTIONS Q12).
- Who the three root officers are (OPEN-QUESTIONS Q13).
- Whether to publish container signatures to the public Rekor log as an additional signal.
