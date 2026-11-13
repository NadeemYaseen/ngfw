# Threat Model: Update and Supply-Chain Path — SEC-01

Status: v1, 2026-11-13. Scope: source → CI → artefacts (GencoreOS bundles, agent/web, VPP packages,
rulesets, feeds, GeoIP) → distribution (Central or URL) → RAUC install on appliance → boot.

## Data-flow diagram

```text
 developers ──signed commits──► [TB1] git (protected main) ──► [TB2] CI runners (build, test, SBOM)
                                                                   │ reproducible artefacts
                                                     [TB3] signing service (HSM keys: image, bundle, rules, containers)
                                                                   │
 upstreams (Debian, VPP, nDPI, Suricata, ET Open, abuse.ch, DB-IP) ─► [TB4] mirrored + pinned + hashed
                                                                   │
                                        [TB5] release service (Central) / HTTPS URL ── staged rollout
                                                                   │
                                     appliance: agent updater ─► [TB6] RAUC verify (keyring) ─► install slot B
                                                                   │
                                     [TB7] bootloader (Secure Boot optional) ─► verity root ─► health check ─► mark good / rollback
```

## Assets

- Signing keys (bundle, kernel/UKI, container, ruleset).
- Integrity of every artefact installed on customer appliances.
- Availability of the update channel; ability to roll back.

## Attacker profiles

- D1 external attacker targeting distribution (MITM, DNS, compromised mirror).
- D2 compromised developer account or CI runner.
- D3 malicious upstream release or typosquatted dependency.
- D4 attacker with network access to an appliance's management plane.
- D5 attacker with physical/console access to an appliance (bootloader, disk).

## STRIDE by boundary

| Boundary | Threat | Category | Mitigations (task) | Residual |
|---|---|---|---|---|
| TB1 source | Unsigned or forged commits; force-push history rewrite | Tampering, Repudiation | mandatory signed commits, protected branches with reviews, CODEOWNERS for release-critical paths (INF-01) | low |
| TB2 CI | Compromised runner injects code into artefacts; secrets exfiltration | Tampering, Info disclosure | ephemeral runners, no long-lived signing keys on runners (signing done by separate service), reproducible builds verified by a second independent build, SBOM diff against previous release (INF-02, INF-04, SEC-02) | medium (industry-wide) |
| TB3 signing | Key theft or misuse | Spoofing | HSM-held keys, role separation (release manager ≠ developer), key ceremony and rotation policy, offline root with online intermediate for bundles, transparency log of signatures (SEC-02) | low |
| TB4 upstreams | Malicious upstream release (Debian package, nDPI tag, ET rule with harmful action), dependency confusion | Tampering | pinned versions by hash (`dataplane/VERSIONS`, go.sum, pnpm-lock), mirrored sources, review of upstream diffs for security-relevant components, ruleset sanity checks (no `drop` on broad signatures without review), feed parsers treat content as data only (DP-10, IDS-06/07, ENG-05) | medium |
| TB5 distribution | MITM or replay serves old vulnerable bundle (rollback attack), or wrong-tier bundle | Tampering | bundle signature verified offline by RAUC independent of TLS; manifest carries version + `compatible` string; agent refuses versions lower than current unless admin forces with re-auth; staged rollouts with health gates (OS-03, AGT-08, CEN-05) | low |
| TB6 RAUC install | Corrupt bundle bricks device; partial writes | DoS | A/B slots, verity-protected images, install to inactive slot only, power-fail safe (RAUC), automatic fallback bootcount (OS-03) | low |
| TB7 boot | Bootloader tampering, kernel replacement, verity bypass by editing cmdline | Tampering, EoP | UEFI Secure Boot with shim + signed UKI (OS-10), locked bootloader menu, verity root hash in signed UKI cmdline, TPM measured boot with `/data` key sealed to PCRs (SEC-05) | medium until OS-10 lands (Phase 4) |
| TB7 health check | Attacker-induced health failure forces repeated rollback to a vulnerable version | DoS | health check considers only local service state, not external reachability; rollback limited to N attempts then stays on new slot with alarm (OS-03) | low |
| Rulesets/feeds | Poisoned ET Open/abuse.ch content causing mass false positives/drops | Tampering, DoS | staged ruleset rollout, drop conversion only for curated categories, canary devices, one-click revert (IDS-06, CEN-05) | low |
| GeoIP/data | Tampered DB causes wrong geo-rules | Tampering | hash-pinned downloads, signed re-distribution by Gencore (TEL-08) | low |
| Vulnerability response | Slow patching of CVEs in VPP/Suricata/nDPI/Debian | — | grype on SBOM daily, SLA critical 7 d / high 30 d, hotfix channel (SEC-07) | low |
| Licensing/compliance | Shipping a component whose license forbids it (legal, not security) | — | dependency register gate `tools/check-deps-registered.sh`, NOTICE generation (DOC-02) | low |

## Open risks

1. Secure Boot and measured boot are Phase 4; until then an attacker with console access can modify boot parameters on non-locked hardware.
2. Reproducible builds for VPP with DPDK are not yet demonstrated; required before GA (DP-01 follow-up).
3. ET Open rule provenance cannot be cryptographically verified from upstream; Gencore re-signs after review.

## Verification

- Upgrade matrix (QA-04) includes negative cases: tampered bundle, downgraded version, wrong `compatible`, power loss mid-install.
- Annual key ceremony audit; signature transparency log reviewed quarterly.
- Pen test includes supply-chain tabletop exercise.
