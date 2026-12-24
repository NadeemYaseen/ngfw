# Secure Development, Hardening and Compliance Path

## Secure development lifecycle

- Threat model per component (STRIDE) before implementation; stored in `docs/security/`.
- Code review mandatory; static analysis (gosec, staticcheck, clang-tidy, CodeQL); fuzzing for every packet parser we write (libFuzzer/AFL++ on gfw/gdpi/gcap nodes; VPP's own test harness `make test`). Go decoders of untrusted input (telemetry, uploaded files, device-sent data) carry native Go fuzz targets; `tools/fuzz.sh` discovers and runs all of them and the weekly `fuzz` workflow runs each for 5 minutes. Crashing inputs are committed under `testdata/fuzz/` with the fix. The plugins' parsers live in headers without VPP types that libFuzzer targets in `dataplane/fuzz` build too, with the pinned nDPI as gdpi drives it (ADR-0095); the same weekly workflow runs them for 15 minutes each.
- Dependency scanning (grype) + SBOM (syft, CycloneDX) per image; CVE SLA: critical 7 days, high 30 days, medium 90 days (ADR-0119). Daily CVE monitoring of the Go modules (govulncheck), the web lockfile (pnpm audit) and the pinned engines (`tools/cvewatch`, NVD) in the `security` workflow; triage, rating and fix SLAs in `docs/security/vulnerability-management.md`.
- Reproducible builds; signed commits; protected release branches; release signing with HSM-held keys; key ceremony documented.
- Coordinated disclosure policy (`SECURITY.md`: 90-day default, safe harbour; the contact address is a placeholder until the owner fills it in); CVE numbering via a CNA partner later.

## Appliance hardening

- Read-only, dm-verity root; A/B signed updates; optional Secure Boot + TPM2 measured boot; encrypted `/data`.
- Secrets encrypted at rest under a key-encryption key sealed to the TPM 2.0 where present (a root-only key file otherwise), reported in the API and UI; packet captures optionally encrypted at rest with a key the capture writer cannot decrypt with (SEC-05, ADR-0124).
- No default passwords; first-boot enforced admin credential; MFA for admins; API keys scoped and expiring.
- Management plane exposure only on configured zones; rate limits and lockout; TLS 1.3 only; HSTS; CSP.
- systemd sandboxing (ProtectSystem, NoNewPrivileges, seccomp), separate users for agent/suricata/capd/clickhouse; no SSH by default (opt-in with keys only).
- Audit log for every config change and login; tamper-evident (hash chain), exportable.
- Secure defaults for firewall: implicit deny, anti-spoofing (uRPF), bogon filtering, SYN-flood protection.

## Compliance and certification path (post-GA, informs design now)

- ICSA Labs Firewall / IPS certification readiness.
- Common Criteria NDcPP v3 alignment: audit, cryptographic self-tests, trusted update, admin session management, TLS/IPsec requirements → design logging and crypto module boundaries accordingly (use OpenSSL 3 FIPS provider option).
- GDPR-friendly data handling: retention controls, pseudonymization option for client identities.
- Export-control review for cryptography.
