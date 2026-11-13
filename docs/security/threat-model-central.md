# Threat Model: Gencore Central — SEC-01

Status: v1, 2026-11-13. Scope: Central services (API gateway, IAM, inventory/enrollment CA,
policy/config, release distribution, telemetry ingest, analytics, alerting/reporting, audit),
PostgreSQL, ClickHouse, NATS, the React UI, and the fleet of agents it controls.

## Data-flow diagram

```text
 users (admins, operators, auditors) ──HTTPS──► [TB1] UI / API gateway (authn, authz, rate limit)
 SSO IdP (OIDC/SAML) ◄──federation──┘                │
 appliances (1..1000+) ──mTLS gRPC / NATS──► [TB2] enrollment + telemetry ingest + config push
 third-party routers ──UDP NetFlow/IPFIX/sFlow──► [TB3] flow ingest (GoFlow2)
 SIEM / email / webhooks ◄── [TB4] alerting & export
                     ┌────────────────────────────────────────────────────────────┐
                     │ PostgreSQL: tenants, users, roles, devices, configs, audit  │
                     │ ClickHouse: flows, sessions, alerts, events (multi-device)  │
                     │ Object store/FS: GencoreOS bundles, rulesets, reports       │
                     │ Internal CA: device certificates; signing service (HSM)     │
                     └────────────────────────────────────────────────────────────┘
```

## Assets

- Fleet control: a compromised Central can reconfigure every firewall (highest-value asset).
- Device CA private key, release signing keys (HSM), IdP client secrets.
- Customer configurations and telemetry across tenants (MSSP mode, Phase 5).
- Audit log integrity (compliance evidence).

## Attacker profiles

- C1 Internet attacker (if Central is exposed) or lateral-movement attacker on the management network.
- C2 authenticated tenant user attempting cross-tenant access or privilege escalation.
- C3 compromised appliance (holds a valid device certificate).
- C4 compromised CI/CD or release engineer (supply chain).
- C5 malicious insider with database access.

## STRIDE by boundary

| Boundary | Threat | Category | Mitigations (task) | Residual |
|---|---|---|---|---|
| TB1 authn | Password attacks, session theft, IdP misconfiguration (unsigned assertions), MFA bypass | Spoofing | Argon2id, MFA (TOTP/WebAuthn) mandatory for admin roles, OIDC/SAML with signature + audience validation and replay cache, short-lived sessions with refresh rotation, device-bound cookies, API keys scoped and expiring (CEN-03) | low |
| TB1 authz | IDOR across devices/groups/tenants; role explosion | EoP, Info disclosure | RBAC scoped by device group and tenant enforced in a single middleware with object-level checks; deny-by-default; authz matrix tests per endpoint (CEN-03, CEN-09) | low |
| TB1 input | Injection into policy compiler (template variables), stored XSS in object names shown on devices/UI, CSV/PDF report injection | Tampering | schema validation, template engine with no code execution (text/template with strict funcs), output encoding in React, CSP; report generators escape cells (CEN-04, CEN-07) | low |
| TB1 DoS | Expensive analytics queries, report storms | DoS | query quotas per role, ClickHouse `max_execution_time`/`max_rows_to_read`, async report jobs with limits | low |
| TB2 device identity | Compromised appliance uses its cert to read other devices' data or push to others | Spoofing, EoP | device cert authorises only its own device id (SAN = device uuid); server-side mapping checked on every stream; revocation list + short cert lifetimes (90 d) with auto-renewal (CEN-02) | low |
| TB2 enrollment | Token leakage, mass auto-approval | Spoofing | single-use tokens, optional manual approval, serial/TPM binding, alerts on enrollment anomalies (CEN-02) | medium without TPM |
| TB2 telemetry ingest | Malicious agent floods or poisons ClickHouse; schema abuse | DoS, Tampering | per-device rate limits and quotas, bounded decoders, device_id taken from cert not payload (CEN-06) | low |
| TB3 third-party flows | Spoofed UDP exporters inject fake flows | Spoofing | allow-list of exporter IPs per site, bind to management interfaces, sampling sanity checks (TEL-09) | medium (UDP) |
| Config push | Mass misconfiguration (blast radius) by mistake or compromise | Tampering, DoS | staged rollouts (canary %, device groups), preview/diff, mandatory validation on device before apply, automatic rollback on health failure, four-eyes approval option for fleet-wide changes (CEN-04, CEN-05) | low |
| Release service | Malicious bundle/ruleset distribution | Tampering | signing in HSM-backed service separate from Central app; agents verify RAUC signature offline (OS-03); ruleset signatures; SBOM per release (SEC-02, INF-05) | low |
| PostgreSQL / ClickHouse | Direct DB access bypasses app controls; backups leak | Info disclosure | DB on private network, per-service least-privilege roles, TLS, encrypted backups with separate keys, row-level tenant filters in Central (CEN-09) | medium until Phase 5 hardening |
| Audit | Admin disables or edits audit trail | Repudiation | append-only table with hash chain, periodic anchoring (hash published to SIEM/external store), audit writes outside admin's control (CEN-08) | low |
| Secrets | IdP client secrets, SMTP creds, webhook tokens in DB | Info disclosure | envelope encryption with KMS/HSM-held master key; secret references not values in configs | low |
| Supply chain | Compromised dependency or CI runner publishes a release | Tampering | reproducible builds, signed commits, protected branches, release approvals, cosign-signed containers, SBOM scanning (INF-04, SEC-02) | medium (industry-wide) |
| Availability | Single-VM Central outage leaves fleet unmanaged | DoS | appliances operate autonomously with last config; Central HA via Kubernetes/Helm and DB replication (CEN-01) | low |

## Open risks

1. Multi-tenancy (MSSP) is Phase 5; until then Central must be deployed per customer, and docs must say so.
2. UDP-based third-party flow ingest cannot be authenticated; treat it as low-trust analytics data.
3. Hosted SaaS Central (OPEN-QUESTIONS Q8) would add cloud tenancy and data-residency threats not covered here.

## Verification

- Authz matrix, DAST, dependency scanning in CI; pen test before GA (SEC-06) with scenarios C2 and C3.
- Game-day exercise: revoke a device cert and a release key; verify fleet behaviour.
