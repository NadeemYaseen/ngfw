# Threat Model: gencore-agent and Appliance Management Plane — SEC-01

Status: v1, 2026-11-13. Scope: gencore-agent (config store, renderers, telemetry, local API/UI,
Central link, updater client), secrets on disk, local ClickHouse, support bundles.

## Data-flow diagram

```text
 admin browser / API client ──HTTPS (mgmt zone only)──► [TB1] agent REST/gRPC/WebSocket
 Gencore Central ─────────────mTLS gRPC stream──────────► [TB2] agent central link
                                                            │
                              ┌─────────────────────────────┴───────────────────────┐
                              │ config store (/data/gencore/config, versions)        │
                              │ secrets (/data/gencore/secrets: device key, PSKs)    │
                              │ renderers ─► [TB3] VPP API, FRR vtysh, Suricata,     │
                              │              strongSwan swanctl, Kea, Unbound, systemd│
                              │ telemetry ◄─ [TB4] IPFIX tap, EVE socket, stats shm  │
                              │ writer ─► [TB5] ClickHouse (local 127.0.0.1 / remote)│
                              │ updater ─► RAUC (D-Bus)  ◄ bundles from Central/URL  │
                              └─────────────────────────────────────────────────────┘
```

## Assets

- Device identity (mTLS key), enrollment token, VPN PSKs/private keys, admin credentials, API keys.
- Running configuration and its history (contains topology, addresses, policies).
- Telemetry and captures (PII), audit log integrity.
- Ability to render configuration into VPP and engines (equivalent to root on the network path).

## Attacker profiles

- B1 network attacker reaching the management address (misconfigured zone, lateral movement).
- B2 authenticated low-privilege operator (read-only or zone-scoped role) attempting escalation.
- B3 rogue or compromised Central.
- B4 compromised co-process on the appliance (Suricata, ClickHouse).
- B5 attacker with physical access to the disk.

## STRIDE by boundary

| Boundary | Threat | Category | Mitigations (task) | Residual |
|---|---|---|---|---|
| TB1 management API | Brute force / credential stuffing; session fixation; CSRF; weak TLS | Spoofing, EoP | local accounts with Argon2id, lockout + rate limit, mandatory MFA for admins (AGT-06, SEC-04); TLS 1.3 only, HSTS, SameSite cookies + CSRF tokens for the UI, bearer tokens for API; management exposure limited to configured zones by VPP punt policy + nftables in netns (SEC-04) | low |
| TB1 API input | Config injection: crafted JSON reaching renderers → shell/vtysh/CLI injection, path traversal in file names, SSRF via FQDN objects or feed URLs | Tampering, EoP | schema validation first (`pkg/policy` Validate), renderers use typed APIs (govpp binary API, swanctl/vici, Kea REST) not string CLI where possible; where CLI is unavoidable (vtysh) use strict whitelist tokenisation and golden tests; FQDN/URL inputs restricted to hostname grammar; outbound fetches via allow-listed schemes with DNS pinning (AGT-03/04, SEC-03 fuzzing of loaders) | medium for vtysh path |
| TB1 authorization | Role bypass (IDOR on object ids, missing checks on WebSocket streams) | EoP | central authz middleware; every endpoint declares required permission; authz matrix tests in CI (QA test-strategy §6) | low |
| TB1 DoS | Expensive queries (ClickHouse) or large uploads exhaust the agent | DoS | per-token rate limits, query timeouts and row limits, upload size caps, separate goroutine pools; management plane cores isolated from VPP (hwprofile) | low |
| TB2 Central link | Rogue Central pushes malicious config/bundles; MITM; replay of old config | Spoofing, Tampering | mTLS with pinned Gencore CA + per-device cert; config pushes signed and versioned with monotonic counters; bundles verified by RAUC signature independent of transport (OS-03); operator can set "local override" to refuse remote changes (AGT-07) | low |
| TB2 enrollment | Token theft → device impersonation; re-enrollment hijack | Spoofing | single-use, short-lived tokens bound to device serial/TPM EK when available; approval step in Central; re-enrollment requires admin action (CEN-02) | medium without TPM |
| Secrets at rest | Disk theft reveals keys/PSKs | Info disclosure | `/data` LUKS with TPM2-sealed key where available, else passphrase at boot or accept risk (documented) (SEC-05, OS-10); secrets file 0600 owned by agent; never in config exports unless explicitly requested with re-auth; support bundles redact (OS-08) | medium on non-TPM hardware |
| Config store | Tampering with on-disk versions; rollback to insecure config | Tampering | versions hashed and chained; commit signatures by actor; integrity check at boot; audit log append-only mirrored to ClickHouse/Central (AGT-02, CEN-08) | low |
| TB3 renderers | Partial apply leaves inconsistent state (fail-open) | Tampering/DoS | two-phase commit with validation (dry-run) per engine, automatic rollback on failure, startup applies last known good (AGT-02) | low |
| TB4 telemetry inputs | Malicious EVE/IPFIX records crash decoders or inject into ClickHouse (SQL injection) | Tampering, DoS | bounded decoders, fuzzed (SEC-03); parameterised inserts via native protocol; schema types enforce lengths | low |
| TB6 services on the data networks (RADIUS accounting in the agent; Unbound, Kea, FRR in the `dataplane` namespace) | Any host on a data network, or the Internet on a WAN, reaches a service it should not (e.g. BGP from anywhere); forged or flooding RADIUS accounting assigns users to addresses or exhausts memory | Spoofing, EoP, DoS | default-deny nftables in the namespace built from each engine's declared exposure, peers by address where fixed (ADR-0068); RADIUS: configured clients only, shared-secret authenticator checked in constant time before parsing, login table capped, names stripped of control characters, parser fuzzed; engines under their own users (SEC-08 checklist) | low; a RADIUS client holding the secret can still assign any user to any address (inherent to RADIUS accounting) |
| TB7 PPPoE subscribers (DP-17, DP-21: discovery and sessions in rp-pppoe `pppoe-server` and `pppd`, their logins to the agent's RADIUS on loopback, the notice page's DNS and HTTP) | A subscriber floods discovery or sessions; guesses passwords; spoofs another subscriber's session; escapes notice mode; crafted DNS or HTTP crashes the agent | Spoofing, DoS, EoP | discovery only on the served interfaces (patch 0009); `max_sessions`; CHAP or MS-CHAPv2 by default, refusals logged; the agent's RADIUS listens on 127.0.0.1 in the namespace with a per-install secret and checks authenticators in constant time; sessions bound to the anchor's ACLs and zone, notice sessions to an ACL that reaches only the notice address; DNS responder stateless and fuzzed; HTTP server with timeouts, 8 KB headers and 64 connections | medium: no per-MAC discovery rate limit (rp-pppoe), password guessing limited only by PPP's own pace |
| TB5 ClickHouse | Local ClickHouse reachable from network; default user | EoP, Info disclosure | bind 127.0.0.1 only, random password generated at first boot, remote mode uses mTLS to Central (TEL-06) | low |
| Logging | Secrets or PII in logs | Info disclosure | structured logging with redaction hooks; log level policy; no request bodies at info | low |
| Supply chain of agent binary | Trojaned dependency | Tampering | SBOM + grype (INF-04), pinned modules with checksums, reproducible build, signed releases (SEC-02) | low |
| Insider admin | Abuses legitimate access (disables logging, exfiltrates captures) | Repudiation, Info disclosure | append-only audit with hash chain exported to Central/SIEM in near real time; four-eyes option for destructive actions; capture download logged with reason field (CEN-08, CAP-03) | medium (inherent) |

## Open risks

1. FRR configuration via vtysh text is the weakest input boundary until FRR northbound/gRPC is adopted; tracked under ENG-01.
2. Enrollment without TPM relies on operational secrecy of tokens.
3. Standalone appliances without Central lose off-box audit; recommend syslog export in the setup wizard.

## Verification

- Authz matrix and DAST (ZAP) in CI; fuzzing of all decoders and loaders.
- Pen test scenarios: low-privilege operator → admin; rogue Central; disk image analysis.
