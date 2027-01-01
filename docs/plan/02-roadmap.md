# Roadmap: Phases, Milestones, Exit Criteria

Assumed team: 1 tech lead/architect, 2 data-plane engineers (C/VPP), 2 Go backend
engineers, 1 frontend engineer, 1 QA/performance engineer, 0.5 DevOps, 0.5 technical
writer (ramping to this by Phase 2). Durations are calendar estimates for that team;
adjust in docs/OPEN-QUESTIONS.md once staffing is confirmed. Each phase ends with a
demo build, a tagged release, updated docs, and a performance report.

## Where we are (2026-12-31)

**Releases:** 0.0.1 (2026-12-02) and 0.0.2 (2026-12-08) shipped; 0.0.2 runs at the customer's
site on VMware. 0.0.3 was released on 2026-12-31. 0.0.4, the next candidate, adds TLS
inspection. Every feature with its release is in `docs/guide/features.md`.

The data plane ran in the virtual lab before any lab hardware, so the order of the original
plan changed: Phases 1 to 3 are largely built and verified in the virtual lab, and most of
Phase 4's session engine is built too. What is left is mostly runs outside the code: lab and
device checks, cloud accounts, a penetration test, and the hardware-bound work.

- **Built and verified in the virtual lab:** everything in `features.md`. That includes:
  - the VPP data plane with Gencore's plugins (gfw, gdpi, gsteer, gcap);
  - the session firewall v2 on SFDP (shadow and enforcing), CGNAT, NAT64;
  - HA pairs with connection sync;
  - DPI, web categories, TLS inspection, the IDS/IPS and Zeek;
  - VPN (WireGuard, IPsec, OpenVPN), PPPoE client and server, multi-WAN;
  - GencoreOS with A/B updates and Secure Boot, cloud images;
  - Central with tenants.
- **Waiting for hardware (LAB-01):** benchmarks and performance targets, the NIC matrix. No
  reference hardware will be bought (OPEN-Q2, 2026-11-26), so these have no date; KVM-lab
  numbers are marked unverified.
- **Pulled forward from Phase 5+ on the owner's request:** TLS inspection (DPI-10) and
  multi-tenancy (CEN-09).

What is left, per milestone, is generated from the task list in
[12-remaining-work.md](12-remaining-work.md); the order of the remaining work is the delivery
plan, [11-delivery-plan.md](11-delivery-plan.md). The customer's architecture and packet-flow
expectations are mapped to tasks in [10-requirements-trace.md](10-requirements-trace.md). The
per-phase "Status" lines below are as of 2026-11-23, except Phase 4's; the task list is the
current record.

## Phase 0 — Foundations (weeks 1–6)

Goal: lab, toolchain, reproducible builds, baseline numbers.

- Lab: 2× reference appliances (e.g. 24-core Xeon/EPYC, 64 GB, Intel E810 2×25G or 2×100G) + 1 TRex generator + switch; virtual lab on KVM for CI.
- Monorepo, CI (GitHub Actions on GitHub-hosted runners; self-hosted only for lab performance runs), artifact store, signing infra plan.
- Build VPP 26.06 + DPDK from source with our packaging; boot on lab HW; baseline L3 forwarding and ACL benchmarks with TRex (CSIT-style).
- GencoreOS proof: mkosi Debian image boots VPP from read-only root; RAUC A/B flip works.
- Decide hardware profiles and CPU layout. ADRs 0001–0008 confirmed by product owner.
**Exit:** CI produces a bootable image; baseline perf report; architecture signed off.

Status:

- **Built:**
  - repository, CI (lint, tests, schemas, SBOM and CVE gate, weekly fuzzing) (INF-01..04);
  - KVM virtual lab definition (INF-03);
  - pinned VPP build container (DP-01) and CPU/NIC layout planner (DP-02);
  - TRex benchmark framework (PERF-01), test strategy (QA-01), agent skeleton (AGT-01);
  - ADRs 0001–0030.
- **Remaining:**
  - the first successful VPP build in CI;
  - lab hardware (LAB-01: none will be bought, OPEN-Q2) and TRex/PXE setup (LAB-02, LAB-03);
  - baseline benchmarks (DP-03);
  - GencoreOS image, boot tuning and RAUC A/B (OS-01..03);
  - product-owner sign-off of the ADRs.

## Phase 1 — MVP Routing Firewall (months 2–5) → "Gencore NGFW 0.1"

- gencore-agent: transactional config store, schema v1, govpp renderer for interfaces/VLAN/bond/IP/routes/VRF; FRR (BGP/OSPF) via linux-cp; Kea DHCP; Unbound DNS; chrony.
- gfw stage 1: zone/object/rule model compiled to acl permit+reflect + nat44-ed (+ nat64, PBR via abf, policers).
- VPN: WireGuard (VPP plugin), IPsec site-to-site (strongSwan + vpp-sswan).
- Telemetry: VPP stats → Prometheus; flowprobe IPFIX → agent (GoFlow2 lib) → local ClickHouse `flows`.
- Standalone React UI: setup wizard, interfaces, routing, zones/policies, NAT, VPN, DHCP/DNS, dashboards (interfaces, top talkers), logs, system (updates, backup/restore, support bundle).
- GencoreOS 0.1 installer ISO + qcow2; A/B signed updates; health checks.
- QA: firewall conformance suite v1 (stateful behaviour, NAT RFC 4787 tests), nightly perf on lab.
**Exit:** replaces a mid-range stateful firewall in a lab network for 2 weeks; 40 Gbps FW on Enterprise reference (target table in 04-performance-targets.md); demo to stakeholders.

Status:

- **Built:**
  - transactional config store and schema v1 (AGT-02, FW-01);
  - local REST API with TLS, sessions, API keys, TOTP MFA, RBAC, audit and live events (AGT-06);
  - backup/restore and support bundle (AGT-09, OS-08);
  - FRR, Kea, Unbound and strongSwan renderers with validation and reload (ENG-01..04, AGT-04);
  - telemetry pipeline (AGT-05), IPFIX design (TEL-02), embedded collector (TEL-03) and
    ClickHouse schema (TEL-04);
  - VPP stats exporter (TEL-01);
  - design system, setup wizard and system pages, dashboards, network and policy pages in
    progress (UI-01..05);
  - TUF-verifying updater with RAUC and GeoIP installers (AGT-08);
  - release signing plan (INF-05);
  - management-plane hardening, apart from the parts that need VPP (SEC-04).
- **Remaining:**
  - govpp renderer for interfaces, routes and VRFs (AGT-03);
  - firewall and NAT compilers (FW-02, FW-03), session view (FW-05) and conformance suite
    (FW-07, QA-03);
  - L2, L3 and VPN data path (DP-04..07);
  - chrony, LLDP and SNMP (ENG-06);
  - installer and hardware profiles (OS-04, OS-05), systemd hardening (OS-06), HCL (OS-07);
  - mark-good after reboot and rollback reporting (AGT-08, needs OS-03);
  - key ceremony (SEC-02);
  - Phase-1 performance validation (PERF-02), upgrade matrix (QA-04), docs site (DOC-01) and
    NOTICE generation (DOC-02);
  - the remaining UI forms (BGP/OSPF, VPN, application objects, schedules).

Customer requests embedded (2026-12-09, [11-delivery-plan.md](11-delivery-plan.md)): DP-18
multi-WAN (with DP-06), FW-13 MAC objects, DP-15/DP-19 IKEv2 remote access, SEC-08 hardening of
services facing network users.

## Phase 2 — NGFW Core (months 5–9) → "0.5"

- gdpi plugin (nDPI): app/category/SNI/JA4/risk; app-based rules & rate limits; DPI IEs in IPFIX.
- gsteer + Suricata: IDS copy and IPS inline via memif; rule management (ET Open, abuse.ch, custom), tuning, fail-open/closed; EVE → ClickHouse `ids_alerts`.
- Correlation engine v1: sessions table joining flows + DPI + alerts + NAT + DHCP/ARP identity; client analytics views; device fingerprinting.
- Gencore Central v1: enrollment, inventory, device groups, policy packages & templates, config versions/diff/push/rollback, IAM (RBAC, local users, OIDC), audit, fleet dashboards.
- UI: application dashboard, client/session explorer, IDS alerts views, policy editor with app/user objects.
**Exit:** NGFW feature set demonstrable end-to-end; 10 Gbps IPS on Enterprise reference; Central managing 10 lab devices.

Status:

- **Built:**
  - Central: service skeleton (CEN-01), enrolment and device CA (CEN-02), hash-chained audit,
    exports and SIEM forwarding (CEN-08);
  - Central IAM with local users, TOTP and OIDC (CEN-03);
  - configuration templates, packages, push, drift and rollback (CEN-04);
  - telemetry ingest gateway and Central-side correlation (CEN-06);
  - release service and staged rollouts (CEN-05);
  - correlation engine (TEL-06), client analytics (TEL-07) and identity from Kea leases
    (TEL-05);
  - EVE consumer (IDS-05) and explorers (UI-06);
  - Central UI (UI-08), including release and rollout pages;
  - Go fuzzing (SEC-03).
- **Remaining:**
  - nDPI packaging and the `gdpi` plugin (DPI-01..05, DPI-07);
  - Suricata packaging, `gsteer` steering, memif capture, bypass, rule management and IPS
    profiles (IDS-01..04, IDS-06..08);
  - threat feeds (ENG-05) and QoS (DP-08);
  - SAML and WebAuthn (CEN-03);
  - shared object libraries and secret distribution (CEN-04);
  - cluster schema and NATS (CEN-06);
  - application control pages (UI-07) and Playwright end-to-end tests (UI-10);
  - VPP plugin tests (QA-02);
  - PERF-03..05.

Customer requests embedded (2026-12-09): DP-16 Queues, DPI-09 URL categories, TEL-14 web
activity, AGT-13 network user directory, DP-17 PPPoE server, DP-21 ISP management.

## Phase 3 — Intelligence, Forensics, HA (months 9–13) → "0.9 beta"

- gcap + capd: policy and alert-triggered capture, pcap index, UI search/download, retention.
- Third-party flow ingestion (NetFlow/IPFIX/sFlow) in Central; GeoIP/ASN enrichment (DB-IP Lite / IPinfo Lite); anomaly baselines (statistical) and alerting.
- Optional Zeek protocol logs.
- HA pairs: VRRP, config sync, monitored failover.
- Reporting (scheduled PDF/CSV), alerting channels, SIEM export (syslog/CEF/JSON), backups.
- Hardening pass 1: systemd sandboxing, management-plane ACLs, secrets handling, SBOM + CVE pipeline.
- Beta program with 3 design partners.
**Exit:** beta deployed at partners; forensics workflow validated; HA failover < 3 s (connection-less).

Status:

- **Built:**
  - GeoIP and ASN enrichment (TEL-08);
  - syslog, CEF and JSON SIEM export (TEL-11);
  - Central alerting with webhook, email and syslog channels (CEN-07; scheduled reports still
    open);
  - fleet simulator and first scale measurements (CEN-10).
- **Remaining:**
  - packet capture: `gcap`, `capd`, index and UI (CAP-01..04);
  - third-party flow ingestion (TEL-09) and anomaly baselines (TEL-10);
  - Zeek (IDS-10) and custom application signatures (DPI-06);
  - HA pairs (AGT-10, DP-09);
  - reports UI (UI-09);
  - secrets at rest (SEC-05), disclosure process (SEC-07) and chaos tests (QA-05);
  - cloud images (OS-09) and datasheet (DOC-03);
  - the design-partner beta.

Customer requests embedded (2026-12-09): TEL-15 reports and retention, FW-14 ARP/loop alerts,
FW-15 access control and captive portal (moved here from Phase 5+), DP-20 OpenVPN server.

## Phase 4 — Gencore Session Engine, Performance, GA (months 13–18) → "1.0 GA"

- gfw stage 2 on SFDP: unified session table, ALGs, session limits/DoS, per-session logging, HA session sync; conformance suite parity; cut-over.
- Performance tuning to GA targets; optional QAT crypto; Suricata zero-copy capture module (VPP snort shm protocol) if memif falls short.
- External penetration test; fix cycle. Secure Boot + TPM-sealed `/data` option.
- Documentation set, HCL, release/support processes, licensing/entitlement system, pricing packaging.
**Exit:** GA criteria in 00-vision-and-scope.md met.

Status (2026-12-31): the session engine is built: FW-09, FW-10 and AGT-11 done, FW-08 and
FW-11 built with lab runs left; OS-10 and DOC-04 built, DOC-05 done. IDS-09, CAP-05 and
PERF-06 wait for hardware, SEC-06 for a third party.

## Phase 5+ — Differentiators (post-GA)

TLS inspection (forward proxy, DPI-10; done early, release 0.0.4), IPDR portal for ISPs, with other vendors' routers (IPDR-01 to IPDR-12, ADR-0183; planned for release 0.0.5), AV/file control (ClamAV as separate process), URL categorization engine beyond DPI-09, SD-WAN steering, identity agents, ML encrypted-traffic analytics, DPU/SmartNIC offload, Terraform provider, MSSP multi-tenancy (CEN-09; done early, release 0.0.3), certifications (ICSA Labs firewall, Common Criteria NDcPP readiness).

## Milestone summary

| Milestone | Target month | Headline |
|---|---|---|
| M0 Foundations | 1.5 | CI image boots, baseline perf |
| M1 0.1 MVP firewall | 5 | zone FW/NAT/VPN/routing + standalone UI |
| M2 0.5 NGFW core | 9 | DPI, IDS/IPS, correlation, Central v1 |
| M3 0.9 beta | 13 | forensics, flow intel, HA, hardening, partners |
| M4 1.0 GA | 18 | SFDP engine, perf targets, pentest, docs |

| Milestone | State on 2026-12-31 (tasks left, from 12-remaining-work.md) |
|---|---|
| M0 | Software side done; the lab hardware tasks wait for LAB-01 (2 left) |
| M1 | Software complete except device and lab runs; key ceremony deferred by the owner (10 left) |
| M2 | Built; lab, device and hardware measurements left (13 left) |
| M3 | Built; device runs, cloud accounts and Zeek throughput left (8 left) |
| M4 | Session engine built; hardware performance, penetration test, production keys left (8 left) |
