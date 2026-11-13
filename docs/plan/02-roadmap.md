# Roadmap: Phases, Milestones, Exit Criteria

Assumed team: 1 tech lead/architect, 2 data-plane engineers (C/VPP), 2 Go backend
engineers, 1 frontend engineer, 1 QA/performance engineer, 0.5 DevOps, 0.5 technical
writer (ramping to this by Phase 2). Durations are calendar estimates for that team;
adjust in docs/OPEN-QUESTIONS.md once staffing is confirmed. Each phase ends with a
demo build, a tagged release, updated docs, and a performance report.

## Phase 0 — Foundations (weeks 1–6)

Goal: lab, toolchain, reproducible builds, baseline numbers.

- Lab: 2× reference appliances (e.g. 24-core Xeon/EPYC, 64 GB, Intel E810 2×25G or 2×100G) + 1 TRex generator + switch; virtual lab on KVM for CI.
- Monorepo, CI (GitLab CI or GitHub Actions self-hosted runners), artifact store, signing infra plan.
- Build VPP 26.06 + DPDK from source with our packaging; boot on lab HW; baseline L3 forwarding and ACL benchmarks with TRex (CSIT-style).
- GencoreOS proof: mkosi Debian image boots VPP from read-only root; RAUC A/B flip works.
- Decide hardware profiles and CPU layout. ADRs 0001–0008 confirmed by product owner.
**Exit:** CI produces a bootable image; baseline perf report; architecture signed off.

## Phase 1 — MVP Routing Firewall (months 2–5) → "Gencore NGFW 0.1"

- gencore-agent: transactional config store, schema v1, govpp renderer for interfaces/VLAN/bond/IP/routes/VRF; FRR (BGP/OSPF) via linux-cp; Kea DHCP; Unbound DNS; chrony.
- gfw stage 1: zone/object/rule model compiled to acl permit+reflect + nat44-ed (+ nat64, PBR via abf, policers).
- VPN: WireGuard (VPP plugin), IPsec site-to-site (strongSwan + vpp-sswan).
- Telemetry: VPP stats → Prometheus; flowprobe IPFIX → agent (GoFlow2 lib) → local ClickHouse `flows`.
- Standalone React UI: setup wizard, interfaces, routing, zones/policies, NAT, VPN, DHCP/DNS, dashboards (interfaces, top talkers), logs, system (updates, backup/restore, support bundle).
- GencoreOS 0.1 installer ISO + qcow2; A/B signed updates; health checks.
- QA: firewall conformance suite v1 (stateful behaviour, NAT RFC 4787 tests), nightly perf on lab.
**Exit:** replaces a mid-range stateful firewall in a lab network for 2 weeks; 40 Gbps FW on Enterprise reference (target table in 04-performance-targets.md); demo to stakeholders.

## Phase 2 — NGFW Core (months 5–9) → "0.5"

- gdpi plugin (nDPI): app/category/SNI/JA4/risk; app-based rules & rate limits; DPI IEs in IPFIX.
- gsteer + Suricata: IDS copy and IPS inline via memif; rule management (ET Open, abuse.ch, custom), tuning, fail-open/closed; EVE → ClickHouse `ids_alerts`.
- Correlation engine v1: sessions table joining flows + DPI + alerts + NAT + DHCP/ARP identity; client analytics views; device fingerprinting.
- Gencore Central v1: enrollment, inventory, device groups, policy packages & templates, config versions/diff/push/rollback, IAM (RBAC, local users, OIDC), audit, fleet dashboards.
- UI: application dashboard, client/session explorer, IDS alerts views, policy editor with app/user objects.
**Exit:** NGFW feature set demonstrable end-to-end; 10 Gbps IPS on Enterprise reference; Central managing 10 lab devices.

## Phase 3 — Intelligence, Forensics, HA (months 9–13) → "0.9 beta"

- gcap + capd: policy and alert-triggered capture, pcap index, UI search/download, retention.
- Third-party flow ingestion (NetFlow/IPFIX/sFlow) in Central; GeoIP/ASN enrichment (DB-IP Lite / IPinfo Lite); anomaly baselines (statistical) and alerting.
- Optional Zeek protocol logs.
- HA pairs: VRRP, config sync, monitored failover.
- Reporting (scheduled PDF/CSV), alerting channels, SIEM export (syslog/CEF/JSON), backups.
- Hardening pass 1: systemd sandboxing, management-plane ACLs, secrets handling, SBOM + CVE pipeline.
- Beta program with 3 design partners.
**Exit:** beta deployed at partners; forensics workflow validated; HA failover < 3 s (connection-less).

## Phase 4 — Gencore Session Engine, Performance, GA (months 13–18) → "1.0 GA"

- gfw stage 2 on SFDP: unified session table, ALGs, session limits/DoS, per-session logging, HA session sync; conformance suite parity; cut-over.
- Performance tuning to GA targets; optional QAT crypto; Suricata zero-copy capture module (VPP snort shm protocol) if memif falls short.
- External penetration test; fix cycle. Secure Boot + TPM-sealed `/data` option.
- Documentation set, HCL, release/support processes, licensing/entitlement system, pricing packaging.
**Exit:** GA criteria in 00-vision-and-scope.md met.

## Phase 5+ — Differentiators (post-GA)

TLS inspection (forward proxy), AV/file control (ClamAV as separate process), URL categorization engine, SD-WAN steering, identity agents/captive portal, ML encrypted-traffic analytics, DPU/SmartNIC offload, Terraform provider, MSSP multi-tenancy, certifications (ICSA Labs firewall, Common Criteria NDcPP readiness).

## Milestone summary

| Milestone | Target month | Headline |
|---|---|---|
| M0 Foundations | 1.5 | CI image boots, baseline perf |
| M1 0.1 MVP firewall | 5 | zone FW/NAT/VPN/routing + standalone UI |
| M2 0.5 NGFW core | 9 | DPI, IDS/IPS, correlation, Central v1 |
| M3 0.9 beta | 13 | forensics, flow intel, HA, hardening, partners |
| M4 1.0 GA | 18 | SFDP engine, perf targets, pentest, docs |
