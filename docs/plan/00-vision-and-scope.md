# Gencore NGFW — Vision and Scope

## Positioning

**GENCORE NGFW — Integrated Network Security Appliance & Management Platform.**
A software-defined NGFW that runs on commodity x86 hardware (and as a virtual appliance)
delivering 10–100 Gbps-class stateful firewalling with application awareness, IDS/IPS,
network intelligence and forensics, centrally managed as a fleet. Target buyers: ISPs and
MSSPs, enterprises and campuses, data centers, government/defense networks that require
full ownership of the stack (no third-party cloud dependency, no per-feature licenses).

## Product tiers (same software, different hardware profiles and entitlements)

| Tier | Form factor | Throughput class | Local analytics |
|---|---|---|---|
| **Edge** | 4–8 core, 16 GB, 2×10G | 5–10 Gbps FW, 1–2 Gbps IPS | streamed to Central, 24h local buffer |
| **Enterprise** | 16–32 core, 64 GB, 4×25G | 40 Gbps FW, 10 Gbps IPS | local ClickHouse, 30 days |
| **Datacenter** | 32–64 core, 128–256 GB, 2–4×100G | 100+ Gbps FW, 20–40 Gbps IPS | local ClickHouse, NVMe pcap |
| **Virtual** | KVM/VMware/AWS/Azure | NIC-bound | configurable |
| **Central** | VM/cluster | manages up to 1,000+ appliances | PostgreSQL + ClickHouse cluster |

## Functional scope (v1.0 GA)

1. **Networking**: L2 (bridge, VLAN, LACP), L3 IPv4/IPv6, VRF, static routes, BGP/OSPF/BFD (FRR), ECMP, PBR, DHCP server/relay, DNS resolver with filtering, NTP, VRRP HA.
2. **Firewall**: zone-based stateful policy; address/service/app/user/schedule objects; NAT44 (SNAT pools, DNAT/port-forward, 1:1), NAT64; DoS/session limits; logging per rule; QoS policers/shapers; geo-IP rules.
3. **VPN**: IPsec site-to-site and remote access (IKEv2 via strongSwan, ESP in VPP, QAT optional), WireGuard; route-based tunnels.
4. **DPI / App control**: nDPI-based app and category identification, SNI/JA4, risk flags; app-aware rules and rate limits.
5. **IDS/IPS**: Suricata inline/passive per zone pair; managed rulesets (ET Open, abuse.ch, Gencore); tuning, suppression, thresholds; fail-open/closed.
6. **Traffic intelligence**: IPFIX from VPP + DPI metadata; ingestion of third-party NetFlow/IPFIX/sFlow (GoFlow2); top talkers/apps/countries/ASNs; anomaly baselines.
7. **Session correlation & client analytics**: unify flow records, DPI metadata, IDS alerts, NAT translations, DHCP/ARP/identity into per-session records; per-client/user timelines; device fingerprinting (DHCP/UA/JA4).
8. **Forensics**: policy-driven packet capture, alert-triggered capture, session search and pcap download, retention.
9. **Management**: standalone web UI + REST API per appliance; Gencore Central for fleet: enrollment, device groups, policy templates, config versioning/diff/rollback, RBAC, SSO/MFA, audit, firmware and ruleset distribution, dashboards, alerting, reports, SIEM export (syslog/CEF/JSON), backups.
10. **Platform**: GencoreOS signed A/B updates, health monitoring, support bundles, HA pairs, hardware compatibility list.

## Post-1.0 roadmap (see 02-roadmap.md Phase 5+)

TLS inspection (forward proxy with policy exceptions; built early on the owner's request, DPI-10, release 0.0.4), file/AV scanning (ClamAV is GPL → separate process), URL categorization engine, SD-WAN path steering, identity agents (AD event log, RADIUS accounting, captive portal), encrypted traffic analytics with ML, SmartNIC/DPU offload, Terraform provider, multi-tenant MSSP mode.

## Non-goals (v1)

Endpoint agents; email security; WAF; cloud SaaS CASB; proprietary ASIC hardware.

## Success criteria for v1.0 GA

- Meets performance targets in 04-performance-targets.md on reference hardware, measured by CI.
- 3+ design-partner deployments running 90 days with no data-plane crash.
- Security review (external pentest) passed; SBOM and CVE process operating.
- Complete documentation: admin guide, API reference, HCL, release notes.
