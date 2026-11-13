# ADR-0001: Assemble components; do not adopt an existing NGFW distribution

- Status: accepted
- Date: 2026-11-13
- Deciders: Nadeem Yaseen (proposed), Gencore product owner (to confirm)

## Context

Research (docs/research/01-landscape.md) shows no open-source project combining a VPP/DPDK
data plane, stateful NGFW features, DPI, IDS/IPS, flow intelligence, forensics and
centralized management. Candidates are proprietary (TNSR, Zenarmor), GPL control planes
(VyOS, DANOS), or kernel-dataplane UTMs (OPNsense, pfSense). The owner requires a wholly
owned commercial product with no purchased or restrictive components.

## Decision

Build Gencore NGFW as an integration of permissively licensed building blocks (VPP, DPDK,
nDPI, GoFlow2, ClickHouse, PostgreSQL, govpp, React) plus GPL engines run strictly as
separate processes (Suricata, FRR, strongSwan, Linux). All glue, the zone firewall policy
engine, DPI plugin, IDS steering, capture, correlation, agent, and management are
Gencore-authored.

## Alternatives considered

- Fork VyOS: GPL control plane, firewall not on VPP path, LTS source access restricted.
- Fork OPNsense + write a VPP backend: FreeBSD, pf-centric model, NGFW layer proprietary; would be a rewrite anyway.
- License TNSR/VPF or ipoque: violates "nothing to buy".
- Pure kernel (netfilter/XDP) data plane: fails the VPP/DPDK requirement and the 100 Gbps class target.

## Consequences

- We own a large surface; mitigated by phasing (docs/plan/02-roadmap.md) and reusing upstream VPP plugins (acl, nat44-ed, ipsec, wireguard, flowprobe, linux-cp) in Phase 1.
- Need VPP C expertise on the team from day one.
- Follow-up tasks: all of docs/plan/03-tasks.md.
