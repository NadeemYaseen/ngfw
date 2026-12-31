# Gencore NGFW competitive positioning

Who Gencore NGFW is for, what it competes with, and where it wins and does not. For sales and
partners; facts about other products come from `docs/research/01-landscape.md` (2026-11-13)
and the vendors' public material. They are marked unverified where only the vendor states them
and should be re-checked before they are quoted to a customer.

## Positioning statement

For **ISPs, managed security providers, enterprises and public-sector networks** that need a
next-generation firewall they fully control, **Gencore NGFW** is a software firewall on
standard servers with application control, intrusion prevention, flow analytics and fleet
management included. Unlike the established appliance vendors, it carries **no per-feature
subscriptions and no dependency on a vendor cloud**, and it runs on hardware the customer
chooses. Unlike open-source firewall distributions, its data plane is **built for 10 to 100
Gbit/s-class throughput** in user space, and the whole stack is supported by one vendor.

## Target customers

| Segment | Need | Why Gencore |
| --- | --- | --- |
| ISPs and broadband operators | CGNAT with subscriber lookup, PPPoE, per-subscriber limits and quotas, routing | Deterministic CGNAT with a NAT log for abuse lookups, RADIUS integration, BGP; capacity grows with cores, not licences |
| Managed security providers (MSSPs) | Many customers from one console, tenant separation, predictable cost | Central with tenants isolated in the database, templates, staged rollouts; no per-device feature licences to resell |
| Enterprises and campuses | Application control, IPS, VPN, user-based rules, visibility | All in one appliance, with sessions per user and per device and packet capture for incidents |
| Government, defence and regulated sectors | Sovereignty, offline operation, auditability | Runs fully offline (licences, updates from a mirror); no telemetry to the vendor; SBOM and signed artefacts; the stack is inspectable |

## The competitive landscape

| Alternative | What it is | Where Gencore wins | Where it is stronger |
| --- | --- | --- | --- |
| Established NGFW vendors (Palo Alto Networks, Fortinet, Check Point) | Hardware and virtual appliances with mature threat services | No per-feature subscriptions; customer's own hardware; no vendor cloud required; flows and sessions in an open, queryable store | TLS decryption, antivirus and sandboxing, commercial URL and threat databases, hardware acceleration, certifications, a large installed base and ecosystem |
| Netgate TNSR | Commercial VPP-based router and firewall | Application identification, IPS, analytics and fleet management in the product, where TNSR focuses on routing and stateful filtering | Longer track record on VPP in production |
| OPNsense and pfSense | Open-source FreeBSD firewalls with a kernel data plane; NGFW features from add-ons such as Zenarmor (proprietary) | A user-space data plane built for higher throughput; NGFW functions in the product rather than an add-on; central fleet management | Large community, plug-in ecosystem, low cost of entry, many years in production |
| VyOS | Linux router distribution, optional VPP data plane since 1.5 | Firewall and QoS in the VPP data plane, where VyOS's are kernel-only (VyOS documentation); NGFW functions and a web UI | Router feature breadth, configuration familiar to network engineers |
| Linux netfilter UTMs (IPFire, NethSecurity and others) | Kernel-based all-in-one firewalls | Throughput, application control in the data plane, fleet management | Simplicity for small offices |

## Differentiators

1. **Owned, open-source-based stack, no lock-in.** Every component is permissively licensed or
   kept as a separate process; nothing in the product must be bought from a third party. The
   customer can audit what runs on the appliance.
2. **Performance from software.** VPP's vector processing with DPDK, on isolated cores, scales
   with the CPU and the network card. A faster server is an upgrade, not a new appliance.
3. **Analytics included.** Flows, sessions, users, applications and alerts in ClickHouse on the
   appliance or in Central. The data stays with the customer and can be queried directly.
4. **Forensics built in.** Policy-driven and alert-triggered packet capture, linked from the
   session and Zeek records, so an alert leads to its packets in a few clicks.
5. **Safe operation.** Whole-document commits with versions, rollback and commit-confirmed;
   A/B updates that fall back by themselves; HA with connection synchronisation.
6. **Works disconnected.** Offline licence files, updates from a local mirror, no call home.

## Honest limits

Sales must not claim these until they are true:

- **Throughput on hardware is not yet measured.** The published figures come from virtual
  machines; hardware targets are targets (task PERF-02).
- **No TLS decryption yet**, so application control and IPS see encrypted traffic only through
  its metadata (server name, JA4 fingerprint, flow behaviour).
- **No antivirus, sandboxing or commercial URL categorisation.** Threat intelligence comes from
  open feeds (ET Open, abuse.ch).
- **No security certifications yet** (Common Criteria, FIPS, ICSA). The certification path is in
  `docs/plan/05-security-and-compliance.md`.
- **Physical network cards are supported through DPDK but not yet validated** by Gencore; the
  validated platforms are KVM and VMware virtual machines.
- **Azure is not yet supported** as a cloud platform.

## Objection handling

| Objection | Answer |
| --- | --- |
| "Open source is not enterprise-grade." | The components are the ones carriers and cloud providers run (VPP, DPDK, Suricata, FRR, strongSwan). Gencore owns the integration, ships signed releases with an SBOM, and supports the whole stack. |
| "Software firewalls are slow." | The data plane does not use the kernel's network stack; it polls the cards from user space and processes packets in batches on dedicated cores. The datasheet shows our measured figures and states where they come from. |
| "We need TLS inspection." | In the next release (after 0.0.3): the HTTPS of chosen clients is decrypted, IPv4 and IPv6, with full-URL logging, banking and financial sites never decrypted, and the appliance's own CA or the customer's sub-CA. Until then, application identification and IPS work on TLS metadata. The IPS inspects the decrypted traffic just after each exchange; a drop rule ends the connection. |
| "Who supports it?" | Gencore, under Standard and Premium support with defined response times (`docs/plan/13-support-processes.md`). |
