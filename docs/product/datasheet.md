# Gencore NGFW datasheet

**Integrated network security appliance and fleet management, on hardware you choose.**

Gencore NGFW is a next-generation firewall that runs on standard x86 servers and as a virtual
machine. Its data plane forwards, filters, translates, encrypts and classifies traffic in user
space (FD.io VPP with DPDK). It includes intrusion prevention, flow and session analytics,
packet capture, and Gencore Central, which manages a whole fleet. The whole stack is owned by
Gencore and has no per-feature licences, no cloud dependency and nothing to buy from third
parties.

This sheet describes release 0.0.4, the next release (TLS inspection). Features marked † are
new in 0.0.3, ‡ new in 0.0.4; the rest shipped in 0.0.1 or 0.0.2. Every feature, the release
that brought it and its limits are in `docs/guide/features.md`.

## At a glance

| | |
| --- | --- |
| Form factors | x86-64 server or appliance; virtual machine on KVM and VMware ESXi; cloud images for AWS and Google Cloud, and a NoCloud image for OpenStack and Proxmox† (Azure is not yet supported) |
| Data plane | FD.io VPP 26.10 with DPDK; Gencore plugins for the firewall, application identification, IPS steering, capture and shaping |
| Operating system | GencoreOS: Debian 13 based, signed A/B images with automatic rollback, UEFI Secure Boot†, TPM-sealed secrets† |
| Management | Web interface and REST API (OpenAPI 3.1) on every appliance; Gencore Central for fleets |
| Licensing | Signed offline licence files; evaluation period without a licence† |

## Networking

- Interfaces, 802.1Q VLANs, link aggregation (LACP, active-backup, static) and bridges, with
  firewall rules between the members of a bridge†.
- PPPoE Internet connections; DHCP client; IPv6 with SLAAC and DHCPv6 prefix delegation.
- Static routes; BGP and OSPF with BFD (FRR); several routing tables (VRFs), policy-based
  routing, ECMP and weighted multi-WAN with failover†.
- DHCP server with reservations; DHCPv4 and DHCPv6 relay†; DNS resolver with RPZ filtering.
- High availability: an active-standby pair with VRRP and connection synchronisation†.

## Firewall and NAT

- Zone-based stateful policy: rules by zone, address, host name, country, service,
  application, user, group and schedule, with hit counts and per-rule logging.
- Zone protection (spoofed and reserved sources), control-plane protection, connection limits.
- Connection timeouts per protocol, enforced in the data plane†.
- Source NAT (masquerade and pools), port forwarding, hairpin NAT, static 1:1 NAT†,
  deterministic carrier-grade NAT (RFC 7422) with port blocks per subscriber†, NAT64.
- A NAT log that answers "who used public address X, port Y at time T", for CGNAT too†.
- Bandwidth limits per rule, user or client; DSCP marking; egress shaping with priority queues
  and ECN marking† instead of drops.

## VPN

- IPsec IKEv2 site-to-site, route-based, with pre-shared keys or certificates; strongSwan
  negotiates, ESP runs in the data plane.
- IPsec remote access (IKEv2 EAP-MSCHAPv2) for the native clients of Windows, macOS, iOS and
  Android; users from the local directory.
- WireGuard remote access with client configuration as text and QR code; OpenVPN remote
  access†.

## Application control and threat prevention

- Application identification by deep packet inspection (nDPI) inside the data plane: several
  hundred applications and categories, TLS server names, JA4 fingerprints; custom applications
  by host name, network or port†. A memory budget keeps a flood of new flows from exhausting
  the appliance†.
- Intrusion detection and prevention with Suricata, inline or on a copy, per rule; the free ET
  Open ruleset and abuse.ch feeds, updated automatically; profiles choose categories and drop
  rules.
- Blocking on alerts, with exceptions and an audit record for every block.
- Threat intelligence lists (IP and domain reputation) used in rules and DNS filtering.
- Protocol logs from Zeek† for forensic investigations, linked to the packet capture.
- TLS inspection‡: the HTTPS of chosen clients is decrypted, IPv4 and IPv6, with full-URL
  logging and the IPS inspecting the decrypted traffic. Banking and financial sites, and the
  domains you list, are never decrypted; the appliance's own CA or your enterprise sub-CA.

Not in this release: antivirus and file sandboxing, URL categorisation by a commercial
database (see `docs/plan/00-vision-and-scope.md`, post-1.0 roadmap).

## Visibility and forensics

- Dashboard, applications, clients, users, live connections and a searchable connection log,
  stored on the appliance in ClickHouse.
- IPFIX export with Gencore application fields; collection of NetFlow, IPFIX and sFlow from
  third-party routers and switches.
- Policy-driven and alert-triggered packet capture, including the packets before the alert;
  pcap download, encrypted on disk†.
- Syslog, CEF and JSON export to SIEMs; Prometheus metrics; SNMP.

## Management and operation

- Commit model: changes are validated and committed as a whole; every commit is a version to
  compare and roll back to; commit-confirmed undoes a change that cuts the administrator off.
- Accounts with roles; TOTP two-factor login; SSO with OIDC and SAML in Central; API keys with
  expiry; a complete audit log.
- Signed updates with automatic rollback; backups encrypted with a passphrase; support bundle.
- Gencore Central: enrolment, device groups, policy templates, deployment to groups, fleet
  firmware and ruleset distribution, alerting, reports. Measured: 1,000 simulated appliances
  enrolled in 3.2 s and a push confirmed on all of them in 20.7 s (`docs/plan/04-performance-targets.md`).

## Performance

The figures below were measured by Gencore in a 4-core virtual machine on virtio NICs. Physical
hardware with DPDK-supported cards is expected to be considerably faster, but **no measurement
on reference hardware has been made yet**; those figures will replace this table (task
PERF-02).

| Workload (4-core VM, virtio, iperf3) | Measured |
| --- | --- |
| Firewall and NAT | about 9 Gbit/s |
| With application identification and IDS on a copy of the traffic | about 5.8 Gbit/s |
| Inline IPS with the full ET Open ruleset (53,000 rules) | 0.5 to 0.8 Gbit/s |

The design targets for reference hardware (24 cores, Intel E810, for example 40 Gbit/s stateful
firewall at release 0.1 and 100 Gbit/s at 1.0) are in `docs/plan/04-performance-targets.md`.
They are targets, not measurements.

## Sizing guide

| Tier | Typical hardware | Use |
| --- | --- | --- |
| Edge | 4 to 8 cores, 16 GB, 2 × 10G | Branch office, small site |
| Enterprise | 16 to 32 cores, 64 GB, 4 × 25G | Campus, headquarters, data centre edge |
| Datacenter | 32 to 64 cores, 128 to 256 GB, 2 to 4 × 100G | ISP and data centre |
| Virtual | 2 or more vCPUs, 8 GB or more | Any hypervisor or cloud |

Supported network cards: those DPDK supports, for example Intel X710, XL710, E810, 82599 and
I350, and virtio and VMXNET3 in virtual machines. Validated so far:
virtio and VMXNET3; physical cards are supported by DPDK but not yet tested by Gencore.

## Open components

Gencore NGFW builds on permissively licensed open-source components (VPP, DPDK, nDPI, FRR,
strongSwan, Suricata, Kea, Unbound, ClickHouse and others), each recorded in the licence
register. GPL components run only as separate processes. The third-party notices ship with
every release.
