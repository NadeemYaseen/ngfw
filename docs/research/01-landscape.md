# Research: Landscape, Foundations and Component Matrix

Date: 2026-11-13. Author: Claude (Fable 5.1) with web research; reviewed by Nadeem.
Status of claims: "verified" = read from primary docs/repo; "unverified" = vendor/blog claim.

## 1. The question

Does an existing open-source project already cover the Gencore NGFW scope (VPP/DPDK
data plane + stateful FW/NAT/VPN/routing + DPI + IDS/IPS + flow intelligence + session
correlation + forensics + centralized Go/React management), such that we could adopt it
as the foundation?

**Answer: No.** Nothing integrates these layers. The closest products are either
proprietary (TNSR, Zenarmor), kernel-dataplane-only (OPNsense, pfSense, NethSecurity,
IPFire), GPL-licensed control planes (VyOS, DANOS), or single-purpose components.
The viable strategy is to **assemble permissively-licensed components and own the
integration, firewall engine, steering, analytics and management**.

## 2. Existing "whole product" candidates evaluated

| Candidate | What it is | Data plane | License | Verdict |
|---|---|---|---|---|
| **Netgate TNSR** (26.10 current) | Commercial VPP router/firewall on Ubuntu. VPF = NPF (NetBSD packet filter) ported to VPP, stateful FW+NAT, state sync for HA since 25.06. Clixon/YANG config, RESTCONF, FRR, strongSwan. | VPP + DPDK | Product is commercial; VPF listed as BSD-2 but **modified source is not published** (only FRR/strongSwan/Hyper-V forks on github.com/netgate). | **Not usable as foundation.** Useful as the architectural reference: proves VPP + FRR + strongSwan + YANG config is a shipping product with 100 Gbps-class ACL firewall (vendor claim, unverified). |
| **VyOS 1.5 LTS** | Linux router distro; optional VPP dataplane added in 1.5 (DPDK drivers only). | Kernel, VPP optional | GPLv2 (control plane Python). LTS source access restricted to subscribers/contributors. | **Not usable.** Firewall and QoS are kernel-only and do not apply to VPP interfaces (VyOS docs). GPL control plane cannot host our proprietary logic. Good reference for `vpp ipfix`/`vpp acl` config UX. |
| **OPNsense** (26.7) | FreeBSD + pf firewall, rich web UI, REST API. NGFW layer = **Zenarmor** plugin (Sunny Valley, proprietary single-pass engine). | FreeBSD kernel pf | BSD-2 (OPNsense); Zenarmor proprietary | **Not usable.** No VPP/DPDK; NGFW features are proprietary add-on. Reference for feature completeness of a firewall UI. |
| **pfSense CE/Plus** | FreeBSD + pf; Plus is closed source. | FreeBSD kernel | Apache-2 (CE), closed (Plus) | Not usable (same reasons). |
| **NethSecurity / IPFire / Untangle** | Linux netfilter-based UTMs. | netfilter | GPL | Not usable; no high-perf data plane, GPL. |
| **DANOS** (AT&T/LF) | Vyatta-derived NOS with VPP dataplane. | VPP | GPLv2 | **Dormant** since ~2020; GPL. Not usable. |
| **Calico-VPP, Ligato vpp-agent** | Cloud-native VPP control planes in Go. | VPP | Apache-2 | Not a firewall product, but **prove the Go ↔ VPP control-plane pattern (govpp)** we will use. vpp-agent is version-coupled and mostly idle; we use **govpp directly** (go.fd.io/govpp). |
| **Malcolm (CISA/INL)** | Containerized NDR: Arkime + Zeek + Suricata + OpenSearch. | passive | Apache-2 | Not a firewall. Reference for the forensics/NDR UX. Uses OpenSearch (we use ClickHouse). |
| **Akvorado** | Flow collector + enricher + console (Go, Kafka, ClickHouse). | n/a | AGPL-3 | **Do not embed** (AGPL). Reference design for ClickHouse flow schemas and enrichment. |

## 3. Component-level findings (building blocks we CAN use)

### 3.1 Data plane: FD.io VPP + DPDK

- VPP releases: 25.10, 26.02 (DPDK 25.11, rdma-core 60), 26.06 (CSIT report exists), 26.10 docs online. Apache-2.0. DPDK BSD-3.
- Native (non-DPDK) drivers: `rdma` (Mellanox ConnectX-4/5, ibverbs), `avf`/`dev_iavf` (Intel VFs), af_xdp, af_packet, virtio, and a new native driver for Intel i211/i225/i226 in 26.02. Intel E810/X710 physical functions go via DPDK (`ice`, `i40e`) bound to vfio-pci.
- **Stateful firewall primitives available today (verified in docs):**
  - `acl` plugin: stateless + stateful ("permit+reflect", reflexive, heavily optimized).
  - `nat44-ed`: endpoint-dependent NAT (RFC 4787), per-thread session tables, static mappings, port forwards, address pools. Also `nat64`, `det44`, `nat66`, `pnat`.
  - `ipsec` (ESP data path, SW and QAT/crypto-engine offload), `ikev2` plugin (incomplete; Intel/LFN recommend strongSwan via the `vpp-sswan` plugin, in tree since 22.10 — strongSwan GPLv2 runs as a separate process).
  - `wireguard` plugin (in tree).
  - `flowprobe` plugin: IPFIX L2/L3/L4 flow export with active/passive timers; IPFIX exporter core. Known limitation: params frozen once enabled on an interface; IPv6 collector unsupported (vpp-agent note, VPP 22.02).
  - `linux-cp` (LCP): mirrors VPP interfaces into Linux netns so **FRR** (BGP/OSPF/BFD) and other daemons run unmodified. Proven at >100 Gbps by ipng.ch (unverified blog).
  - `vrrp`, `policer` (QoS), `span` (mirroring), `pcap trace`, `memif`, `dhcp` client/proxy, `dns`, `lb`, `urpf`, `cnat`.
  - `snort` plugin: zero-copy shared-memory interface + `daq_vpp` for Snort 3 inline IDS. Shows VPP can feed an external IDS at zero copy. (No equivalent Suricata capture module exists — see 3.4.)
- **SFDP (StateFul Data Plane)**, new in VPP (docs at 26.06; FOSDEM 2026 talk; contributed by Cisco: Hawari, Tollet, Sandid). A generic session framework: tenants, normalized 5-tuple sessions, per-worker timer wheels, worker handoff, service chains (bitmap of up to 64 services per scope), stock services: `sfdp-nat-*` (SNAT), `sfdp-tcp-check`, drop, Geneve, snort in/out, FIB handoff, `sfdp-acl-sample`. Benchmarks (author, unverified): ~94 cycles/pkt overhead for established sessions, ~2.5 Mpps new sessions/worker, linear scaling to 180 Mpps at 16 workers on EPYC 9534/ConnectX-8. **This is the intended base for our own stateful firewall engine (Phase 4).** It is new; treat as evolving API.
- Third-party **`sfw`** plugin (justindthomas/sfw): unified zone-based stateful FW + NAT44/NAT64 on one session table, dual LGPL-3/GPL-3, 49 commits, no releases. **Use as design reference only** (license would force publishing modifications; small, unproven).

### 3.2 DPI: nDPI

- ntop nDPI library: LGPL-3.0, 400+ protocols, flow risks, SNI/JA3/JA4 extraction, QUIC/TLS/HTTP/DNS parsing. Dynamic linking from our plugin is license-compliant. **nProbe/ntopng are not used** (nProbe commercial, ntopng GPL).
- **vpp-ndpi** (packetlens): Apache-2.0 VPP plugin wrapping nDPI as a feature-arc node: per-worker bihash flow tables, classify first 3–8 packets then cache, policy (drop/permit), per-app policer with DSCP, IPFIX export enriched with app metadata, FlowSpec, SIP CDR/HEP. Requires VPP ≥25.10. ~150 ns/pkt during classification, ~8 ns cached (author bench, unverified). **Pre-production, 1 commit, 5 stars.** Verdict: strong proof that the design works; we author our own `gdpi` plugin (Apache-2.0 or proprietary) using the same pattern and may borrow Apache-licensed code with attribution.
- nDPId (utoni): LGPL daemon exporting nDPI flow events as JSON; reference for event schema.
- Commercial alternative (ipoque R&S vPACE for VPP) is **excluded** by license policy.

### 3.3 Flow intelligence

- VPP flowprobe → IPFIX (L2/L3/L4 + our enterprise IEs for app/category/SNI/risk from gdpi).
- **GoFlow2** (netsampler): BSD-3 Go library/collector for NetFlow v5/v9, IPFIX, sFlow → protobuf; we embed it as a library in gencore-agent and Gencore Central to ingest both our appliances' IPFIX and third-party routers/switches.
- Storage: **ClickHouse** (Apache-2.0). Reference schemas: Akvorado (do not copy code — AGPL — only the ideas), GoFlow2 compose examples.
- GeoIP/ASN enrichment: **DB-IP Lite** (CC-BY-4.0, attribution required) or **IPinfo Lite** (free commercial use, country+ASN) — not MaxMind GeoLite2 (redistribution license is paid, $5k–10k/yr).

### 3.4 IDS/IPS: Suricata

- Suricata 8.x (GPLv2, separate process → license-compatible). Capture modes: AF_PACKET, AF_XDP, **DPDK** (IDS and `copy-mode: ips` inline), Netmap. Pinned worker cores, RSS 1:1 queues.
- **VPP integration options found:**
  1. **memif via DPDK vdev** (`net_memif`): community-reported working with VPP 23.02 + Suricata 7.0.1 + DPDK 22.11; Suricata runs as DPDK primary with its own EAL; **memif has no RSS**, so per-worker scaling needs one memif queue pair per Suricata worker (VPP side can hash to N memif queues). An early bug in IPS mode throughput was patched. This is our **Phase 2 path** (`gsteer` plugin: VPP hashes flows to N memif queues, Suricata workers 1:1).
  2. **libsuricata embedded in a VPP plugin**: experiments in 2025–26 hit crashes (threading); not production-ready. Rejected for v1.
  3. **VPP snort plugin path**: zero-copy shm for Snort 3 only; a Suricata capture module for the same shm protocol would be a Phase 4 optimization (contributes upstream).
- Rulesets: **ET Open** (free; majority BSD, some SIDs GPLv2 — data, redistributable, verify headers per release), abuse.ch (URLhaus, ThreatFox, SSLBL — CC0), our own Gencore rules. **ET Pro excluded** (OEM license required).
- No published benchmark of Suricata over VPP memif exists; we must measure (task PERF-04).

### 3.5 Forensics / packet capture

- Arkime (Apache-2.0): full PCAP capture + session indexing, but tied to OpenSearch. Zeek (BSD-3): protocol logs. We build **gcap**: VPP `span`/policy-steered copy to a memif ring → Go/C capture daemon writing pcapng segments with a ClickHouse flow→file index; UI does session search → pcap slice download. Zeek optional in Phase 3 for protocol-level forensic logs.

### 3.6 Control plane / management building blocks

- **govpp** (go.fd.io/govpp): pure-Go VPP binary API + stats API client, binapi generated from `/usr/share/vpp/api/*.json`. Apache-2.0. Active (GoVPP community meetings Oct/Nov 2025).
- Config modelling: TNSR uses Clixon (Apache-2) + YANG. Alternatives: sysrepo/netopeer2 (BSD-3), or our own Go config engine with JSON Schema/CUE and optional YANG export via openconfig/ygot (Apache-2). Decision in ADR-0006.
- Routing: **FRR** (GPLv2, separate process) via linux-cp.
- DHCP: **Kea** (MPL-2.0). DNS: **Unbound** (BSD-3) with RPZ for DNS filtering. NTP: chrony (GPLv2, separate process).
- VPN control: **strongSwan** (GPLv2 separate process) + vpp-sswan; WireGuard in VPP.
- OS image: Debian 13 base, **mkosi** (LGPL-2.1 tool, output not affected) or debos; **RAUC** (LGPL-2.1) for signed A/B updates with streaming/delta; dm-verity rootfs; TPM/Secure Boot optional. Mender client is Apache-2 but its server is enterprise-licensed → RAUC preferred.
- Web: React + TypeScript (MIT), charts via Apache ECharts (Apache-2.0) — **not Grafana (AGPL)**.
- Auth: own Go IAM with OIDC/SAML federation (coreos/go-oidc Apache-2, crewjam/saml BSD-2), TOTP/WebAuthn (go-webauthn BSD-3).
- Messaging between appliances and Central: gRPC streams over mTLS (default) or **NATS JetStream** (Apache-2.0) for fan-out. Kafka avoided for operational weight.
- Traffic generation/benchmark: **TRex** (Apache-2.0), FD.io CSIT methodology.

### 3.7 Threat intelligence / categorization (open sources only)

- URL categorization: UT1 blacklists (Université Toulouse, CC-BY-SA — data attribution, check), plus own crawler-based categorizer later. (Commercial URL DBs excluded.)
- IP reputation: abuse.ch Feodo Tracker, Spamhaus DROP (free for non-commercial? → **verify**; treat as excluded until confirmed), CINS Army, Tor exit list, Team Cymru bogons.
- Malware hashes: MalwareBazaar (CC0). Certificates: SSLBL (CC0).
- MISP (AGPL) **not embedded**; optional external integration via its REST API.

## 4. Market reference: what "state of the art NGFW" means in 2026

Feature parity checklist against Palo Alto PAN-OS / Fortinet FortiOS / Check Point (for
roadmap, not for copying): zone-based policy with App-ID, User-ID and Content-ID;
SSL/TLS decryption (forward proxy) with policy exceptions; IPS; URL filtering; DNS
security; file blocking and AV/sandbox; SD-WAN path selection; identity integration (AD/
LDAP/RADIUS/SAML, captive portal); device/IoT fingerprinting; encrypted traffic analysis
(JA4, flow-shape ML) without decryption; HA active/passive with session sync; central
management with policy templates, device groups, config versioning, RBAC, audit; API-first;
SIEM/syslog/CEF/STIX-TAXII; reports; threat dashboards; forensic PCAP. Our roadmap
(`docs/plan/02-roadmap.md`) sequences these; TLS decryption and AV are Phase 4+.

## 5. Sources (primary)

- VPP docs: <https://s3-docs.fd.io/vpp/26.06/> , release notes 26.02: <https://s3-docs.fd.io/vpp/26.02/aboutvpp/releasenotes/v26.02.html> , 25.10: <https://s3-docs.fd.io/vpp/25.10/aboutvpp/releasenotes/v25.10.html>
- VPP ACL use case: <https://s3-docs.fd.io/vpp/26.10/_sources/usecases/acls.rst.txt> ; NAT44-ED: <https://s3-docs.fd.io/vpp/24.02/developer/plugins/nat44_ed_doc.html> ; flowprobe: <https://s3-docs.fd.io/vpp/22.02/developer/plugins/flowprobe.html> ; RDMA driver: <https://s3-docs.fd.io/vpp/24.06/developer/devicedrivers/rdma.html>
- SFDP write-up (Cisco engineers, guest post): <https://fastnetmon.com/2026/11/06/sfdp-vpps-stateful-data-plane/>
- vpp-ndpi: <https://github.com/packetlens/vpp-ndpi> ; sfw: <https://github.com/justindthomas/sfw> ; nDPId: <https://github.com/utoni/nDPId>
- Suricata DPDK docs: <https://docs.suricata.io/en/latest/capture-hardware/dpdk.html> ; memif threads: <https://forum.suricata.io/t/can-suricata-version-7-0-0-rc2-receive-packets-from-memif-via-dpdk/3610> , <https://forum.suricata.io/t/suricata-7-0-1-dpdk-mode-with-memif-vdev-does-it-support-receive-packets-from-multiple-rss-queues/4055> , library mode: <https://forum.suricata.io/t/vpp-suricata-integration-library-mode-packet-injection/6078>
- GoVPP: <https://github.com/FDio/govpp> ; GoFlow2: <https://github.com/netsampler/goflow2>
- TNSR licensing (VPF = BSD-2, published forks list): <https://docs.netgate.com/tnsr/en/latest/licensing/index.html> ; TNSR features: <https://www.netgate.com/tnsr-software/features> ; 25.06 state sync: <https://www.netgate.com/blog/netgate-releases-tnsr-software-version-25.06>
- VyOS VPP: <https://docs.vyos.io/en/1.5/vpp/limitations.html> , <https://docs.vyos.io/en/1.5/vpp/configuration/ipfix.html>
- OPNsense/Zenarmor: <https://www.zenarmor.com/docs/about-zenarmor> , <https://en.wikipedia.org/wiki/OPNsense>
- Malcolm: <https://cisagov.github.io/Malcolm/docs> ; Akvorado: <https://vincent.bernat.ch/en/blog/2022-akvorado-flow-collector>
- ET Open licensing FAQ: <https://community.emergingthreats.net/t/frequently-asked-questions/56> , <https://community.emergingthreats.net/t/licensing-of-third-party-rules/2396>
- GeoIP: <https://db-ip.com/db/lite.php> , <https://www.maxmind.com/en/geolite2-developer-package>
- Intel/LFN vpp-sswan: <https://wiki.lfnetworking.org/download/attachments/82906141/2023-06-07-LFN-DTF__Intel-ipsec-sswan-vpp-v3.pdf>
- RAUC/Mender/OSTree comparison: <https://fosdem.org/2025/events/attachments/fosdem-2025-6299-exploring-open-source-dual-a-b-update-solutions-for-embedded-linux/slides/236750/leon-anav_nHAgFc8.pdf>
- DANOS: <https://www.danosproject.org/>
