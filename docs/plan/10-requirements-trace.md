# Customer requirements trace

The first customer described the product in two documents (received 2026-12-03): a four-layer
architecture and a ten-step packet flow. This page maps every expectation in them to the plan,
as one of:

- **Done:** in 0.0.1 or on master.
- **Planned:** an existing task covers it.
- **New:** a gap that was not in the plan; a task was added.
- **By design:** the product does it differently on purpose; the reason is given, and it is to
  be explained to the customer rather than built.

The sequence in which the open items are built is in
[03-tasks.md, "Delivery sequence"](03-tasks.md#delivery-sequence-2026-12-03).

## Layer 1: operating environment

| Expectation | State | Plan / reason |
| --- | --- | --- |
| Ubuntu 22.04 LTS minimal, custom tuned kernel | By design | Debian 13 (ADR-0007: current VPP, DPDK, Suricata and FRR toolchains, long support). Today a "software edition" installs on a customer's Debian (OS-11); the appliance image is GencoreOS (OS-01). A tuned boot profile, not a custom kernel: OS-02. |
| DPDK 23.11, VPP 24.02 | By design | Newer: VPP 26.10 with its DPDK (26.07). 24.02 is out of upstream support. Release cadence: DP-10. |
| Intel X710, Mellanox ConnectX-6 on DPDK | Planned | Supported by DPDK; validated on virtio only. NIC matrix and HCL: OS-07, on lab hardware (LAB-01). |
| Hugepages, CPU pinning | Done | Installer and hardware layout (DP-02); VPP workers on dedicated cores. |
| NUMA isolation, isolated cores | Planned → New | OS-02 (boot tuning) and OS-05 (profiles) were written for the image only; OS-11 applies them to the software edition. |
| Kernel bypassed in the data path; Linux for management and control plane | Done | VPP owns the NICs; linux-cp mirrors interfaces for the control plane (DP-04). |

## Layer 2: data plane

| Expectation | State | Plan / reason |
| --- | --- | --- |
| Separate Gencore C plugins: gencore-acl, -nat, -route, -vpn, -qos, -ndpi | By design | Stage 1 programs VPP's own ACL, nat44-ed, WireGuard and IPsec from our compiler, plus our plugins gdpi (nDPI) and gsteer (IPS). Stage 2 replaces ACL and NAT with the Gencore session engine on SFDP, one plugin with a service chain (FW-08..10, ADR-0003). Routing is FRR synced through linux-cp, which is the standard design: a routing daemon does not belong in the packet graph. |
| Stateful firewall, zone policy | Done | ACL permit+reflect compiled from zones, objects, users and schedules (FW-02, ADR-0049, ADR-0050). |
| NAT44, PAT | Done | FW-03. |
| NAT64 | Planned | FW-03. |
| CGNAT | New | FW-11: port-block allocation, per-subscriber limits, block logging. |
| BGP, OSPF | Done | ENG-01, ADR-0048, with BFD and leak protection. |
| WireGuard, IPsec | Done | DP-07, ADR-0040, ADR-0042. |
| Hierarchical QoS, per-user and per-app bandwidth limits | Built (policing and shaping; lab measurement open) | 2026-12-05: DP-12 built (ADR-0059): shaping below the line rate with four priority classes (voice, video, best effort, bulk) by DSCP or rule priority, flow fairness and CoDel, plugin gshape. 2026-12-05: DP-08 built (ADR-0057): limits per rule, application (a rule with apps), user and client, and DSCP marking, in gdpi. Earlier: DP-08 now covers policers per rule, application and user, and DSCP marking. Egress shaping with priority queues is DP-12, which starts with a design decision: VPP's DPDK HQoS integration was removed upstream (to be confirmed in DP-12), so the scheduler is ours to choose. |
| L7 application ID in the data plane | Done | gdpi (DPI-02..05). |

## Layer 3: security engines

| Expectation | State | Plan / reason |
| --- | --- | --- |
| Suricata IPS through a "DPDK tap", verdict via VPP API | By design | gsteer steers chosen traffic to Suricata over TAP or memif. Inline mode: the packet waits for Suricata's verdict (IDS-02/03, ADR-0035). It is stronger than mirroring, since the attack packet itself is dropped. |
| Copy mode: alert → block the rest of the session | Built (lab check pending) | IDS-12, ADR-0054: an alert on a copied flow blocks that flow in gdpi, optionally its address, with expiry, exceptions and audit. |
| nDPI 400+ protocols, TLS SNI, QUIC, DNS | Done | gdpi with nDPI 5.0 (DPI-02/03). The protocol count is nDPI's claim (unverified). |
| Block YouTube, TikTok | Done | Application rules (DPI-04, ADR-0034). |
| Block WhatsApp file transfer | Planned | Sub-application control depends on nDPI classifying it separately; to be verified with DPI-04, custom signatures DPI-06. |
| IPFIX v10 from VPP | Done | flowprobe and gdpi records (TEL-02/03, DPI-05). |
| GoFlow2 collects | By design | GoFlow2 is the decoder library inside the agent's collector (TEL-03); one process less on the appliance. Central ingests third-party flows with it (TEL-09). |
| Enrichment with App ID, GeoIP | Done | DPI-05, TEL-08. |
| Enrichment with User ID | Built (lab check pending) | TEL-13, ADR-0055: the RADIUS logins (ADR-0050) stamped on flow and session records at collection; per-user reports. |
| Kafka between collector and ClickHouse | By design | Rejected in ADR-0006 and ADR-0010: the appliance writes to ClickHouse directly with an on-disk buffer (AGT-05); Central ingests over gRPC with NATS JetStream (CEN-06, ADR-0020). Kafka's operational weight buys nothing at this scale. |
| PCAP ring buffer, save 60 s before and after an alert | Built (ADR-0060); lab check after the soak | CAP-01..04: per-thread pre-alert window (16 MB, so its length in seconds depends on the traffic), 10 000 packets after the alert, pcapng with session index, download from the alert. |

## Layer 4: control plane and manager

| Expectation | State | Plan / reason |
| --- | --- | --- |
| Go agent on the appliance over the VPP binary API | Done | AGT-01..12. |
| Go backend: API, policy compiler, job queue | Done | Gencore Central (CEN-01..08); not in the 0.0.1 bundle, which is a standalone appliance. |
| React/TypeScript manager, multi-device | Done | UI-08. |
| Multi-tenant | Planned | CEN-09 (post-GA, with MSSP). |
| PostgreSQL, ClickHouse | Done | CEN-01, TEL-04. |
| Redis for live sessions and cache | By design | Live sessions come from VPP through the agent API; Central caches in process and in PostgreSQL. A Redis dependency is added when a measured need appears, not before. |
| Kafka | By design | See layer 3. |

## Packet flow

| Step | State | Plan / reason |
| --- | --- | --- |
| 1 Ingress: NIC, DPDK poll-mode driver, mbuf to VPP | Done | |
| 2 Vector of up to 256 packets | Done | VPP frame size. |
| 3 L2/L3 checks, invalid packets dropped | Done | ethernet and ip4 input; uRPF and bogon filtering (FW-06). Zones are compiled into each interface's ACLs, not looked up per packet. |
| 4 Stateful firewall: session fast path, zone policy, default deny | Done | FW-02. |
| 4 "Dropped and logged" | Built (lab check pending) | FW-12, ADR-0056: denies of rules with logging (and of the defaults, optionally) recorded in the connection log, one record per attempt, rate-limited in the data plane. |
| 5 NAT44, PAT | Done | FW-03. |
| 5 CGNAT | New | FW-11. |
| 5 NAT session linked to the firewall session | Planned | One session table is the purpose of the session engine (FW-08). Stage 1 correlates NAT and flows in the NAT log (TEL-12); it is not faked with a second table. |
| 6 L7 classification, app control drops the session | Done | DPI-04. |
| 7 Per-user and per-app bandwidth limits, priority queueing | Built (limits and queueing; lab measurement open) | DP-12 (ADR-0059, built 2026-12-05: shaping and priority queues, gshape). DP-08 (ADR-0057, built 2026-12-05: policing and DSCP marking), DP-12 (shaping and priority queues). |
| 8 Copy to Suricata; the packet continues | Done | Copy mode (IDS-02). |
| 8 Verdict blocks the rest of the session | Built (lab check pending) | IDS-12, ADR-0054. |
| 9 IPFIX with addresses, ports, protocol, bytes, packets, times, App ID | Done | |
| 9 User ID in IPFIX | Built (lab check pending) | TEL-13, ADR-0055: stamped when the agent collects the IPFIX records, not in VPP's export. |
| 10 Egress through DPDK TX | Done | |

The order differs from the expected one: classification and inspection run before routing
and NAT, so nDPI and Suricata see the real inside addresses rather than the shared public one.
The session engine (FW-08) keeps that order in its service chain: policy, DPI, inspection,
QoS, NAT, logging.

## Also raised by the customer

| Expectation | State | Plan / reason |
| --- | --- | --- |
| PPPoE WAN (the appliance dials the ISP) | New → in progress | DP-13, ADR-0051: pppd dials, VPP's PPPoE plugin carries the session's traffic (with our patch 0002). Implemented on master; to be verified on the lab. |
