# System Architecture

## 1. Appliance (one node)

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│ GencoreOS (Debian 13, immutable A/B, RAUC, dm-verity, hardened systemd)     │
│                                                                             │
│  ┌───────────────── Service plane (Linux, isolated cores) ───────────────┐  │
│  │ gencore-agent (Go)        Suricata 8 (GPL, proc)   strongSwan (proc)  │  │
│  │  ├ config store/txn        ├ DPDK memif capture     ├ vpp-sswan plugin │  │
│  │  ├ renderers: govpp,FRR,   ├ EVE JSON → agent      FRR (proc, LCP)    │  │
│  │  │  Suricata,Kea,Unbound   └ rules mgmt by agent   Kea DHCP, Unbound  │  │
│  │  ├ telemetry: stats seg,   gencore-capd (pcapng)   chrony             │  │
│  │  │  IPFIX(GoFlow2), EVE,   ClickHouse (local, opt) Zeek (opt, Ph3)    │  │
│  │  │  DHCP/ARP identity                                                 │  │
│  │  ├ correlation engine → ClickHouse (local or Central)                 │  │
│  │  ├ local REST/gRPC API + React UI (standalone mode)                   │  │
│  │  └ Central link (gRPC/mTLS), updater (RAUC), health                   │  │
│  └──────────────────────────────┬────────────────────────────────────────┘  │
│                 binary API / stats shm / memif / linux-cp taps              │
│  ┌──────────────────────────────┴──── Data plane: gencore-dp (VPP) ──────┐  │
│  │ NIC drivers (DPDK vfio / rdma / avf / af_xdp)                         │  │
│  │ L2: bridge, VLAN, bond │ L3: ip4/ip6 FIB, VRF, ECMP, abf (PBR), urpf  │  │
│  │ Gencore plugins:                                                      │  │
│  │   gfw   zone firewall (Ph1-3: compiles to acl+nat44-ed; Ph4: SFDP)    │  │
│  │   gdpi  nDPI classification node (flow table, app/cat/SNI/JA4/risk)   │  │
│  │   gsteer IDS/IPS steering → memif queues (copy / inline / bypass)     │  │
│  │   gcap  policy capture → memif ring → capd                            │  │
│  │ Upstream: acl, nat44-ed, nat64, ipsec, wireguard, ikev2(opt), policer │  │
│  │   flowprobe (IPFIX), vrrp, linux-cp/linux-nl, dhcp, span, memif, punt │  │
│  └───────────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Packet path (forward direction, Phase 2+)

NIC → `ethernet-input` → L2/VLAN → `ip4-input` → **gfw ingress** (zone lookup, session
lookup/create, policy verdict incl. app if known) → **gdpi** (first N packets per flow;
updates session app/category; may re-evaluate policy) → **gsteer** (if policy says
inspect: send copy or divert via memif to Suricata; inline packets re-enter on return) →
NAT44-ED/NAT64 → IPsec/WireGuard encap if route says so → `ip4-lookup` → **gfw egress**
(zone-pair logging, counters) → **gcap** (if capture policy matches) → `flowprobe` →
interface-output. Reverse direction matches the same session (reflexive).

### CPU layout (Enterprise reference 24 cores)

- cores 0–1: OS/housekeeping; 2–9: VPP workers (8); 10–15: Suricata workers (6);
  16–19: agent/ClickHouse/capd; 20–23: spare/burst. Configured by hardware profile.

## 2. Gencore Central

```text
React/TS UI ──► API gateway (Go, OpenAPI/gRPC-web, authn/z)
                 ├ IAM svc (users, roles, OIDC/SAML, MFA, API keys)      → PostgreSQL
                 ├ Inventory & enrollment (mTLS CA, device certs, groups) → PostgreSQL
                 ├ Policy & config svc (objects, templates, versions, diff, push, rollback) → PostgreSQL
                 ├ Release svc (GencoreOS bundles, rulesets, feeds; signing; staged rollout)
                 ├ Telemetry ingest (gRPC streams / NATS; GoFlow2 for 3rd-party flows) → ClickHouse
                 ├ Analytics API (flows, sessions, apps, clients, alerts, capture index) → ClickHouse
                 ├ Alerting & reporting (rules, schedules, email/webhook/syslog/CEF)
                 └ Audit log (append-only) → PostgreSQL (+ClickHouse mirror)
```

Deployable as a single VM (docker-compose/podman) or Kubernetes (Helm) for scale.

## 3. Data model highlights

- **Config**: `Device` ← `ConfigVersion` (immutable JSON, schema version, author, diff),
  `PolicyPackage` (objects + rules) assignable to device groups; compile step renders
  device-specific config; agent reports `applied_version` + validation results.
- **ClickHouse tables** (MergeTree, partitioned by day, TTL by retention):
  `flows` (IPFIX + DPI enriched), `sessions` (correlated; one row per session with
  app, user, device, nat, verdicts, alert count, pcap refs), `ids_alerts` (EVE),
  `dns_events`, `tls_events`, `http_events`, `client_stats_1m` (materialized views),
  `capture_index`, `device_health`.
- **Identity**: `client_identity` (ip, mac, hostname, dhcp fingerprint, user, source, validity) maintained by agent from DHCP/ARP/ND/RADIUS/LDAP.

## 4. Interfaces and protocols

- Agent ↔ VPP: govpp binary API over unix socket; stats via shared memory segment; EVE and capd via unix sockets; memif for packets.
- Agent ↔ Central: gRPC/mTLS (device cert from enrollment), bidirectional streams for config push/telemetry; NATS JetStream optional for large fleets.
- Northbound: REST (OpenAPI 3.1), gRPC, WebSocket for live views; syslog/CEF/JSON export; IPFIX/sFlow ingest; SNMP v3 read-only (via net-snmp? BSD-ish license → check) or our own exporter; Prometheus `/metrics`.

## 5. High availability

- Phase 3: active/passive pair with VRRP (VPP vrrp plugin), config sync via Central or peer link, connection-less failover.
- Phase 4: SFDP session export/import for stateful failover; IPsec SA sync via strongSwan HA plugin (evaluate) or re-key on failover.

## 6. Security architecture

- Management plane reachable only on designated zones; VPP punt filters + nftables on LCP namespace; mTLS everywhere; secrets in `/data/secrets` encrypted (TPM-sealed when present); signed images and rulesets; least-privilege systemd sandboxing; SBOM per release; CVE monitoring (grype) with SLA. See 05-security-and-compliance.md.
