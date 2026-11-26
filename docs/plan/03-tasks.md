# Work Breakdown Structure (WBS)

Conventions: `ID | Title | Phase | Size (S≤1w, M≤3w, L≤6w, XL>6w) | Depends on | Status`.
Status values: todo / doing / done / blocked. Each task lists **Deliverable** and
**Acceptance** (how we know it is done). Update status in place; never delete tasks.
Owner column is filled when staffing is known.

---

## INF — Infrastructure, CI, repo
>
> 2026-11-13: INF-01 done (skeleton, Makefile, CODEOWNERS, CONTRIBUTING). INF-02 done as config (GitHub Actions workflows; pipeline runs once the repo is pushed to a forge). 2026-11-23: every workflow runs on GitHub-hosted runners (the VPP build frees runner disk first); CI triggers on `master`.
| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| INF-01 | Monorepo layout, branching model, conventional commits, CODEOWNERS | 0 | S | – | done |
| INF-02 | CI pipeline skeleton (lint, unit, build VPP/agent/UI containers, artifact registry) | 0 | M | INF-01 | done |
| INF-03 | Virtual lab on KVM: 3-node topology (client, appliance, server) + TRex VM, spun up by CI. 2026-11-26: first real run on a nested-KVM host; smoke test passes with VPP 26.10 on DPDK virtio (ICMP, NAT44, ACL, iperf3 9.3 Gbit/s lab-only); fixes for vIOMMU address width, virtio iommu/ats, VPP memory sizing | 0 | M | INF-02 | done |
| INF-04 | SBOM (syft) + CVE scan (grype) stage; fail on critical | 0 | S | INF-02 | done |
| INF-05 | Release signing infrastructure plan (HSM/offline key, cosign for containers, RAUC cert). 2026-11-16: ADR-0019 and `docs/plan/08-release-signing.md` (TUF roles and delegations, RAUC X.509 hierarchy, cosign, signing service, key inventory, ceremony outline, revocation, negative test matrix). Open: HSM purchase and root officers (Q12, Q13) | 1 | M | INF-02 | done |
| INF-06 | Nightly performance CI job on physical lab, results → ClickHouse `perf_runs`, regression gate | 1 | M | LAB-01, PERF-01 | todo |

- INF-01 Deliverable: repo skeleton per CLAUDE.md map, `Makefile`/`task` entry points. Acceptance: fresh clone builds docs and lints.
- INF-03 Acceptance: `make lab-up` yields a reachable appliance VM running VPP with virtio; e2e smoke test passes in CI.

> 2026-11-13: INF-03 scripts committed (tools/lab); first real `make lab-up` on a KVM host still pending. PERF-01 skeleton committed (tests/perf); TRex API field names to confirm against v3.06.

## LAB — Physical lab

| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| LAB-01 | Procure/rack 2× ENT-24 appliances, 1 TRex server (2×100G), 1 switch; cabling diagram | 0 | M | OPEN-Q2 | blocked |
| LAB-02 | TRex install, stateless + ASTF profiles (64B/IMIX, NAT, HTTP), remote control scripts | 0 | S | LAB-01 | todo |
| LAB-03 | Out-of-band management (IPMI), PXE/HTTP boot for image testing, power control | 0 | S | LAB-01 | todo |

## OS — GencoreOS

| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| OS-01 | mkosi Debian 13 minimal image: read-only root, dm-verity, `/data` + `/var/log` volumes, systemd | 0 | M | INF-02 | todo |
| OS-02 | Kernel/boot tuning profile: hugepages (1G), isolcpus/nohz_full/rcu_nocbs, IOMMU, vfio-pci binding service, irqbalance policy | 0 | S | OS-01 | todo |
| OS-03 | RAUC A/B: slot layout, bundle format, signing, install/activate/rollback, health-check hook (VPP up, agent up, mgmt reachable) | 0 | M | OS-01 | todo |
| OS-04 | Installer: ISO/USB with TUI (disk, mgmt IP, admin password), unattended answer file; qcow2/OVA export | 1 | M | OS-03 | todo |
| OS-05 | Hardware profiles (EDGE-8/ENT-24/DC-64/VIRT): CPU layout, hugepage sizing, ClickHouse on/off, capture disk; auto-detect at first boot | 1 | M | OS-02 | todo |
| OS-06 | systemd hardening of all services (sandboxing, users, seccomp), no-SSH default, console login | 1 | S | OS-01 | todo |
| OS-07 | Hardware Compatibility List process + NIC driver matrix (DPDK ice/i40e/ixgbe/mlx5, rdma, avf, af_xdp fallback) | 1 | S | DP-01 | todo |
| OS-08 | Support bundle generator (configs, logs, VPP show outputs, perf counters), redaction. 2026-11-16: `agent/internal/support` + `POST /api/v1/system/support-bundle` (admin, audited) + System › Support bundle page; best-effort items with errors in manifest.json, config redaction (secret:// refs kept), FRR password redaction, strongSwan secrets excluded. Open: console CLI variant for when the API is down | 1 | S | AGT-01 | done |
| OS-09 | Cloud images (AWS ENA, Azure, GCP) with cloud-init bootstrap | 3 | M | OS-04 | todo |
| OS-10 | UEFI Secure Boot (shim/signed kernel) + TPM2-sealed `/data` encryption option | 4 | L | OS-03, SEC-02 | todo |

- OS-03 Acceptance: install bundle B while running A, reboot into B; kill health check → automatic rollback to A within 2 reboots.

## DP — Data plane (VPP) build and base features
>
> 2026-11-13: DP-01 scaffold done (VERSIONS pinned to VPP v26.10, Dockerfile.build, plugin allowlist, startup.conf template); the full Docker build has NOT been executed yet (needs ~12 GB disk, CI runner). DP-02 done as `pkg/hwprofile` (planner + renderer + `hwplan` CLI); real-NIC validation pending hardware.
| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| DP-01 | Reproducible VPP 26.06 + DPDK build (Debian packages), plugin allow-list, `startup.conf` generator, `dataplane/VERSIONS` | 0 | M | INF-02 | done |
| DP-02 | CPU/NIC layout and RSS configuration per hardware profile; worker/queue mapping; symmetric RSS hash | 0 | S | DP-01, OS-05 | done |
| DP-03 | Baseline benchmarks: L3 fwd, 1k-rule ACL, NAT44-ED, IPsec, WireGuard on ENT-24 (report in docs/perf/) | 0 | M | DP-01, LAB-02 | todo |
| DP-04 | linux-cp + linux-nl integration: netns `dataplane`, interface mirroring, FRR route sync, punt policies for mgmt/ICMP/DHCP/VRRP | 1 | M | DP-01 | todo |
| DP-05 | L2 features: bridge domains, VLAN sub-interfaces, LACP bonds, MTU, LLDP | 1 | M | DP-04 | todo |
| DP-06 | L3 features: IPv4/IPv6, VRF, static routes, ECMP, uRPF, ABF policy routing, ICMP handling, path MTU | 1 | M | DP-04 | todo |
| DP-07 | VPN data path: IPsec ESP tunnels + vpp-sswan hookup; WireGuard plugin wiring; route-based tunnel interfaces; QAT/crypto engine selection | 1 | L | DP-06, ENG-03 | todo |
| DP-08 | QoS: policers per rule/app, interface shaping, DSCP marking | 2 | M | FW-03 | todo |
| DP-09 | VRRP for HA + interface tracking | 3 | S | DP-06 | todo |
| DP-10 | VPP upgrade cadence: move to next release, regression suite, patch rebase (recurring) | all | S | DP-01 | todo |
| DP-11 | Upstream contributions process (patches in `dataplane/patches/`, Gerrit submissions) | 1 | S | DP-01 | todo |

## FW — Firewall policy engine (gfw)

| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| FW-01 | Policy data model v1: zones, interfaces→zones, address/FQDN/geo objects, service objects, app objects (placeholder), schedules, rule (zone pair, match, action allow/deny/reject, log, IPS profile, capture profile), NAT rules (SNAT pool/interface, DNAT/port-forward, 1:1, NAT64), default policies; JSON Schema + Go types + validation | 1 | M | AGT-02 | done |
| FW-02 | gfw-compiler: policy → VPP acl (permit+reflect/deny), ordering, tags for logging, incremental diffs (minimal churn on change). 2026-11-25 (ADR-0027): two-point enforcement measured on VPP 26.10 (sessions are per interface): `gc:in:<if>`/`gc:out:<if>` ACLs with permit+reflect at both points, zone address sets by longest prefix match from connected subnets and static/default routes (DMZ carve-outs subtracted), preamble (own addresses, ND, DHCP, link-local multicast), intra-zone and default actions; unsupported parts refused (apps, users, schedules, IPS, FQDN/geo) or warned (reject→deny, log, capture, rate limit, DSCP, DHCP interfaces); ACLs replaced in place, bound before an interface comes up. Tests: packet simulator with per-interface sessions (each point alone must reach the verdict; mutation-checked), live test with real ICMP/TCP through VPP (publish, change in place, remove); 10k rules compile in 139 ms (170k entries) and apply to VPP in 467 ms, one-rule change 419 ms. Open: FW-07 conformance suite, ACL size reduction for large source-zone sets, per-rule logging (FW-05), FQDN/geo (FW-04), dynamic-route zones | 1 | L | FW-01, DP-06 | doing |
| FW-03 | NAT compiler: NAT rules → nat44-ed (pools, static, port forwards, hairpin), nat64; session limits; interaction tests with ACL reflect. 2026-11-25 (ADR-0028): feature order measured with the ADR-0027 ACLs (input ACL before out2in, in2out-output before output ACL), so rules match the translated (internal) destination; SNAT (masquerade or pool) via the nat44-ed output feature on the egress zone, port forwards as tagged out2in-only static mappings (several public ports may reach one internal port); unsupported parts refused (static 1:1, nat64, several SNAT rules, IPv6, non-default VRF, external address not on an interface, DHCP outside interface). Live test: masquerade to a host without a route back, allowed/blocked forwards, change and removal. Open: static 1:1 and extra public addresses, nat64, hairpin, several SNAT rules (pool selection), session limits, FW-07 RFC 4787/5382 suite | 1 | M | FW-02 | doing |
| FW-04 | FQDN objects resolver (Unbound events) and geo-IP objects → ACL sets with periodic refresh | 2 | M | FW-02, ENG-05 | todo |
| FW-05 | Session visibility: live session table (from acl/nat44 sessions), per-rule hit counters, rule logs (start/end) into ClickHouse. 2026-11-25 (ADR-0030): measured on VPP 26.10 (ACL plugin exposes no sessions; per-entry match counters exist once enabled; nat44-ed sessions dumpable and deletable); per-rule hits from `/acl/<n>/matches` with compile-time entry origins (max of the two enforcement points), live NAT connection table with translations and audited close; API `firewall.rule_hits`, `firewall.connections`, `firewall.connection_close`; live test and demo (`rules`, `connections`). Open: non-NAT live connections and per-connection deny logs (FW-08), hit history in ClickHouse. 2026-11-26: UI: hits column in Policy › Firewall rules (refreshed 10 s, hidden when the data plane is off), Policy › Connections page (search, 5 s refresh, close with confirmation; needs config:commit). Application rules: `app_blocked` (flows blocked after classification, from gdpi, ADR-0034) per rule in the API and under the hits in the UI | 1 | M | FW-02, TEL-01 | doing |
| FW-06 | DoS protection v1: SYN flood thresholds, per-source session limits, bogon/uRPF defaults | 2 | M | FW-03 | todo |
| FW-07 | Firewall conformance test suite (stateful behaviours, TCP state edge cases, ICMP errors, NAT RFC 4787/5382/5508 behaviours, IPv6) runnable against any engine | 1 | L | FW-03, INF-03 | todo |
| FW-08 | **gfw v2 on SFDP**: Gencore session plugin (tenants per zone, service chain: policy→dpi→steer→nat→log), session table sizing, timers, handoff | 4 | XL | DP-10, ADR-0003 | todo |
| FW-09 | gfw v2 ALGs (FTP, SIP, TFTP, PPTP), per-session logging, session limits, HA session export/import | 4 | L | FW-08 | todo |
| FW-10 | Cut-over: FW-07 parity, perf parity, migration of running configs to gfw v2 | 4 | M | FW-08, FW-09 | todo |

- FW-02 Acceptance: 10k-rule policy compiles in < 1 s; change of one rule touches only affected ACL; FW-07 suite green.

## DPI — gdpi plugin (nDPI)

| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| DPI-01 | nDPI packaging (libndpi .deb, pinned version), license compliance notes, ABI check in CI. 2026-11-26 (ADR-0031): nDPI 6.0 dual-licenses its TLS/QUIC/DNS/DHCP dissectors, so pinned 5.0 (LGPL throughout); `gencore-libndpi` .deb built unmodified with LGPL text and exact source reference (`dataplane/Dockerfile.plugins`, `scripts/build-plugins.sh`, CI job `build-plugins`). Open: ABI check, per-file licence audit for any 6.x cherry-pick | 2 | S | DP-01 | doing |
| DPI-02 | gdpi plugin core: feature-arc node ip4/ip6, per-worker bihash flow table, classify first N packets, buffer-metadata result, flow expiry. 2026-11-26 (ADR-0032): `dataplane/plugins/gdpi` out of tree against vpp-dev: ip4-unicast + ip4-output nodes after the ACL (inspected-once buffer mark), per-thread nDPI module + pool + bihash_16_8, classify until nDPI done or 32 packets, barrier expiry (120 s idle), CLI `gdpi enable/disable`, `show gdpi [flows]`; renderer programs it on the flowprobe interface set unless `security.dpi.disabled` (skips with a warning when VPP lacks the plugin). Measured in VPP: TLS.YouTube/NetFlix/Github/Zoom by SNI, HTTP.Wikipedia by Host, iperf3 6.4 Gbit/s on af_packet with gdpi on. Open: IPv6, buffer-metadata result (DPI-04). Multi-worker: 2026-11-26 lab (2 workers) showed the two directions on different threads, never classified; fixed with owner-thread handoff (ADR-0032 addendum) | 2 | L | DPI-01, DP-06 | doing |
| DPI-03 | Metadata extraction: app, category, SNI/hostname, JA4/JA3, nDPI risks, confidence; binary API + CLI + stats. 2026-11-26: app, category, host/SNI, risk bitmap, confidence in the flow entry and export; `gdpi.api` (`gdpi_enable_disable`, `gdpi_interface_dump`) with govpp binding (`agent/internal/vppapi/gdpi`, CRC checked in CI). Open: JA4/JA3, per-app stats segment counters, app summary over the API | 2 | M | DPI-02 | doing |
| DPI-04 | Policy integration: app objects in FW-01, app-aware allow/deny (mid-flow re-verdict), rate limit/DSCP via policer. 2026-11-26 stage 1 (ADR-0034): rules with apps compile to pending ACL entries plus gdpi segments (one ACL each, ACL plugin lookup contexts); gdpi re-verdicts each flow at classification with first-match semantics and drops blocked flows; `gdpi_app_rule_set`/`gdpi_app_policy_set` with readback, `show gdpi app-policy`; blocked flows recorded as `deny` in `flows`; commit fails without gdpi. Lab (DPDK, 2 workers): Wikipedia blocked by an app rule, GitHub passes. Demo A (`apps`: NetFlix blocked) and the UI Applications tab done. Per-rule block counts in `firewall.rule_hits` (`app_blocked`) and the Rules page, checked in the lab smoke test. Open: rate limit/DSCP per app, IPv6 | 2 | M | DPI-03, FW-02 | doing |
| DPI-05 | DPI records export: Gencore IPFIX enterprise IEs (PEN) or shm ring to agent; one record per flow at classification and at end. 2026-11-26 (ADR-0032 §3): one IPFIX record per classified flow via exporter 0 (domain 2, port 4740, enterprise IEs under the lab PEN); the agent joins it to flowprobe records by 5-tuple; `flows.app/app_category/sni/dpi_risks` filled in ClickHouse (Demo A `apps`). Open: end-of-flow record, real PEN (Q7) | 2 | M | DPI-03, TEL-02 | doing |
| DPI-06 | Custom app signatures (nDPI custom protocols file) managed from UI/Central; signature update pipeline | 3 | S | DPI-03 | todo |
| DPI-07 | Performance tuning & fuzzing (packet fuzz into nDPI boundaries), memory caps, bypass for unclassifiable after N packets. 2026-11-26: flow-owner handoff for multi-worker correctness (ADR-0032 addendum); classified in the lab with 2 workers. Open: handoff cost on real hardware (PERF), fuzzing, memory caps | 2 | M | DPI-02 | doing |

## IDS — Suricata integration (gsteer)

| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| IDS-01 | Suricata 8 packaging with DPDK support, pinned, systemd unit, EAL isolation (file-prefix), core pinning from hardware profile. 2026-11-26: `engines/suricata/build.sh` builds `gencore-suricata` 8.0.8 from the OISF tarball (signature checked against key B36F…E93A, SHA-256 pinned in `dataplane/VERSIONS`), af-packet capture, GPL text and source reference in the package. 2026-11-26: DPDK build (memif) done, systemd unit shipped (capture.env selects af-packet or DPDK). Open: core pinning from the hardware profile, CI job, binary size (34 MB, unstripped) | 2 | S | DP-01, OS-05 | doing |
| IDS-02 | gsteer plugin: per-zone-pair inspection mode (none/IDS/IPS), symmetric flow hash → N memif queue pairs, copy vs divert, return-path reinjection, fail-open/closed, health watchdog. 2026-11-26 stage 1 (ADR-0035): `dataplane/plugins/gsteer`, park and echo over a TAP pair (gc-ips0/gc-ips1, Suricata af-packet copy-mode ips): copies to Suricata, originals parked in a shared bihash with per-buffer claim tags and released by their echo, timeout = drop verdict, heartbeat health (300 ms), fail-open/closed (`security.ips_fail_closed`, Policy › Profiles), copy mode for IDS, per-interface modes on both arcs after ACL and gdpi; API `gsteer_interface_set/dump`, `gsteer_transport_set`, `gsteer_state_get`; agent: ids-mode zones steer copy, ips-mode inline, SPAN fallback without the plugin (inline refused), Suricata renders the TAP pair and restarts when VPP recreates it. Visibility: API `firewall.inspection`, readiness check `inspection` (fails while Suricata passes nothing, so Central sees the appliance degraded), metrics `gencore_inspection_healthy` and `gencore_inspection_packets_total{result}`, Threats page card. Lab: drop rule enforced, 1.73 Gbit/s fully inspected (manual) and 2.1 Gbit/s agent-managed with gdpi, fail-open/closed measured, heals after a VPP restart. Open: memif/DPDK transport (IDS-03), several queues, per-zone-pair rather than per-interface, `drop_on_severity`, IPv6, 100 ms fail-open | 2 | L | DP-06, FW-02 | doing |
| IDS-11 | Stage-1 IDS without gsteer (ADR-0033): SPAN of the inspected zones' interfaces into a `gc:ids` TAP in netns dataplane, Suricata af-packet, EVE to the agent; ids-mode IPS profiles on allow rules select zones (ips mode refused). 2026-11-26: renderer ops add/del-ids, add/del-mirror with readback (span dump), tests; Demo A `ids`: sqlmap UA, path traversal and TLS-to-blocklisted-SNI alerts in ClickHouse `ids_alerts`. 2026-11-26 later: `render.Suricata` engine renders `/etc/gencore/suricata/{suricata.yaml,threshold.config}` (HOME_NET = inspected zones minus source-NAT egress zones, profile suppressions, EVE to `telemetry.eve_socket`), validated with `suricata -T` (rule files staged; checked against 8.0.8), unit `gencore-suricata.service` shipped in the package (netns dataplane, USR2 reload). 2026-11-26 lab: agent-managed end to end on the KVM appliance (DPDK, 2 workers, renderers on): the commit renders and validates the config and starts the unit, and the smoke test's sqlmap and path-traversal requests reach the agent as alerts. Fixed on the way: `suricata -T` needs an existing log dir; a disabled engine whose unit is not installed failed the commit; a VPP restart recreates the TAP and af-packet stayed on the deleted one, so the agent now try-restarts Suricata when the TAP is recreated. Open: GSO-capable mirror TAP for virtual appliances, dedupe between two inspected zones | 2 | M | IDS-01, IDS-05 | doing |
| IDS-03 | Suricata DPDK memif capture config generator (N workers ↔ N memif), IPS copy-mode, mempool sizing; reload without packet loss. 2026-11-26 first step (ADR-0035 addendum): Suricata built with DPDK (Debian 24.11; memif PMD and ring mempool as explicit package deps), agent option `dataplane.ips.transport: memif` (memif pair on /run/vpp/gsteer.sock, `dpdk:` section, `capture.env` → `--dpdk`, pinned `worker_cpus` ≥ 2), transport switch replaces the pair. Lab: smoke test passes over memif, 2.96 Gbit/s inline vs 1.84 on TAP, heals after a VPP restart. Open: several queues/workers, mempool sizing, default once IDS-01 reserves CPUs, lossless reload | 2 | M | IDS-01, IDS-02 | doing |
| IDS-04 | Elephant-flow/app bypass: gdpi-driven and byte-count-driven bypass marking in gsteer; Suricata bypass events | 2 | M | IDS-02, DPI-03 | todo |
| IDS-05 | EVE consumer in agent: unix socket, schema mapping → ClickHouse `ids_alerts`, `dns/tls/http_events`, `fileinfo`; backpressure. 2026-11-16: `agent/internal/eve` (unix_stream listener, alert/DNS v2+v3/TLS/HTTP mapping with size limits, non-blocking pushes under AGT-05 policies, fuzzed). Open: `fileinfo` needs a schema v2 table; end-to-end check with Suricata 8 in the lab (IDS-01). 2026-11-26 (ADR-0036): alerts from the agent-managed Suricata go through a rotated file spool read from a cursor (no loss on agent restart, at least once); protocol events stay on the socket | 2 | M | AGT-05 | doing |
| IDS-06 | Rule management: sources (ET Open, abuse.ch, Gencore, custom upload), scheduled fetch, categories→profiles, enable/disable/drop conversion, suppression/threshold, rule validation (`-T`), reload | 2 | L | IDS-01 | todo |
| IDS-07 | Ruleset license audit automation: parse headers per release, record GPL SIDs, generate NOTICE | 2 | S | IDS-06 | todo |
| IDS-08 | IPS profiles attachable to firewall rules (FW-01), per-rule alert/drop policy, UI | 2 | M | IDS-06, FW-01 | todo |
| IDS-09 | Zero-copy Suricata capture module speaking VPP snort shm protocol (if PERF-04 misses target); upstream | 4 | XL | PERF-04 | todo |
| IDS-10 | Optional Zeek sensor on mirrored memif; logs → ClickHouse | 3 | M | IDS-02 | todo |

- IDS-02 Acceptance: Suricata crash → traffic continues (fail-open) or blocks (fail-closed) within 100 ms as configured; no VPP crash.

## TEL — Telemetry, flows, correlation
>
> 2026-11-13: TEL-04 done: `central/migrations/clickhouse/001_schema.sql` (14 tables, 2 MVs) validated against ClickHouse 26.10.3 by `tools/ch-validate.sh`.
| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| TEL-01 | VPP stats segment → Prometheus exporter + internal metrics API (interfaces, nodes, sessions, errors). 2026-11-16: `agent/internal/vppmetrics` (cached snapshot → `gencore_vpp_*` metrics on /metrics), `GET /api/v1/system/dataplane`, UI card. Open: session counters need gfw (FW-02); verification against a running VPP (CI runner / INF-03) | 1 | S | AGT-01 | doing |
| TEL-02 | IPFIX design: flowprobe L3/L4 config, Gencore PEN application (OPEN-Q7), IE registry doc, template versions | 1 | S | – | done |
| TEL-03 | Embedded IPFIX/NetFlow/sFlow collector in agent using GoFlow2 library; decode flowprobe + gdpi IEs; batch to ClickHouse. 2026-11-16: `agent/internal/ipfix` decodes IPFIX/NFv9 (flowprobe IEs, NAT IEs, Gencore IEs under a configurable PEN), joins session-context/app-metadata records on the 5-tuple and writes `gencore.flows` via AGT-05; fuzzed. 2026-11-25 (ADR-0029): end to end against VPP 26.10: export TAP into netns `dataplane` (reserved table), collector bound inside the netns, flowprobe on every data-plane interface except NAT outside, tx duplicates dropped, packets before their template held and replayed, sw_if_index→logical name from the renderer; real agent: 200 KB download through firewall and NAT recorded once per direction with inside addresses. Open: sFlow, IPv6 flows (flowprobe l2 variant), check against real ClickHouse (this dev VM's CPU cannot run it), production PEN (OPEN-Q7) | 1 | M | TEL-02, AGT-05 | doing |
| TEL-04 | ClickHouse schema v1: `flows`, `sessions`, `ids_alerts`, protocol event tables, `client_stats_1m` MVs, TTL/retention, compression codecs | 1 | M | – | done |
| TEL-05 | Identity sources: Kea lease events, VPP ARP/ND tables, RADIUS accounting listener, LDAP/AD user→IP (Phase 3), captive portal (Phase 5) → `client_identity`. 2026-11-16: Kea DHCPv4 lease source (`agent/internal/identity`, control-socket `lease4-get-all` polling, change-only rows plus hourly refresh, subnet → interface/VLAN/zone from the running config; rows verified against real ClickHouse). Open: VPP ARP/ND (needs AGT-03), RADIUS, LDAP, portal | 2 | M | ENG-04 | doing |
| TEL-06 | Correlation engine v1: join flows + DPI + alerts + NAT translations + identity into `sessions`; windowing, late data; stream to local CH or Central. 2026-11-16 (ADR-0013): incremental exactly-once INSERT…SELECT engine (`agent/internal/correlate`, migration 002 `ingested_at`), alert/identity/rule-name joins, idle close, persisted watermark; verified against real ClickHouse. Open: gfw session ids (FW-02), Central-side execution (CEN-06), capture refs, GeoIP | 2 | L | TEL-03, TEL-04, TEL-05, IDS-05 | doing |
| TEL-07 | Client analytics: per-client/user bandwidth, apps, destinations, risks, timeline; device fingerprinting (DHCP options, JA4, UA). 2026-11-16: `GET /api/v1/analytics/clients/{ip}` (upload/download totals and timeline with direction-aware attribution, top applications, top remote ends with SNI and GeoIP country/ASN, DPI risks, JA4, user agents, DHCP fingerprint, recent IDS alerts) and a client page in the appliance UI; verified against real ClickHouse. Open: per-user (not per-address) rollups, device-type classification from fingerprints | 2 | M | TEL-06 | doing |
| TEL-08 | GeoIP/ASN enrichment (DB-IP Lite / IPinfo Lite) with attribution, monthly update job. 2026-11-16: `pkg/geoip` (DB-IP Lite CSV/CSV.gz, range binary search, ~90 ns/lookup over 200 k ranges, hot reload keeping the last good data), public-address enrichment of `flows` country/ASN in the IPFIX collector, `gencore-agent geoip-update` (validated, atomic, falls back to last month), attribution on the system overview. Open: distribution through Central/TUF instead of direct download (CEN-05), country/ASN in explorers | 3 | S | TEL-03 | done |
| TEL-09 | Third-party flow ingestion in Central (routers/switches), sampling normalization, interface naming via SNMP (optional) | 3 | M | CEN-06 | todo |
| TEL-10 | Anomaly baselines (per client/app/zone EWMA + seasonal), alert rules, tunable | 3 | M | TEL-07 | todo |
| TEL-11 | Syslog/CEF/JSON export of alerts/logs; SIEM connectors. 2026-11-16: `agent/internal/syslogfwd` forwards audit entries and IDS alerts to `system.logging.remote` (RFC 5424 with structured data, CEF, JSON; UDP, TCP and TLS with octet counting; bounded drop-oldest queues; reconfigured on commit). Open: session export, vendor-specific connectors, the PEN in the SD-ID (Q7) | 3 | S | TEL-06 | done |

## CAP — Forensics and capture

| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| CAP-01 | gcap VPP node: capture profiles (zone pair/app/5-tuple filter/alert-triggered), snaplen, per-session ring for pre-alert window, memif ring out | 3 | L | FW-02, IDS-02 | todo |
| CAP-02 | capd: memif consumer, pcapng segment writer (NVMe, direct I/O), rotation, retention by size/time, encryption at rest option | 3 | M | CAP-01 | todo |
| CAP-03 | Capture index in ClickHouse (session ↔ file/offset/time), slice extraction API, download with filters | 3 | M | CAP-02, TEL-04 | todo |
| CAP-04 | UI: capture profiles, live/scheduled captures, session→pcap download, alert→pcap | 3 | M | CAP-03, UI-06 | todo |
| CAP-05 | Capture performance to 10 Gbps sustained; drop accounting | 4 | M | CAP-02 | todo |

## ENG — Engines/services packaging (separate processes)

| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| ENG-01 | FRR packaging + agent renderer (BGP, OSPF, BFD, route maps, prefix lists), vtysh/reload, state readback. 2026-11-16: renderer for BGP (v4/v6 families, MD5 via secrets) and OSPF areas/passive interfaces; packaging, BFD, route maps, readback open | 1 | L | DP-04 | doing |
| ENG-02 | Kea DHCPv4/v6 server & relay renderer; lease event hook → agent. 2026-11-16: DHCPv4 server renderer (pools, routers/DNS defaults from interface addresses, lease timers, reservations, lease_cmds hook, control socket); DHCPv6, relay (VPP DHCP proxy), lease events open | 1 | M | DP-04 | doing |
| ENG-03 | strongSwan + vpp-sswan: IKEv2 site-to-site, remote-access (EAP-MSCHAPv2/certs), dead-peer detection, SA readback. 2026-11-16: swanctl renderer (site-to-site and responder connections, route-based if_id for ipsecN, PSK from secrets as base64, DPD, quoted identities); certificates/EAP, vpp-sswan wiring (DP-07) and SA readback open | 1 | L | DP-07 | doing |
| ENG-04 | Unbound resolver renderer with RPZ-based DNS filtering lists, DoT upstream, per-zone views. 2026-11-16: renderer (listen addresses and ACLs from interfaces, RPZ via url+zonefile cache, forwarders incl. DoT/forward-host, cache sizing); per-zone views and dnstap open | 1 | M | DP-04 | doing |
| ENG-05 | Threat feed pipeline (abuse.ch, UT1 categories, Tor exits, bogons): fetch, verify, normalize, distribute to appliances; attribution | 2 | M | CEN-05 | todo |
| ENG-06 | chrony, LLDP, SNMPv3 (read-only) or Prometheus-only decision, syslog-ng/rsyslog forwarding | 1 | S | OS-01 | todo |

## AGT — gencore-agent

| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| AGT-01 | Agent skeleton: process model, logging, metrics, health endpoint, systemd integration, govpp connection management & VPP restart recovery | 0 | M | DP-01 | done |
| AGT-02 | Config store: schema-versioned JSON, candidate/running/startup, validate → commit (two-phase across renderers) → rollback on failure, history, diff, import/export, migrations | 1 | L | AGT-01 | done |
| AGT-03 | govpp renderer framework: desired-state reconciliation for interfaces, IPs, routes, VRFs, ACLs, NAT, tunnels; idempotent; readback & drift detection. 2026-11-25 (ADR-0026): `agent/internal/vpprender` core: compile (config + device port map → owned VPP state: device/af_packet/VLAN interfaces, MTU, MAC, admin state, DHCP client, VRF tables, addresses, linux-cp pairs, static routes; management port excluded; bonds/bridges reported unsupported), ordered diff (deletes before creates, children before parents, addresses off before a table change, tables removed last), renderer as configstore.Applier (dataplane.unavailable while VPP is down, resync after reconnect, drift repair with metrics and event hook); strict fake data plane; 400-step randomized convergence test. Same day: govpp adapter on bindings generated from our VPP 26.10 build (`tools/gen-binapi.sh`), own FIB source `gencore-static`, `gc:` tables, read-back-and-repeat reconcile, agent wiring (`dataplane.enabled/ports/drift_interval`, VPP first in the applier chain, connect hook, drift loop, `dataplane` health check); verified against real VPP 26.10 in `tools/vpp-dev` (live test 15/15 incl. fresh starts; real agent: commit applied in 138 ms, VPP restart healed, CLI changes repaired, untagged objects untouched). Open: ACL/NAT object kinds (FW-02/03), bonds and bridges (DP-05), lab run on DPDK NICs (LAB-01) | 1 | L | AGT-02, DP-06 | doing |
| AGT-04 | Renderers for FRR/Kea/Unbound/strongSwan/Suricata/systemd with validation (`-T` style dry-runs). 2026-11-16 (ADR-0011): `agent/internal/render` pipeline (staged dry-run validation, change-only atomic writes, reload/stop via systemd, restore on failed reload) with Kea, Unbound, FRR and strongSwan renderers. Open: Suricata, systemd units, state readback/drift, lab run with real binaries | 1 | L | AGT-03, ENG-01..04 | doing |
| AGT-05 | Telemetry pipeline framework: sources (stats, IPFIX, EVE, leases) → batcher → ClickHouse (local/remote) with disk-backed buffer and backpressure. Delivered 2026-11-15 (ADR-0010): `agent/internal/telemetry` with the ClickHouse HTTP sink, per-table policies, spill/replay, metrics, readiness and the device_health source; IPFIX/EVE/lease sources arrive with TEL-03/IDS-05/TEL-05 | 1 | M | AGT-01, TEL-04 | done |
| AGT-06 | Local API: REST (OpenAPI 3.1, generated from the route table) + WebSocket live streams; authn (local users with Argon2id, first-boot setup, API keys), authz (roles, matrix-tested), hash-chained audit log, TLS 1.3 listener. gRPC surface moved to AGT-07 (ADR-0009) | 1 | M | AGT-02 | done |
| AGT-07 | Central link: enrollment (token → mTLS cert), bidirectional gRPC stream (config push, telemetry, commands) reusing AGT-06 permissions, offline operation & reconciliation. 2026-11-16: enrolment and mTLS identity (CEN-02), config pull with commit-confirmed and drift reporting (CEN-04), telemetry through the gateway (CEN-06), offline operation (local store keeps running; reverts unconfirmed pushes). 2026-11-23 (ADR-0023): local override mode. It is device-local state set by an admin through the agent API or UI (System › Central page with link status). While on, Central configuration and update offers are not applied and stay pending, and the heartbeat carries the override. Central stores and shows it on the fleet table and device page, and warns before device and group deploys. Tested end to end on real binaries. Open: gRPC stream for commands and lower push latency | 2 | M | AGT-06, CEN-02 | doing |
| AGT-08 | Updater: RAUC bundle fetch (from Central or URL), verify, staged install, maintenance windows, rollback reporting. 2026-11-23 (ADR-0022 §6): `internal/updater` verifies every offer against the device's own TUF root (root chain followed), checks class, RAUC compatible, min agent version and downgrade, streams the artefact with length and SHA-256 checks, installs `os` via `rauc install` (reboot only if allowed and inside the window) and `geoip` (validated, atomic swap), reports progress, retries failed offers; heartbeat reports installed versions; end-to-end test with the real Central binary. Open: mark-good/rollback reporting after reboot (needs OS-03), standalone mirror-URL mode, ruleset/feed installers (IDS-06, ENG-05). The appliance updates page and operator reboot are done (UI-02, 2026-11-23) | 1 | M | OS-03, AGT-06 | doing |
| AGT-09 | Backup/restore (config + secrets, encrypted bundles, API + CLI), factory reset, named config snapshots | 1 | S | AGT-02 | done |
| AGT-10 | HA pair: peer discovery, config sync, VRRP orchestration, failover tests | 3 | L | DP-09, AGT-02 | todo |
| AGT-11 | Session sync for gfw v2 (SFDP export/import over dedicated link) | 4 | L | FW-09, AGT-10 | todo |

## UI — Web UI (React/TypeScript)

| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| UI-01 | Design system: tokens, components, dark/light, accessibility, i18n scaffold; ECharts wrappers | 1 | M | – | done |
| UI-02 | Setup wizard + system pages (interfaces, hardware profile, updates, backup, users, support bundle) — delivered 2026-11-14: setup wizard, login, API client, System area (overview, configuration/versions/diff/snapshots, users, API keys, backup/restore/factory reset, audit, account), UI embedded in the agent. Hardware profile (`GET /api/v1/system/hardware`) and support bundle pages added 2026-11-16; interfaces page is UI-03. 2026-11-23: Updates page (agent `GET /api/v1/system/updates`: installed versions per class, the update being applied with size, last outcome per offer, reboot pending since the last boot, the reason when updates are off; admin-only, audited `POST /api/v1/system/updates/reboot` refused while nothing is pending or an update runs) | 1 | M | UI-01, AGT-06 | done |
| UI-03 | Networking pages: interfaces/VLAN/bond, routing (static, BGP, OSPF), DHCP, DNS, VPN (IPsec, WireGuard). 2026-11-16: Network area editing the candidate through guarded JSON Patch — interfaces (L3 settings, VLAN add/delete), static routes, DHCP subnets/reservations, DNS resolver/RPZ, JSON editor for routing/VRF/bond/bridge/relay/VPN; per-row validation badges. Open: dedicated BGP/OSPF, bond/bridge and VPN forms | 1 | L | UI-02 | doing |
| UI-04 | Policy editor: zones, objects, rule table with drag/reorder, bulk edit, hit counters, search, NAT rules, commit/diff/rollback UX. 2026-11-16: Policy area (starter policy, rules with search/enable/up-down reorder/duplicate/edit, zones with single-owner interface moves, address and service objects with reference-safe delete, NAT rules, defaults), all as id/name-guarded JSON Patch on the candidate; commit/diff/rollback via System › Configuration. 2026-11-26: hit counters per rule and default action (FW-05). Open: drag-and-drop, bulk edit, app objects and schedules forms 2026-11-26: Applications tab (app objects: nDPI names and categories, reference-guarded delete) for the rule form's apps field (ADR-0034) | 1 | L | UI-02, FW-01 | doing |
| UI-05 | Dashboards v1: traffic, interfaces, top talkers/apps/countries, sessions, system health. 2026-11-16: live dashboard (throughput, volume, flows, active clients, alerts/blocked 24 h, traffic by zone, top apps/clients, recent alerts) from `GET /api/v1/analytics/dashboard` (`agent/internal/analytics`, fixed parameterised read-only ClickHouse queries, verified against a real server in CI); data-plane interfaces on System › Overview. Open: countries (TEL-08), sessions (TEL-06) | 1 | M | UI-01, TEL-04 | doing |
| UI-06 | Explorers: sessions, flows, clients/users timeline, IDS alerts with drill-down and pivoting. 2026-11-16: Threats (alert explorer with filters, detail, pivot to sessions) and Clients (client inventory with identity, sessions explorer with ip/port/app/zone/verdict/text filters, cursor paging) on `GET /api/v1/analytics/{alerts,sessions,clients}`; queries verified against real ClickHouse. Open: raw flow explorer, per-client timeline (TEL-07), saved views | 2 | L | TEL-06, TEL-07 | doing |
| UI-07 | Application control & IPS profile pages, threat feed status, rule tuning. 2026-11-26: Policy › Profiles: IPS profiles (security.ips_profiles) with mode Detect (ids) / Prevent (ips, gsteer, ADR-0035), categories, suppressed SIDs, drop_on_severity (marked not applied), reference-guarded delete. Open: applications page, threat feed status, rule tuning | 2 | M | DPI-04, IDS-08 | doing |
| UI-08 | Central mode: fleet overview, device groups, policy packages/templates, deploy wizard with preview/diff, firmware/ruleset rollout, IAM, audit. 2026-11-16 slice 1: separate `central.html` app on the shared design system, served by gencore-central; sign-in (password + TOTP step, SSO buttons), fleet table with online/approval/config/drift state, device page (approve, preview diff, validation problems, deploy, versions, redeploy), groups, enrolment tokens with one-time command; role-aware actions, restricted-admin notice. Slice 2: templates and policy packages editors (JSON with validation feedback), group and device assignment (variables, override patch), group page with group deploy results, users (create with scoped binding, disable, MFA reset, delete), audit log with paging and chain verification, role-aware navigation. 2026-11-23 slice 3 (CEN-05): Releases page (rollouts, published targets with upload state, repository roles with expiry warnings and the online key, setup guidance before init-release or the root install), new-rollout dialog (target, group scope, stage editor with soak, failure thresholds, maintenance window with days and IANA zone, reboot, downgrade; stage rules checked before submit), rollout page (stage progress, device counts, per-device state with reboot pending, safety settings, pause/resume for operators, confirmed cancel for admins, live refresh while active). Open: structured (form-based) policy editing in Central, OIDC provider and security settings pages | 2 | XL | CEN-03..05 | doing |
| UI-09 | Reports and alerting configuration pages | 3 | M | CEN-07 | todo |
| UI-10 | E2E test suite (Playwright), visual regression, accessibility audit | 2 | M | UI-04 | todo |

## CEN — Gencore Central (Go services)

| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| CEN-01 | Service skeleton, PostgreSQL migrations, API gateway, OpenAPI, deployment (compose + Helm). 2026-11-16: ADR-0014; `central/` single stateless binary, embedded checksummed migrations under an advisory lock, inventory/token/audit API from one route table (shared `pkg/openapi`), API tokens with auditor/operator/admin roles, hash-chained append-only audit; distroless image, compose (smoke-tested) and Helm chart (linted); CI `central-postgres` job | 2 | M | INF-02 | done |
| CEN-02 | Enrollment & inventory: internal CA, device certs rotation, groups, tags, health. 2026-11-16: ADR-0015; `gencore-central init-ca` (ECDSA P-256 device CA), enrolment tokens (single/limited use, expiry, group, auto-approve admin-only), manual approval, serial binding, admin reset; 90-day device certs (URI SAN), renewal at 2/3 lifetime with a previous-serial grace window; mTLS device listener checks device status and current serial on every call; heartbeat with versions and failing checks; `gencore-agent enroll`; end-to-end test against the real binary. Open: TPM-bound keys (needs LAB-01), enrolment anomaly alerts (CEN-07), CA key in HSM/KMS (INF-05) | 2 | M | CEN-01 | done |
| CEN-03 | IAM: users, roles/RBAC (scoped by device group), OIDC/SAML, TOTP/WebAuthn MFA, API keys, sessions. 2026-11-16 step 1 (ADR-0016): local users (Argon2id, DB-backed lockout, per-address rate limit), global and group-scoped role bindings enforced on every device/group/enrolment route, PostgreSQL sessions (cookie + CSRF or bearer; idle/absolute limits; revoked on password change or disable), TOTP with cross-replica replay guard and AES-GCM-sealed secrets, `require_admin_mfa`, last-admin protection, `create-user`. Step 2 (ADR-0017): OIDC federation (code + PKCE, state in PostgreSQL, sealed client secrets, JIT users by issuer/subject, bindings from group claims, IdP MFA via `amr` when trusted). 2026-11-23 (ADR-0024): WebAuthn security keys as a second factor (go-webauthn): self-service registration, list and password-confirmed removal, sign-in in two steps (password, then assertion) with challenges stored once-only in PostgreSQL, clone-warning refusal, admin MFA reset clears keys, compliance counts keys as MFA, Account security page in the UI (TOTP and keys, reachable while restricted). 2026-11-23 (ADR-0025): SAML 2.0 service provider (crewjam/saml): IdP metadata pasted by admins (entity ID, SSO URL, signing certificates with expiry shown), Central SP key pair generated once and sealed in PostgreSQL (signed AuthnRequests, encrypted assertions), SP-initiated only with requests stored once-only and bound to the browser by a cookie, signed responses with SHA-1 refused, transient NameIDs refused, JIT users with attribute mapping and group bindings, IdP MFA from authentication context, login page lists OIDC and SAML providers. Open: SAML single logout and SP key rotation, passwordless passkeys, attestation policy (FIDO MDS), IdP admin pages in the UI | 2 | L | CEN-01 | doing |
| CEN-04 | Policy & config service: shared objects, policy packages, templates with variables, per-device overrides, compile → device config, versions, diff, scheduled push, rollback, drift detection. 2026-11-16 (ADR-0018): templates and policy packages (revisioned), group/device assignment, typed tree-level variables, override merge patch, compile with the appliance validator, immutable device versions, preview/diff, device and group deploy, scheduled `not_before`, redeploy rollback; pull delivery on heartbeat with commit-confirmed, apply reports, content-hash drift. End-to-end test against a real agent config store. Open: shared object libraries across packages, secret distribution, staged/canary group rollout (CEN-05). AGT-07 local override is done (ADR-0023) | 2 | XL | CEN-02, FW-01 | doing |
| CEN-05 | Release service: GencoreOS bundles, rulesets, feeds, signatures; staged rollouts (canary %), maintenance windows. 2026-11-23 (ADR-0022): Central is a TUF mirror holding only the online roles; `gencore-central init-release` (sealed Ed25519 key), root install, verified metadata import (thresholds, rollback, expiry, one terminating delegation per class), automatic snapshot/timestamp re-signing, content-addressed artefact store, device-channel serving; rollouts with stable per-device buckets, stages with soak, failure thresholds with auto-pause, maintenance windows in IANA zones, pause/resume/cancel, per-device status; `gencore-release` CLI (init, add, remove, resign, rotate-online, publish, list); compose/Helm volume. Rollout pages in the Central UI (UI-08 slice 3, 2026-11-23). Open: PKCS#11 signer (SEC-02), step-up re-authentication for `allow_downgrade`, S3-compatible artefact store | 2 | M | CEN-02, INF-05 | doing |
| CEN-06 | Telemetry ingest at scale: gRPC streams/NATS, ClickHouse cluster schema (sharding/replication), 3rd-party flows. 2026-11-16 step 1 (ADR-0020): ingest gateway on the mTLS device listener (table allow-list, device_id stamped from the certificate, size and in-flight limits, retry-compatible statuses); agent `telemetry.via_central` sink; Central applies the ClickHouse schema at start-up (`internal/chmigrate`); end-to-end test on real PostgreSQL and ClickHouse. Step 2: correlation for gateway-fed devices runs in Central (`pkg/correlate` shared with the agent, watermarks in PostgreSQL, one leader replica by advisory lock, rule names from the deployed policy). Open: cluster schema (sharding/replication), NATS for large fleets, 3rd-party flow ingest, ingest benchmark (CEN-10) | 2 | L | CEN-01, TEL-04 | doing |
| CEN-07 | Alerting & reporting: rule engine, channels (email/webhook/syslog), scheduled PDF/CSV reports, templates. 2026-11-16 (ADR-0021): built-in rule kinds (device offline, config failed/drift, cert expiring, IDS alert volume from ClickHouse, denied requests), optional group scope, leader-elected evaluation with deduplicated firing/resolved transitions, channels webhook (HMAC-signed with timestamp), email (STARTTLS/implicit TLS, header-injection safe) and syslog, sealed secrets, retries, delivery history, test-fire; Alerts page. 2026-11-23: `local_override` rule kind (ADR-0023; fires when an appliance has refused Central changes for longer than N minutes, default one day; migration 011). Open: scheduled PDF/CSV reports and templates (UI-09), user-defined query rules | 3 | M | CEN-06 | doing |
| CEN-08 | Audit log (append-only, hash-chained), export; compliance views. 2026-11-16: append-only hash-chained log (CEN-01) plus filters (time, actor, action prefix, result), CSV (formula-injection safe) and NDJSON export with hashes, compliance summary (MFA coverage, non-expiring tokens, auto-approve tokens, drift, expiring certs, offline devices, 30-day changes/denials) with UI findings, SIEM forwarding of every entry via shared `pkg/syslogfwd` (targets as a shared setting, reloaded by every replica) | 2 | S | CEN-03 | done |
| CEN-09 | Multi-tenancy (MSSP) model & data isolation | 5 | L | CEN-03 | todo |
| CEN-10 | Scale test: 1,000 simulated agents, 200k flows/s ingest, policy push to 1,000 devices < 5 min. 2026-11-16: `gencore-fleetsim` (real agent client, in-memory applier); first results in `04-performance-targets.md` §Measurements (1,000 devices: enrol 3.2 s, push confirmed in two heartbeats, ≈ 2 min at the 60 s production heartbeat); 20-device CI smoke. Open: dedicated-hardware run, 200k flows/s ingest | 3 | M | CEN-04, CEN-06 | doing |

## PERF — Performance engineering

| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| PERF-01 | Benchmark framework: TRex profiles, NDR/PDR search, latency, result schema, report generator | 0 | M | LAB-02 | done |
| PERF-02 | Phase-1 targets validation (FW, NAT, IPsec, WG) and tuning guide | 1 | M | PERF-01, FW-03 | todo |
| PERF-03 | gdpi overhead measurement & optimization (prefetch, batching, flow table sizing) | 2 | M | DPI-02 | todo |
| PERF-04 | **Suricata over memif IPS benchmark** (decides IDS-09): throughput, latency, loss vs. workers | 2 | M | IDS-03 | todo |
| PERF-05 | 72 h soak with session churn; leak/crash detection | 2 | S | PERF-02 | todo |
| PERF-06 | GA targets validation incl. gfw v2, 100G, QAT; publish datasheet numbers | 4 | L | FW-10 | todo |

## QA — Quality

| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| QA-01 | Test strategy doc; unit/integration/e2e/perf/security pyramids; coverage gates | 0 | S | INF-02 | done |
| QA-02 | VPP plugin tests in VPP `make test` framework for gfw/gdpi/gsteer/gcap | 2 | M | FW-02 | todo |
| QA-03 | Conformance suites (FW-07) + VPN interop (strongSwan↔Cisco/Fortinet/Linux), routing interop (FRR↔other vendors) | 1 | L | FW-07, ENG-01, ENG-03 | todo |
| QA-04 | Upgrade/rollback matrix tests per release (N-2 → N) | 1 | S | OS-03 | todo |
| QA-05 | Chaos tests: process kills (VPP/Suricata/agent), NIC flaps, disk full, clock jumps | 3 | M | AGT-10 | todo |

## SEC — Security program

| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| SEC-01 | Threat models for data plane, agent API, Central, update path | 1 | M | – | done |
| SEC-02 | Key ceremony & signing policy (images, bundles, rules, containers) | 1 | S | INF-05 | todo |
| SEC-03 | Fuzzing harnesses for gfw/gdpi/gcap parsers & agent decoders (IPFIX, EVE); continuous fuzz job. Done so far (2026-11-23): 14 Go fuzz targets (IPFIX, EVE, config documents, backup bundles, secret refs, TOTP, password hashes, GeoIP CSV, ingest stamping, template substitution, syslog encoding, CSR parsing, TUF metadata import, TUF target fields), `tools/fuzz.sh` and the weekly `fuzz` CI job (5 min per target). Open: libFuzzer harnesses for the C plugins gfw/gdpi/gcap once they exist (DP-03+) | 2 | M | DPI-02 | doing |
| SEC-04 | Management-plane hardening: punt filters, nftables in LCP ns, TLS policy, lockout, CSP, secure headers. Done so far: TLS 1.3 only, lockout and per-IP rate limit, CSP/HSTS/secure headers, source CIDR filter (AGT-06), TOTP second factor with an admin enforcement policy (2026-11-16, ADR-0012). Open: VPP punt filters and nftables in the LCP namespace (need DP-06/OS-02) | 1 | S | AGT-06 | doing |
| SEC-05 | Secrets & encryption at rest (TPM where available), pcap encryption option | 3 | M | OS-10 | todo |
| SEC-06 | External penetration test + remediation | 4 | M | all | todo |
| SEC-07 | Vulnerability disclosure policy, CVE monitoring SLA operations | 3 | S | INF-04 | todo |

## DOC — Documentation & product

| ID | Title | Ph | Size | Depends | Status |
|---|---|---|---|---|---|
| DOC-01 | Docs site (static, versioned): admin guide, API reference (generated), release notes, HCL | 1 | M | AGT-06 | todo |
| DOC-02 | Third-party notices/NOTICE file generation from dependency register; About page attribution | 1 | S | INF-04 | todo |
| DOC-03 | Datasheet, architecture whitepaper, competitive positioning | 3 | M | PERF-02 | todo |
| DOC-04 | Entitlement/licensing system for Gencore product (offline-capable license files, feature flags) | 4 | M | CEN-05 | todo |
| DOC-05 | Support processes: tiers, SLA, support bundle intake, knowledge base | 4 | S | OS-08 | todo |

---

## Critical path (first 9 months)

LAB-01 → DP-01/DP-03 → DP-04/06 → AGT-02/03 → FW-01/02/03 → UI-04 → **M1** → DPI-02 →
IDS-02/03 → PERF-04 → TEL-06 → CEN-04 → **M2**.

## Immediate next tasks (can start without hardware)

INF-01, INF-02, INF-03, QA-01, OS-01, DP-01, AGT-01, TEL-02, TEL-04, FW-01 (model only), UI-01, SEC-01.
