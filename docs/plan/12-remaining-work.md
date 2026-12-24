# Remaining Work: Roadmap Status

Date: 2026-12-24 (updated after CEN-03 was finished the same day). Read-only report from `03-tasks.md` (163 task rows), `11-delivery-plan.md`,
`02-roadmap.md`, `STATUS.md` and `OPEN-QUESTIONS.md`. Nothing in those files was changed.
Regenerate it rather than edit it by hand.

## 1. Summary

The task table has **163 tasks: 62 done, 61 doing, 39 todo, 1 blocked** (LAB-01). Each task
is placed in the milestone where `11-delivery-plan.md` names it. Tasks the plan does not name
go by their phase column (0 → Phase 0, 1 → M1, 2 → M2, 3 → M3, 4 → M4, 5 → 5+). Step 0 is the
0.0.3 release, which is still a candidate.

| Group | Tasks | Done | Doing | Todo | Blocked | Left |
| --- | --- | --- | --- | --- | --- | --- |
| Step 0 (0.0.3) | 4 | 0 | 3 | 1 | 0 | 4 |
| Phase 0 foundations | 12 | 9 | 0 | 2 | 1 | 3 |
| M1 / 0.1 | 57 | 32 | 19 | 6 | 0 | 25 |
| M2 / 0.5 | 48 | 16 | 30 | 2 | 0 | 32 |
| **M3 / 0.9 beta (current)** | 25 | 5 | 7 | 13 | 0 | **20** |
| M4 / 1.0 GA | 14 | 0 | 2 | 12 | 0 | 14 |
| Phase 5+ | 2 | 0 | 0 | 2 | 0 | 2 |
| Recurring (DP-10) | 1 | 0 | 0 | 1 | 0 | 1 |
| **Total** | **163** | **62** | **61** | **39** | **1** | **101** |

Work has moved on to M3 (TEL-15, FW-14 and FW-15 are done; DP-20 is built), but no earlier
milestone is closed. Most "doing" tasks in M1 and M2 are built. What they still need is a lab
check, a hardware measurement or a short list of open items. The M3 work that has not started
is HA (AGT-10, DP-09, QA-05), Central reports (UI-09, CEN-07), the anomaly and third-party flow
work (TEL-09, TEL-10), and security and docs (SEC-05, SEC-07, DOC-03, OS-09, DPI-06, IDS-10,
DPI-08). M4 has not started. Its core is the session engine (FW-08..10, AGT-11), an estimated
22 sessions.

## 2. Tasks not done, by milestone

"Left" is taken from the task's own notes ("Open:", "Next:", "Left:"). "All" means the task
has not started.

### M3 / 0.9 beta (20 left)

| ID | Title | Status | Size | Left |
| --- | --- | --- | --- | --- |
| DP-20 | OpenVPN server as a separate process | doing | M | OpenVPN Connect on Windows and Android against an appliance (lab or site) |
| CEN-07 | Central alerting and reporting | doing | M | Scheduled PDF/CSV reports and templates (with UI-09); user-defined query rules |
| UI-09 | Reports and alerting configuration pages | todo | M | All |
| TEL-09 | Third-party flow ingestion in Central | todo | M | All |
| TEL-10 | Anomaly baselines and alert rules | todo | M | All |
| AGT-10 | HA pair: discovery, config sync, VRRP, failover | todo | L | All |
| DP-09 | VRRP with interface tracking | todo | S | All |
| QA-05 | Chaos tests (process kills, NIC flaps, disk, clock) | todo | M | All; needs AGT-10 |
| SEC-05 | Secrets and encryption at rest, pcap encryption | todo | M | All (also closes CAP-02's open item) |
| SEC-07 | Vulnerability disclosure policy, CVE monitoring SLA | todo | S | All |
| OS-09 | Cloud images (AWS, Azure, GCP) with cloud-init | todo | M | All; OPEN-Q11 (at GA or later) |
| DOC-03 | Datasheet, whitepaper, positioning | todo | M | All; datasheet numbers need PERF-02 (hardware) |
| CAP-01 | Capture profiles and pre-alert ring in gdpi | doing | L | Lab check of alert-triggered capture with Suricata; IPv6 with gdpi |
| CAP-02 | capd pcapng writer | doing | M | Encryption at rest (SEC-05) |
| CAP-03 | Capture index and slice download | doing | M | `sessions.capture_ref` not filled |
| CAP-04 | Capture UI | doing | M | No open item in its notes |
| DPI-06 | Custom app signatures from UI and Central | todo | S | All |
| IDS-10 | Optional Zeek sensor | todo | M | All |
| DPI-08 | Gencore TLS/QUIC/DNS/DHCP metadata extractors | todo | L | All (phase 3; not named in the delivery plan) |
| CEN-10 | Central scale test (1,000 agents) | doing | M | Dedicated-hardware run, 200k flows/s ingest (phase 3; not named in the plan) |

### M4 / 1.0 GA (14 left)

| ID | Title | Status | Size | Left |
| --- | --- | --- | --- | --- |
| FW-08 | gfw v2 session plugin on SFDP | todo | XL | All |
| FW-09 | gfw v2 ALGs, per-session logging, limits, HA export | todo | L | All |
| FW-10 | Cut-over to gfw v2 | todo | M | All |
| FW-05 | Session visibility | doing | M | Non-NAT live connections and per-connection deny logs (FW-08); hit history in ClickHouse |
| FW-06 | DoS protection | doing | M | SYN-flood and per-source session limits (needs FW-08) |
| FW-11 | CGNAT port blocks per subscriber | todo | L | All |
| AGT-11 | Session sync for gfw v2 | todo | L | All |
| IDS-09 | Zero-copy Suricata capture module | todo | XL | All; only if PERF-04 misses its target |
| CAP-05 | Capture at 10 Gbit/s sustained | todo | M | All; hardware |
| PERF-06 | GA targets validation, datasheet numbers | todo | L | All; hardware |
| SEC-06 | External penetration test and remediation | todo | M | All; external party |
| OS-10 | UEFI Secure Boot and TPM2-sealed `/data` | todo | L | All |
| DOC-04 | Entitlement and licensing system | todo | M | All |
| DOC-05 | Support processes | todo | S | All |

### Phase 5+ and recurring (3 left)

| ID | Title | Status | Size | Left |
| --- | --- | --- | --- | --- |
| DPI-10 | TLS inspection | todo | L | All; after legal and privacy review |
| CEN-09 | Multi-tenancy (MSSP) | todo | L | All |
| DP-10 | VPP upgrade cadence | todo | S | Recurring |

### Carried over: Step 0 (0.0.3, 4 left)

| ID | Title | Status | Size | Left |
| --- | --- | --- | --- | --- |
| DP-13 | PPPoE WAN client | doing | M | Lab run (VLAN uplink, reconnect after server restart); ISP DNS for the resolver; dial-on-demand |
| TEL-13 | User identity in flows | doing | M | Lab check with RADIUS accounting from the client VM |
| IDS-05 | EVE consumer in the agent | doing | M | `fileinfo` table (schema v2); end-to-end check with Suricata 8 in the lab |
| QA-04 | Upgrade and rollback matrix per release | todo | S | Per release (0.0.3 candidate upgrade passed 2026-12-16) |

### Carried over: Phase 0 (3 left)

| ID | Title | Status | Size | Left |
| --- | --- | --- | --- | --- |
| LAB-01 | Procure the physical lab | blocked | M | No hardware will be bought (OPEN-Q2) |
| LAB-02 | TRex install and profiles | todo | S | All; needs LAB-01 |
| LAB-03 | Out-of-band management, PXE | todo | S | All; needs LAB-01 |

### Carried over: M1 / 0.1 (25 left)

| ID | Title | Status | Size | Left |
| --- | --- | --- | --- | --- |
| OS-01 | mkosi GencoreOS image | doing | M | Its "Next" items are reported done in STATUS (see §5); likely closable |
| OS-06 | systemd hardening of all services | doing | S | Agent step A (capability bound), step B privilege separation |
| OS-07 | Hardware compatibility list, NIC matrix | todo | S | All; hardware |
| DP-03 | Baseline benchmarks | todo | M | All; hardware |
| DP-05 | L2 features | doing | M | LLDP, filtering bridge, physical LACP check (on hold, no budget) |
| DP-11 | Upstream contributions process | todo | S | All |
| DP-18 | Multi-WAN | doing | L | Step 5: lab acceptance with two WANs |
| DP-19 | IKEv2 remote access | doing | M | Four native clients on the lab; RADIUS users; user certificates |
| FW-02 | gfw compiler | doing | L | ACL size reduction for large source-zone sets; dynamic-route zones |
| FW-03 | NAT compiler | doing | M | Static 1:1 and extra public addresses, NAT64, several SNAT rules, session limits |
| FW-13 | MAC address objects | doing | S | Lab check with a DHCP client changing lease |
| TEL-01 | VPP stats exporter | doing | S | Session counters (gfw); check against a running VPP |
| TEL-03 | IPFIX collector | doing | M | sFlow, IPv6 flows, real ClickHouse check, production PEN (Q7) |
| ENG-01 | FRR renderer | doing | L | General route maps, BFD for OSPF |
| ENG-02 | Kea renderer | doing | M | Notes say DHCPv6, relay, lease events (partly built since; see §5) |
| AGT-03 | govpp renderer framework | doing | L | ACL/NAT object kinds, bridges, lab run on DPDK NICs (LAB-01) |
| AGT-04 | Engine renderers | doing | L | Suricata, systemd units, readback/drift, lab run with real binaries |
| UI-05 | Dashboards v1 | doing | M | Countries (TEL-08, done), sessions (TEL-06) |
| INF-06 | Nightly performance CI on the physical lab | todo | M | All; hardware |
| PERF-02 | Phase-1 targets validation | todo | M | All; hardware |
| QA-03 | Conformance and VPN/routing interop | todo | L | All; needs third-party devices |
| SEC-02 | Key ceremony and signing policy | doing | S | The ceremony itself (owner, Q20) |
| SEC-04 | Management-plane hardening | doing | S | Lab check (port scan of WAN, LAN, management; lockout recovery) |
| SEC-08 | Hardening of network-facing services | doing | M | Agent privilege (OS-06 A/B), Suricata profile |
| DOC-01 | Docs site | doing | M | No open item in its notes; versioned site not described as built |

### Carried over: M2 / 0.5 (32 left)

| ID | Title | Status | Size | Left |
| --- | --- | --- | --- | --- |
| DP-08 | Policing per rule, application, user | doing | M | Lab probe (one TCP flow at short round trips) |
| DP-12 | Egress shaping, priority queues | doing | L | Measurement on real NICs (per core); ECN |
| DP-16 | Queues per client | doing | M | Lab check |
| DP-17 | PPPoE server | doing | L | Lab with Windows and MikroTik clients, rate within 5%; dataplane CI of patch 0009 |
| FW-04 | FQDN and geo-IP objects | doing | M | Throughput with large ACLs on hardware |
| FW-12 | Denied-connection logging | doing | M | Lab check (STATUS: lab-checked 2026-12-07; see §5) |
| DPI-01 | nDPI packaging | doing | S | ABI check; licence audit for any 6.x cherry-pick |
| DPI-02 | gdpi plugin core | doing | L | Buffer-metadata result; IPv6 client rates, queues, multi-WAN |
| DPI-04 | Application policy integration | doing | M | Rate limit and DSCP per application |
| DPI-05 | DPI records export | doing | M | Real PEN (Q7); export cost (PERF-04) |
| DPI-07 | gdpi tuning and fuzzing | doing | M | Handoff cost on hardware, fuzzing, memory caps |
| DPI-09 | URL category filtering | doing | L | Lab check with real sites |
| IDS-01 | Suricata 8 packaging | doing | S | Core pinning from the hardware profile, CI job, binary size |
| IDS-02 | gsteer plugin | doing | L | IPv6 inline in the lab with Suricata |
| IDS-03 | Suricata memif config generator | doing | M | Throughput per thread count (PERF-04), mempool sizing, lossless reload |
| IDS-11 | Stage-1 IDS via SPAN | doing | M | GSO-capable mirror TAP; dedupe between two inspected zones |
| IDS-12 | Alert-driven blocking | doing | M | Lab check, cut within 1 s (STATUS: lab-checked; see §5) |
| TEL-05 | Identity sources | doing | M | LDAP (portal now exists via FW-15) |
| TEL-06 | Correlation engine v1 | doing | L | gfw session ids, Central-side execution, capture refs, GeoIP |
| TEL-07 | Client analytics | doing | M | Classification in the clients list; DHCP option rules (DPI-08); OUI makers (Q22) |
| TEL-14 | Web and e-mail activity | doing | M | E-mail metadata from EVE; fleet-wide web report; unlisted categories |
| ENG-04 | Unbound renderer | doing | M | Per-zone views, dnstap |
| ENG-05 | Threat feed pipeline | doing | M | Domain/URL feeds; Tor exits after licence check; production feeds key (SEC-02) |
| AGT-07 | Central link | doing | M | gRPC stream for commands; lower push latency |
| UI-06 | Explorers | doing | L | Saved views shared across browsers |
| UI-08 | Central mode UI | doing | XL | Form-based policy editing in Central; OIDC and security settings pages |
| CEN-04 | Policy and config service | doing | XL | Shared object libraries across packages; staged/canary group rollout |
| CEN-05 | Release service | doing | M | PKCS#11 signer (SEC-02), step-up re-auth for `allow_downgrade`, S3 store |
| CEN-06 | Telemetry ingest at scale | doing | L | NATS for large fleets; third-party flows (TEL-09); ingest benchmark (CEN-10) |
| PERF-03 | gdpi overhead measurement | todo | M | All; hardware |
| PERF-04 | Suricata memif IPS benchmark | todo | M | All; hardware; decides IDS-09 |
| PERF-05 | 72 h soak | doing | S | Hardware run (virtual-lab verdict passed 2026-12-15) |

## 3. Blocked on things outside the code

**Virtual lab (available, needs an operator run):**
- 0.0.3 release: the candidate has passed the fresh-install and upgrade tests. Tagging and
  delivery wait for the owner.
- Lab checks still open:
  - DP-13: VLAN uplink, reconnect;
  - TEL-13: RADIUS accounting;
  - IDS-05: end to end with Suricata 8;
  - DP-16, DP-17, DP-18: two WANs;
  - FW-13: lease change;
  - SEC-04: port scan;
  - DPI-09: real sites;
  - FW-14: arpspoof run;
  - FW-15: phone through the portal on an appliance;
  - CAP-01: alert-triggered capture;
  - IDS-02: IPv6 inline;
  - DP-08: short-RTT probe.

**Client devices (lab or customer site):**
- DP-20: OpenVPN Connect on Windows and Android.
- DP-19: the built-in IKEv2 clients on Windows, macOS, iOS and Android.
- DP-17: Windows and MikroTik PPPoE clients.

**Customer site (VMware):**
- Upgrade of the hand-patched 0.0.2 to 0.0.3.
- The OVA has only been booted on QEMU's pvscsi/vmxnet3, not on ESXi (STATUS 2026-12-23).

**Hardware (LAB-01):** OPEN-Q2 was resolved on 2026-11-26: no reference hardware will be
bought. These tasks have no path as written:
- LAB-01..03, DP-03, OS-07, INF-06;
- PERF-02..06, CAP-05, IDS-09 (decided by PERF-04);
- the hardware parts of DP-12, FW-04, DPI-07, AGT-03, CEN-10 and DP-05 (physical LACP: no
  budget).

**CI runs:**
- the dataplane build of patch 0009 (DP-17);
- the rerun after the gdpi changes (IDS-04 entry);
- DP-13's CI build of patches 0002/0003. The row lists it as open, but other docs say it passed
  (see §5).

**Third parties:**
- SEC-06: external penetration test.
- QA-03: interop with Cisco, Fortinet and other vendors' devices.

**Product-owner decisions (OPEN-QUESTIONS):**
- Q20: release key ceremony. Holds SEC-02, the production feeds key (ENG-05) and the PKCS#11
  signer (CEN-05).
- Q12, Q13: HSMs and root officers.
- Q7: IANA PEN, deferred. Affects DPI-05 and TEL-03.
- Q11: cloud images (OS-09).
- Q22: IEEE OUI listing (TEL-07).
- Q21: public update server.
- Q10: Spamhaus terms.
- Q4, Q5, Q6, Q8, Q9: general.

## 4. Effort estimate (rough)

**Conversion:**
- 1 working session for S, 2 for M, 4 for L, 8 for XL.
- Todo and blocked tasks count at their full size.
- Doing tasks count at a quarter of their size, because what is left is mostly lab checks and
  the short open lists above.

This is a rough estimate, not a commitment.

| Group | Todo/blocked (full) | Doing (¼) | Sessions |
| --- | --- | --- | --- |
| Step 0 | 1 | 1.5 | ~2.5 |
| Phase 0 | 4 | 0 | 4 |
| M1 | 12 | 10.75 | ~23 |
| M2 | 4 | 21.25 | ~25 |
| M3 | 27 | 4 | ~31 |
| M4 | 45 | 1 | ~46 |
| Phase 5+, recurring | 9 | 0 | 9 |
| **Total** | **101** | **38.5** | **~139** |

- About 29 of these sessions are hardware-bound and cannot start without LAB-01:
  - LAB-01..03, DP-03, OS-07, INF-06;
  - PERF-02..04, PERF-06;
  - CAP-05, IDS-09.
- **M3 software-complete** needs about 70 sessions: the M3 work plus the software remainders
  of Step 0, M1 and M2, without the hardware tasks.
- The M4 session engine (FW-08..11, AGT-11) is about 22 sessions.
- If every doing task counted at its full size, the total would be about 260 sessions.

## 5. Inconsistencies noticed (not fixed)

1. **Lab-checked or still open?** `11-delivery-plan.md` §1 and the STATUS snapshot say FW-12,
   IDS-12, DP-08, DP-12, FW-03 hairpin and CAP-01..04 were lab-checked on 2026-12-07. In
   `03-tasks.md`, FW-12 and IDS-12 still read "open: lab check after the soak".
2. **Delivery plan §6 is stale** compared with the task table:
   - TEL-15 is "Partial" there but done in the table;
   - FW-14 is "Built" there but done;
   - FW-15, AGT-13, DP-21 and DP-17 are "Planned" there but done or doing;
   - DP-20 is "Planned" there but doing;
   - DP-16 is "stashed" there but built.
   §1 ("Waiting") and §9 (next actions) still describe 2026-12-09.
3. **The STATUS "Current snapshot (2026-12-08)" is stale.** It still says "Phase 0", ADRs
   0001–0060 and 0.0.1 delivered. The log now reaches ADR-0113, and the site runs 0.0.2.
4. **Doing rows whose open notes look already done** (by STATUS or other rows):
   - OS-01: its "Next" items (ClickHouse in the image, GRUB reading `gencore/cmdline`, slot B,
     the login-prompt line) are all reported done on 2026-12-23;
   - ENG-02: the DHCPv6 server and the relay forms were built (DP-06, UI-03);
   - UI-05: it waits on TEL-08, which is done;
   - UI-08: the sign-in provider pages were built (b47814f);
   - TEL-05: the portal exists (FW-15);
   - FW-02: two of its open items, FW-07 and FW-04 FQDN/geo, are done;
   - IDS-02: its "several queues" item is done in IDS-03 (ADR-0099);
   - DP-19: directory users were admitted on 2026-12-23;
   - AGT-03: bonds are done;
   - CAP-01: IPv6 capture came with ADR-0098;
   - DPI-07: the fuzzing came with SEC-03;
   - DP-05: LLDP may be covered by ENG-06, which is done;
   - CAP-04 and DOC-01: no open item is listed at all.
5. **QA-04** is `todo`, but STATUS on 2026-12-16 records its upgrade test passing on the 0.0.3
   candidate.
6. **DP-13** lists "CI build with patches 0002 and 0003" as open. The STATUS snapshot and the
   delivery plan §1 say that CI build passed.
7. **Phase column and delivery-plan milestone disagree:**
   - phase 1 in the table, M2 in the plan: DP-16, DP-17, DPI-09, AGT-13, ENG-04;
   - phase 2, M1: DP-19;
   - phase 2, M3: DP-20, FW-14, FW-15, TEL-15;
   - phase 3, M4: FW-11;
   - phase 3, Phase 5+: DPI-10;
   - phase 1 or 2, M4: FW-05, FW-06.
   DPI-08, CEN-09, CEN-10, DP-05, DP-11, INF-06 and QA-03 are not named in the delivery plan
   at all.
8. **Broken rows:** five rows carry dated notes inside the phase cell (OS-06, DP-07, DP-15,
   DP-19, ENG-03). This breaks the `ID | Title | Ph | Size | Depends | Status` layout.
9. **LAB-01** is "blocked" on OPEN-Q2, but Q2 was resolved: no reference hardware will be bought.
   The roadmap and the delivery plan still say "when LAB-01 arrives".
10. **OPEN-QUESTIONS:**
    - number 20 is used twice: the resolved "Q20: the name …", which reads like Q6, and the
      open Q20 key ceremony;
    - Q6 (branding) is still open although the resolved entry confirms the name;
    - Q17 says PPPoE is not supported (DP-13 is built);
    - Q19 (scheduled reports) is answered by TEL-15.
11. **Done with lab runs open:** FW-14 and FW-15 are marked done, but their lab runs are still
    open (the FW-14 arpspoof run; the portal not yet run on an appliance). The definition of
    done (delivery plan §3) requires a lab run.
