# Delivery Plan: December 2026 onwards

Status: plan of record from 2026-12-09. It turns the open work of [03-tasks.md](03-tasks.md)
and the customer's requests of 2026-12-08/09 into an order of releases. The task list keeps
each task's deliverable and acceptance; this document decides the order, the gates and the
risks. Review it at every release, and when the customer's priorities change.

## 1. Starting point

- **Customer:**
  - one site, 0.0.2 on a VMware VM (VMXNET3);
  - installed with two hand patches to the installer;
  - in production as their Internet firewall.
- **Built since 0.0.2, not yet lab-checked:**
  - policing per rule, user and client (DP-08);
  - egress shaping with priority queues (DP-12);
  - alert-triggered capture (CAP-01..04);
  - alert-driven blocking (IDS-12);
  - users in flows (TEL-13);
  - denied-connection logging (FW-12);
  - PPPoE client (DP-13);
  - hairpin NAT;
  - live rates per interface and client (ADR-0064);
  - connection timeouts (ADR-0065);
  - manual blocks and the client page (ADR-0067);
  - VPN state and editing.
- **Waiting:**
  - the 72-hour soak verdict (ends 2026-12-10 19:20 UTC);
  - the CI VPP build with patch 0006.
- **Team:** the product owner and Claude. There is no reference hardware. Performance targets
  wait for the lab hardware (LAB-01).
- **Requests:** two customer feature lists plus individual requests. Each is mapped to a task
  in §6.

## 2. Planning principles

1. **The customer's site never runs untested code.** Every change reaches the site in a release
   that passed the release process ([09-release-process.md](09-release-process.md)): fresh
   install, upgrade from the site's version, lab checks.
2. **Validation debt first.** Features built but not lab-checked are checked and released before
   the next feature set starts.
3. **Foundations once.** The prerequisites of several features are built once, as their own
   tasks, and come first:
   - the network user directory;
   - the signed feed pipeline;
   - policy routing;
   - appliance services through tunnels;
   - service hardening.
4. **Security before exposure.** No service that network users can reach (PPPoE server, captive
   portal, VPN servers) ships without its SEC-08 checklist.
5. **Design before code.** Each feature starts with its ADR. User-facing services include a
   threat model.
6. **Limited work in progress.** At most one data-plane feature (C, VPP) and one
   management-side feature (agent, UI) are in progress at once. Work paused for a higher
   priority is stashed whole, never committed half-done.
7. **No stand-ins.** A requirement whose proper home is a later component waits for it rather
   than getting a throw-away version.

## 3. Definition of done (every feature)

A feature is done when all of these hold:

| Area | Requirement |
| --- | --- |
| Design | ADR accepted. For user-facing services: threat model, limits, failure behaviour (fail-open or fail-closed, stated) |
| Code | Policy or config model with validation and JSON schema. Agent renderer with drift repair. Data-plane changes in a plugin or a carried patch (patch README) |
| Security | RBAC on every endpoint. Audit for every change. Secrets only in the secret store. Input limits. Fuzzing of new parsers (SEC-03). SEC-08 checklist where it applies |
| Tests | Unit. API. UI. Live on the dev VPP with workers. Lab run. Upgrade from the previous release with the feature's config. Conformance suite still green |
| Operations | Metrics and logs. Support-bundle coverage. Behaviour on restart of VPP and of the agent |
| Docs | Admin guide. Release notes. OpenAPI. License register for any new component |
| Scale | The documented limit (sessions, entries, users) measured in the lab, or marked unverified until the hardware run |

## 4. Release train

Each release is installable fresh and upgrades from the one before; 0.0.3 also upgrades from
the site's hand-patched 0.0.2. Sizes follow the task list (S ≤ 1 week, M ≤ 3 weeks,
L ≤ 6 weeks of effort). Calendar weeks are indicative for the current team, not a commitment.

| Release | Theme | Scope (tasks) | Gate to ship | Indicative |
| --- | --- | --- | --- | --- |
| **0.0.3** | Stabilise what is built | Soak verdict (PERF-05). Lab checks of DP-08, DP-12 shaper, IDS-12, CAP-01..04 capture, TEL-13, FW-12, DP-13, FW-03 hairpin, ADR-0064/65/67 features, VPN state. CI VPP with patches 0002, 0003, 0006. QA-04 upgrade from hand-patched 0.0.2 on a VMware-like VM (VMXNET3 or e1000 in the lab, IOMMU narrower than 48 bits) | All lab checks pass. Fresh install and upgrade pass. Known issues listed | 1–2 weeks |
| **0.0.4** | Security baseline, queues | SEC-04 rest (punt filters, nftables in the LCP namespace). OS-06 sandboxing of every service. SEC-08 checklist. DOC-02 notices. **DP-16 Queues**. **FW-13 MAC objects** | Hardening tests (port scan from LAN and WAN shows only configured services). Queue accuracy within 5 % on the dev VPP and lab | 4–6 weeks |
| **0.0.5** | Subscribers (ISP) | **AGT-13 network user directory** (ADR). **DP-17 PPPoE server** (spike, then build). **DP-21 ISP management** (quotas, expiry, accounting, notices) | SEC-08 for PPPoE. Windows, Linux and MikroTik clients dial in. Quota and expiry actions. Session scale measured (target 1,000 sessions in the lab, unverified) | 8–10 weeks |
| **0.0.6** | Content control | **ENG-05 signed feed pipeline**. **DPI-09 URL categories** (60+), malware and adult lists. **TEL-14 web activity** | Feed signature and rollback tests. Blocking by SNI and DNS. Category of each record. License check of the list (UT1 CC BY-SA: attribution, list kept separate) | 6–8 weeks |
| **0.0.7** | Links | **DP-06 policy routing and ECMP** (ABF). **DP-18 multi-WAN** (health checks, failover, weights, NAT per link, policy by user or application) | Failover under 3 s. Weights within 5 %. Sticky per connection. Upgrade keeps single-WAN configs unchanged | 6–8 weeks |
| **0.0.8** | Access and reporting | **FW-15 access control and captive portal** (SEC-08). **TEL-15 reports and retention**. **FW-14 ARP and loop alerts** | Portal threat model and fuzzing. New device isolated until approved. Weekly report correct | 6–8 weeks |
| **0.0.9** | Remote access | **DP-15 appliance services through tunnels**. **DP-19 IKEv2** for the native clients. **DP-20 OpenVPN** | Native Windows, macOS, iOS and Android clients. OpenVPN Connect. SEC-08 for both | 6–8 weeks |
| later | By evidence | **DPI-10 TLS inspection**: only if DPI-09 proves insufficient, after a legal and privacy review | ADR approved by the owner | – |

The 0.1 milestone of the roadmap (Phase 1 exit) needs the hardware benchmarks (wave C). The
releases above are software-edition releases for the customer and keep the 0.0.x numbering
until then.

Not planned:
- **PPTP:** broken encryption, removed by Apple and deprecated by Microsoft. Passthrough to
  another server stays in FW-09.
- **WebVPN portals:** a leading source of firewall vulnerabilities. IKEv2, WireGuard and
  OpenVPN cover remote access.

## 4a. Work in progress before the wish lists

57 tasks were in progress (`doing`) on 2026-12-09, most of them built and with a named
remainder. None is dropped. Each remainder goes to one of five places:

1. **Into 0.0.3 (checked and released):**
   - PERF-05 soak;
   - lab checks of DP-08, DP-12, IDS-12, CAP-01..04, TEL-13, FW-12, DP-13, FW-03 hairpin;
   - the IDS-05 end-to-end check with Suricata 8;
   - the CI check of the VPP TTL-1 patch (ENG-01).
2. **Into the customer releases, as their prerequisites.** These remainders are the
   foundations the new features stand on, so they are finished there, not separately:

| Remainder | Goes with | Release |
| --- | --- | --- |
| SEC-04 nftables in the data-plane namespace, punt filters (CoPP is done, ADR-0041; the old "needs DP-06/OS-02" note is outdated, confirm at start) | security baseline, SEC-08 | 0.0.4 |
| SEC-03 libFuzzer harnesses for gfw and gdpi (gdpi grows with queues) | security baseline | 0.0.4 |
| FW-07 ACL-plugin session timeouts (stateful filtering without NAT keeps VPP defaults: the rest of the customer's "sessions stay" report, ADR-0065 follow-up) | queues release | 0.0.4 |
| TEL-05 VPP ARP/ND identity source | FW-13 MAC objects | 0.0.4 |
| TEL-07 per-user rollups | DP-21 ISP accounting | 0.0.5 |
| IDS-06 signed rulesets (TUF), AGT-08 ruleset and feed installers | ENG-05 feed pipeline | 0.0.6 |
| ENG-04 per-zone views | DPI-09 DNS category blocking | 0.0.6 |
| DPI-03 per-app counters and app summary, UI-07 applications page | DPI-09, TEL-14 | 0.0.6 |
| FW-03 several SNAT rules (pool selection), extra public addresses | DP-18 NAT per link | 0.0.7 |
| TEL-05 captive portal source | FW-15 | 0.0.8 |
| CEN-07 / UI-09 report engine and templates (one engine for appliance and Central) | TEL-15 | 0.0.8 |
| DP-07 / ENG-03 certificates, EAP, SA readback, DNS endpoints, QR codes | DP-19 IKEv2 remote access | 0.0.9 |

3. **Platform and quality track.** This runs alongside the releases, in the gaps of the
   management-side lane (§2.6). It ships in a release when it is ready, never holding a
   customer release back.
   - **GencoreOS image and A/B updates:** OS-01, OS-02 image profile, OS-03, OS-04 installer
     ISO and OVA, AGT-08 rollback reporting. This is the product's proper form: signed,
     immutable, rollback on failure. Target: a preview image after 0.0.5. A VMware OVA is the
     first build, because that is the site's platform.
   - **SEC-02 key ceremony and DOC-02 notices**, before the first image ships.
   - **Quality:**
     - UI-10 end-to-end tests: start in 0.0.4, then grow with each release;
     - QA-02 plugin tests: with every plugin change;
     - FW-07 packet-crafter cases.
   - **Smaller remainders, taken when the area is touched:**
     - UI-03 forms (BFD, route maps, VRF);
     - UI-04 drag-and-drop and bulk edit;
     - UI-05/06 countries and the raw flow explorer;
     - DPI-05 end-of-flow record;
     - DPI-02/CAP-01 IPv6 in gdpi;
     - IDS-11 GSO mirror;
     - TEL-03 sFlow and IPv6 flows;
     - ENG-02 DHCPv6 and relay.
4. **Parked, with the reason, until the condition changes:**
   - **Hardware-bound remainders (wave C):** DP-03, PERF-02..04, OS-07, FW-04 and DPI-07
     throughput, DP-12 on real NICs, IDS-01 core pinning. Parked because there is no
     reference hardware (owner decision). Measurements on the customer's VM are taken with
     their consent and marked as such.
   - **Central:** CEN-03..07, CEN-10, AGT-07 stream, UI-08. Parked because there is one
     customer, who runs standalone. Security fixes still go in. It resumes with a second site
     or a customer request.
   - **DP-05 LACP partner test:** on hold (owner decision). **DP-11 upstream submissions:** not
     done (owner decision: patches are carried).
5. **The session engine (FW-08, gfw v2), as its own decision.** Several remainders wait for it:
   - FW-05 live connections without NAT;
   - FW-06 SYN-flood and per-source session limits;
   - FW-09 ALGs;
   - TEL-06 session ids;
   - session sync for HA (AGT-11).

   It is the largest piece of work left. Its ADR and a spike on VPP's SFDP start after 0.0.6,
   so the design is settled before HA (AGT-10) and before the DoS work the customer's "DDoS
   protection" ultimately needs. Until then, DoS protection v1 (ADR-0041) stays as built.

## 5. Dependencies and critical path

```mermaid
graph LR
  R3[0.0.3 stabilise] --> SEC[SEC-04 / OS-06 / SEC-08]
  R3 --> DP16[DP-16 Queues]
  R3 --> FW13[FW-13 MAC objects]
  SEC --> AGT13[AGT-13 user directory]
  DP16 --> DP17[DP-17 PPPoE server]
  AGT13 --> DP17
  SEC --> DP17
  DP17 --> DP21[DP-21 ISP management]
  SEC --> ENG05[ENG-05 feed pipeline]
  ENG05 --> DPI09[DPI-09 URL categories]
  DPI09 --> TEL14[TEL-14 web activity]
  DPI09 -.-> DPI10[DPI-10 TLS inspection]
  R3 --> DP06[DP-06 policy routing]
  DP06 --> DP18[DP-18 multi-WAN]
  FW13 --> FW15[FW-15 access control / portal]
  AGT13 --> FW15
  SEC --> FW15
  DP15[DP-15 services via tunnels] --> DP19[DP-19 IKEv2]
  DP15 --> DP20[DP-20 OpenVPN]
  AGT13 --> DP19
  AGT13 --> DP20
```

- **Critical path to the customer's subscriber service:** 0.0.3 → security baseline → AGT-13 →
  DP-17 → DP-21.
- **Off the critical path:**
  - feeds → URL categories → web activity;
  - DP-06 → multi-WAN.

  These can move earlier if the customer ranks them higher (§8), without breaking prerequisites.

## 6. Customer requests mapped

| Request (2026-12-08/09) | State | Task / release |
| --- | --- | --- |
| Speed each second, per-client bandwidth | Done | ADR-0064, 0.0.3 |
| Dashboard clients, client page, history to 2 years | Done | e658a79, 91ac9eb, 0.0.3 |
| Close a client's sessions, block a client or user | Done | ADR-0067, 0.0.3 |
| WireGuard full tunnel, VPN state, peer editing | Done | 61fcff0, 0.0.3 |
| Sessions removed sooner | Done | ADR-0065, 0.0.3 |
| Queues per client | Planned | DP-16, 0.0.4 |
| Policies by MAC | Planned | FW-13, 0.0.4 |
| Unauthorised access blocking, network authentication | Planned | FW-15 (+ DP-17), 0.0.8 / 0.0.5 |
| Malicious and adult content blocking | Partial: DNS feeds today | DPI-09, 0.0.6 |
| URL database, 60+ categories | Planned | DPI-09, 0.0.6 |
| Internet history, web activity | Partial: sessions per client | TEL-14, 0.0.6 |
| Load balancing, failover, policy routing, ISP links | Planned | DP-06, DP-18, 0.0.7 |
| Bandwidth allocation, packet priority | Partial: limits and DSCP | DP-16 0.0.4. Priority queueing: DP-12 shaper (built) on the WAN, lab check in 0.0.3 |
| PPPoE server as MikroTik, ISP module (auth, rate, accounting, notices) | Planned | AGT-13, DP-17, DP-21, 0.0.5 |
| ARP spoofing, IP conflict, loop detection | Planned | FW-14, 0.0.8 |
| Reports, templates, retention over a year | Partial: 1 year of user stats | TEL-15, 0.0.8 |
| IKEv2, OpenVPN | Planned | DP-19, DP-20, 0.0.9 |
| SSL monitoring | Partial: SNI logged | DPI-10, later |
| PPTP, WebVPN | Declined (security) | – |

## 7. Risks

| Risk | Effect | Mitigation |
| --- | --- | --- |
| The site differs from the lab (VMware) | Installer and data-plane bugs found in the field (four on 0.0.2) | A VMware-like lab VM in QA-04. Support bundle from the site before each upgrade |
| Carried VPP patches (0002, 0003, 0006) | Rebase cost at each VPP upgrade | Patch README with tests per patch. DP-10 cadence. Upstream later |
| PPPoE server session hand-off unproven | DP-17 design could change | Spike first. ADR-0066 stays "proposed" until it passes |
| GPL components (pppd, rp-pppoe, OpenVPN) | License breach if linked | Separate processes only. Recorded in the license register before use |
| Feed licenses (UT1) | Redistribution terms | Check before ENG-05. List kept as data, attributed |
| Scale without hardware | Limits unknown for subscribers and sessions | Lab measurements on virtio. Marked unverified. Hardware run (wave C) |
| Two-person team | Breadth slows releases | WIP limit (§2.6). Releases cut by theme. Customer informed of the order |
| Features that face users widen the attack surface | Compromise from the LAN | SEC-08 gate, sandboxing, fuzzing. An external penetration test (SEC-06) before 1.0 |
| Personal data in history and reports | Privacy and legal exposure | Retention settings and audit of searches (as the NAT log does). TLS inspection only after review |

## 8. Decisions for the product owner

Settled by industry practice unless the owner decides otherwise:

1. **Order of the customer themes after queues:**
   1. subscribers (PPPoE, ISP);
   2. content;
   3. links;
   4. access and reports;
   5. remote access.

   Recommended because the customer named the PPPoE server and queues first. If content
   filtering or multi-WAN matters more to them, that lane moves ahead; the prerequisites stay.
2. **PPTP and WebVPN declined.**
3. **TLS inspection only after DPI-09, with a legal review.**

## 9. Next actions (this week)

1. After the soak ends (2026-12-10 19:20 UTC), read its verdict and run the 0.0.3 lab checks in
   the order of §4.
2. Confirm the CI VPP build with patch 0006. Build the release candidate.
3. Upgrade test from a hand-patched 0.0.2 on a VMware-like VM. Release 0.0.3 through the
   release process.
4. Start the 0.0.4 security baseline. Resume DP-16 from the stash in parallel (data-plane lane).
5. Move the remainders of §4a item 2 into their release's scope as each release starts.
