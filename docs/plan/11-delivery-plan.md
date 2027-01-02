# Delivery Plan: December 2026 onwards

Status: plan of record from 2026-12-09. §1, §4–§6, §8 and §9 brought up to date on 2026-12-31
(states and the TLS decision; the order and the gates are unchanged). **The roadmap
([02-roadmap.md](02-roadmap.md)) stays the backbone**: phases and milestones M1 (0.1) to M4
(1.0) keep their order. Customer requests are embedded in the phase whose components they
belong to. The task list keeps each task's deliverable and acceptance; this document decides
the order, the gates and the risks; [12-remaining-work.md](12-remaining-work.md) counts what is
left, generated from the task list. Review it at every milestone.

## 1. Starting point

- **Customer:** one site, 0.0.2 on a VMware VM (VMXNET3), installed with two hand patches to
  the installer, in production as their Internet firewall. The customer is Gencore's own
  tester for now (owner, 2026-12-29).
- **Releases:**
  - 0.0.3 released 2026-12-31 (tag `v0.0.3` on `release-0.0.3`): fresh install, upgrade from
    the site's hand-patched 0.0.2 on a VMware-like VM (QA-04), HA failover, smoke test and
    feature checks passed on the lab;
  - 0.0.4 released 2026-12-31 (tag `v0.0.4`): TLS inspection (DPI-10, ADR-0181, ADR-0182);
    fresh install, upgrades from 0.0.3 and from the site's hand-patched 0.0.2, feature, TLS and
    HA checks passed on the lab.
- **Built:** M1 to M3 are largely built, and most of M4's session engine (FW-08..11, AGT-11)
  is too; what is left is mostly lab, device and hardware runs (§9, `12-remaining-work.md`).
- **Team:** the product owner and Claude. There is no reference hardware, and none will be
  bought (OPEN-Q2, resolved 2026-11-26). Performance targets are measured in the KVM lab and
  marked unverified; the hardware-bound tasks (LAB-01) wait for an owner decision.
- **Requests:** two customer feature lists plus individual requests. Each is mapped to a task
  in §6.

## 2. Planning principles

0. **The roadmap is the plan; requests are embedded, not inserted.** A customer request becomes
   a task in the phase where its prerequisites and its component live. It does not start a
   new line of work ahead of the phase. A request may move earlier only inside its phase,
   never past an unfinished prerequisite.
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
6. **Limited work in progress, two lanes.** At most one data-plane feature (C, VPP) and one
   management-side feature (agent, UI, OS) are in progress at once. Each lane takes its next
   item in phase order. Work paused for a higher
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

## 4. The plan by milestone

Phases overlap today: much of Phases 1 and 2 was built in the virtual lab before the hardware
(roadmap, "Where we are"). The order below closes them in sequence. Hardware-bound exit
criteria (benchmarks, NIC matrix) wait for hardware (LAB-01, none planned) and do not hold
back the next phase's software work. A milestone is "software-complete" when everything else in it is done.

Customer requests are in **bold** with the request in brackets.

### Step 0: release 0.0.3, stabilise what is built (done 2026-12-31)

Already Phase 1 and 2 work, checked and shipped in 0.0.3:

- PERF-05 soak verdict;
- the open lab checks of §1: TEL-13 with RADIUS accounting, DP-13 VLAN uplink and reconnect,
  alert-triggered capture, IDS-05 with Suricata 8, and the features since 0.0.2 (ADR-0064,
  0065, 0067, VPN state);
- the release feature checks (`tools/lab/feature-checks.sh`) again on the release candidate,
  so the 2026-12-07 results hold for the code that ships;
- CI VPP with patches 0002, 0003, 0006 (done 2026-12-09) and the TTL-1 patch (ENG-01);
- QA-04 upgrade from the site's hand-patched 0.0.2 on a VMware-like VM.

### M1 / 0.1 MVP routing firewall: close the software scope

| Area | Roadmap work | Embedded customer request |
| --- | --- | --- |
| Hardening | SEC-04 rest (nftables in the data-plane namespace, punt filters), OS-06 sandboxing, **SEC-08** checklist, DOC-02 notices, SEC-02 key ceremony | – |
| L3 | DP-06 (VRF, ECMP, uRPF, ABF policy routing) | **DP-18 multi-WAN** (load balancing, failover, policy routing, ISP links): ABF and ECMP are DP-06 |
| Policy | FW-01/FW-02 objects, FW-07 remainders (ACL session timeouts, packet crafter), UI-04 forms | **FW-13 MAC objects** (policies by MAC) |
| VPN | DP-07/ENG-03: remote access with EAP and certificates, SA readback, DNS endpoints, QR codes | **DP-15** (services through tunnels), **DP-19 IKEv2 remote access** (native clients): ENG-03 already scopes remote access |
| OS | OS-01..04 GencoreOS image, A/B updates, installer ISO and OVA (VMware first: the site's platform), AGT-08 rollback reporting, OS-05 profiles | – |
| Engines, UI | ENG-06 chrony/LLDP/SNMP, UI-03 forms (BFD, route maps, VRF), DOC-01 | – |
| L2, quality | DP-05 remainders (filtering bridge), DP-11 upstream process, QA-03 interop (third-party devices) | – |
| Exit (hardware) | PERF-02, OS-07, DP-03, INF-06: only if hardware is procured (LAB-01; none planned) | – |

### M2 / 0.5 NGFW core

ENG-04 keeps phase 1 in the task table: its renderer shipped in M1; per-zone views are its M2
remainder.

| Area | Roadmap work | Embedded customer request |
| --- | --- | --- |
| QoS | DP-08 remainders (IPv6), DP-12 | **DP-16 Queues** (limits per client): completes DP-08's per-client class |
| DPI and content | DPI-02/03/05/07 remainders, ENG-05 threat-feed pipeline (signed, TUF), ENG-04 per-zone views, UI-07 applications page | **DPI-09 URL categories** (website blocking by name, 60+ categories, malware and adult lists): uses gdpi's SNI and ENG-05 |
| IDS | IDS-03 several queues, IDS-04 bypass, IDS-06 signed rulesets, IDS-07, IDS-08 | – |
| Identity and analytics | TEL-05 sources (ARP/ND, RADIUS), TEL-07 per-user rollups, UI-06 explorers | **TEL-14 web activity** (Internet history); **AGT-13 network user directory**, **DP-17 PPPoE server**, **DP-21 ISP management** (MikroTik-like subscribers): identity, policing and the PPPoE data path are all M2 components |
| Central | CEN-03..06 remainders (SAML, WebAuthn, secret distribution, cluster schema) | – |
| Quality | QA-02 plugin tests, UI-10 end-to-end tests, SEC-03 C fuzzing, PERF-03..05 | – |

### M3 / 0.9 beta: intelligence, forensics, HA

| Area | Roadmap work | Embedded customer request |
| --- | --- | --- |
| Reporting | UI-09, CEN-07 scheduled reports and templates | **TEL-15 reports and retention** |
| Anomalies | TEL-09, TEL-10 baselines | **FW-14 ARP spoofing, IP conflict and loop alerts** |
| Access | (roadmap had captive portal in Phase 5+; pulled into M3 by the request, on AGT-13) | **FW-15 access control and captive portal** |
| VPN | – | **DP-20 OpenVPN server** (separate GPL process) |
| HA, security | AGT-10, DP-09 HA pairs; SEC-05, SEC-07, QA-05; OS-09; DOC-03; CAP remainders; DPI-06; IDS-10 | – |
| DPI, Central scale | DPI-08 Gencore metadata extractors (ADR-0031 addendum); CEN-10 scale test (software part; the dedicated-hardware run waits for hardware) | – |

### M4 / 1.0 GA

State on 2026-12-31: FW-09, FW-10, AGT-11 and DOC-05 done; FW-08, FW-11, OS-10 and DOC-04 built,
with CI, lab or key work left; IDS-09, CAP-05, PERF-06 and SEC-06 wait for hardware or a third
party. The plan, unchanged:

- FW-08..10 session engine on SFDP, with FW-05/06 remainders (live connections without NAT,
  SYN-flood and per-source limits: the customer's "DDoS protection" beyond ADR-0041). FW-05
  and FW-06 keep their phase (1 and 2) in the task table because their first parts shipped
  there; only their remainders are M4;
- FW-09 ALGs (PPTP passthrough);
- FW-11 CGNAT, AGT-11 session sync;
- IDS-09, CAP-05, PERF-06;
- SEC-06 penetration test, OS-10;
- DOC-04/05.

### Phase 5+

**DPI-10 TLS inspection** (full URLs, SSL monitoring) was pulled forward by the owner
(2026-12-29) and is done (ADR-0181, ADR-0182; release 0.0.4). Its legal side is covered by a
notice the administrator must confirm before turning it on, and by the never-decrypted
categories and domains (guide 7.6). **CEN-09 multi-tenancy (MSSP)** was also built early
(ADR-0136, 0.0.3).

Not planned:

- **PPTP:** broken encryption.
- **WebVPN portals:** a leading source of firewall vulnerabilities.

## 5. Customer drops

The customer gets what the backbone has finished, not a release per theme:

- a 0.0.x release from master every 4–6 weeks, holding whatever the lanes completed and
  lab-checked;
- an out-of-band release only for a security or stability fix.

Because each lane works in phase order, the customer's requests arrive in this order. The weeks
are indicative for the current team, not a commitment.

| Lane | Order of the customer-visible items |
| --- | --- |
| Data plane (C, VPP) | DP-16 Queues (an M2 item, finished first rather than left to go stale; built 2026-12-09) → DP-06 ABF/ECMP → DP-18 multi-WAN → DPI-09 enforcement in gdpi → DP-17 PPPoE data path |
| Management (agent, UI, OS) | security baseline → FW-13 MAC objects → GencoreOS/installer → DP-19 IKEv2 → ENG-05 feeds → DPI-09 lists and UI → AGT-13 directory → DP-17/DP-21 control plane → TEL-14 |
| M3 | TEL-15 (done), FW-14, FW-15, DP-20 (built) |

If the customer needs a request sooner, the answer is to finish its phase sooner (the owner
can add capacity), not to skip its prerequisites.

## 6. Customer requests mapped

| Request (2026-12-08/09) | State | Task | Milestone |
| --- | --- | --- | --- |
| Speed each second, per-client bandwidth | Done | ADR-0064 | 0.0.3 |
| Dashboard clients, client page, history to 2 years | Done | e658a79, 91ac9eb | 0.0.3 |
| Close a client's sessions, block a client or user | Done | ADR-0067 | 0.0.3 |
| WireGuard full tunnel, VPN state, peer editing | Done | 61fcff0 | 0.0.3 |
| Sessions removed sooner | Done for NAT; ACL timeouts in FW-07 | ADR-0065 | 0.0.3 / M1 |
| Load balancing, failover, policy routing, ISP links | DP-06 done; DP-18 built (lab run with two WANs open) | DP-06, DP-18 | M1 |
| Policies by MAC | Built (lab check with a lease change open) | FW-13 | M1 |
| IKEv2 | DP-15 done; DP-19 built (native clients on devices open) | DP-15, DP-19 | M1 |
| Queues per client | Built (lab check open) | DP-16 | M2 |
| Malicious and adult content, URL database (60+ categories), website blocking by name | Built: threat feeds, URL categories in gdpi and the resolver (lab check with real sites open) | ENG-05, DPI-09 | M2 |
| Internet history, web activity | Stage 1 built: web activity per client (e-mail metadata, fleet report open) | TEL-14 | M2 |
| PPPoE server as MikroTik, ISP module | AGT-13 and DP-21 done; DP-17 built (Windows and MikroTik clients open) | AGT-13, DP-17, DP-21 | M2 |
| Bandwidth allocation, packet priority | Built: limits, DSCP, shaper (DP-12), queues per client (DP-16) | DP-16 | M2 |
| Reports, templates, retention over a year | Done: retention per data set, PDF/CSV reports by mail (ADR-0110, ADR-0111) | TEL-15 | M3 |
| ARP spoofing, IP conflict, loop detection | Built (alerts; lab run with arpspoof and real switches open) | FW-14 | M3 |
| Unauthorised access blocking, network authentication | Built: approval and captive portal (ADR-0112; run on an appliance open) | FW-15 | M3 |
| OpenVPN | Built (ADR-0113; OpenVPN Connect on Windows and Android open) | DP-20 | M3 |
| DDoS protection beyond v1 | Done: zone flood protection and per-source limits on gfw v2 (ADR-0134) | FW-06 on FW-08 | 0.0.3 |
| SSL monitoring | Done: TLS inspection, full URLs, decrypted traffic to the IDS/IPS (ADR-0181, ADR-0182) | DPI-10 | 0.0.4 |
| IPDR: who held a public address and port, cases, signed reports, a portal with its own sign-in, other vendors' routers | Built (ADR-0183), lab run passed 2027-01-02; real routers open | IPDR-01..12 | 0.0.5 |
| PPTP, WebVPN | Declined (security) | – | – |

## 7. Risks

| Risk | Effect | Mitigation |
| --- | --- | --- |
| The site differs from the lab (VMware) | Installer and data-plane bugs found in the field (four on 0.0.2) | A VMware-like lab VM in QA-04. Support bundle from the site before each upgrade |
| Carried VPP patches (0002, 0003, 0006) | Rebase cost at each VPP upgrade | Patch README with tests per patch. DP-10 cadence. Upstream later |
| PPPoE server session hand-off unproven | DP-17 design could change | Spike first. ADR-0066 stays "proposed" until it passes |
| GPL components (pppd, rp-pppoe, OpenVPN) | License breach if linked | Separate processes only. Recorded in the license register before use |
| Feed licenses (UT1) | Redistribution terms | Check before ENG-05. List kept as data, attributed |
| Scale without hardware | Limits unknown for subscribers and sessions | Lab measurements on virtio. Marked unverified. Hardware run (wave C) |
| Two-person team | Breadth slows releases | WIP limit, two lanes (§2). Regular drops of finished work (§5). Customer informed of the order |
| Features that face users widen the attack surface | Compromise from the LAN | SEC-08 gate, sandboxing, fuzzing. An external penetration test (SEC-06) before 1.0 |
| Personal data in history and reports | Privacy and legal exposure | Retention settings and audit of searches (as the NAT log does). TLS inspection only after review |

## 8. Decisions for the product owner

Settled by industry practice unless the owner decides otherwise:

1. The roadmap order stands, with the requests embedded as above.
2. The captive portal (FW-15) moves from Phase 5+ to M3, because the customer asked for network
   authentication and AGT-13 makes it cheap there.
3. PPTP and WebVPN are declined.
4. TLS inspection was pulled forward from Phase 5+ by the owner (2026-12-29) and is done.

## 9. Next actions (2026-12-31)

0. **Release 0.0.5 with the IPDR portal** (IPDR-01 to IPDR-12, ADR-0183; built 2027-01-01, lab runs passed 2027-01-02):
   CI, a bundle, the lab runs, and a trial with a real MikroTik or Juniper router.
1. **Deliver 0.0.4** (released 2026-12-31) to the site: the upgrade from the hand-patched 0.0.2
   passed on a VMware-like VM. Delivered unsigned, checked by SHA-256, as 0.0.3 was.
2. **Gates of the first shipment to an external customer**, deferred by the owner to the end of
   development and testing: the release key ceremony (OPEN-Q23, SEC-02), the licence signing key
   (DOC-04) and the support contacts (OPEN-Q24).
3. **Lab and device runs** of what is built (`12-remaining-work.md` §3): they close most of
   the "doing" tasks of M1 to M4.
4. **Hardware-bound work** (LAB-01, PERF-02..06, CAP-05, IDS-09) waits for an owner decision on
   hardware; the external penetration test (SEC-06) for a third party.
