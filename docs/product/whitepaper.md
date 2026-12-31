# Gencore NGFW architecture whitepaper

How a software firewall on commodity servers reaches appliance-class performance, and how its
parts fit together. This paper is for network architects and security engineers evaluating
the product. The decisions it summarises are recorded in full in the architecture decision
records (`docs/adr/`), cited as ADR-NNNN.

## 1. Design goals

1. **Line-rate inspection in software.** Firewall, NAT, VPN, application identification and
   intrusion prevention on general-purpose x86 CPUs and standard network cards, scaling with
   cores rather than with custom silicon.
2. **One owned stack.** No proprietary engine underneath, no feature that needs a third-party
   subscription, and no cloud service the appliance depends on to work (ADR-0001).
3. **Correct by construction.** Configuration is a single validated document, applied as a
   whole, versioned and reversible; the data plane is reconciled to it and checked for drift.
4. **Operable at fleet scale.** The same API and data model on one appliance and across a
   thousand, managed from Gencore Central.

## 2. The appliance

```text
 ┌─────────────────────────────── GencoreOS (signed A/B image) ────────────────────────────────┐
 │  Management and service plane (Linux)                                                       │
 │   gencore-agent (Go): config store and commits, renderers, API and web UI, telemetry,       │
 │   correlation, Central link, updater                                                        │
 │   Engines as separate processes: Suricata (IPS), strongSwan (IKE), FRR (routing),           │
 │   Kea (DHCP), Unbound (DNS), Zeek (optional), ClickHouse (local analytics)                  │
 │──────────────────── binary API, stats segment, memif rings, linux-cp taps ──────────────────│
 │  Data plane: FD.io VPP with DPDK, on dedicated isolated cores                               │
 │   L2 and L3 (bridges, VLANs, bonds, VRFs, ECMP, policy routing), NAT44/NAT64, IPsec ESP,    │
 │   WireGuard, VRRP, IPFIX                                                                    │
 │   Gencore plugins: gfw (zone firewall), gdpi (application identification),                  │
 │   gsteer (IPS steering), gcap (capture), gshape (egress shaping)                            │
 └─────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 2.1 Data plane

The data plane is FD.io VPP, a vector packet processor: each worker thread takes packets from
its NIC queues in batches of up to 256 and walks the whole batch through one graph node after
another. Instructions and data stay hot in the CPU caches, which is how a single core forwards
millions of packets per second. DPDK drivers poll the network cards directly from user space;
no interrupt or kernel copy is involved (ADR-0002).

Each worker owns its own NIC queues, flow tables and session tables, so workers do not share
state on the fast path. The CPU layout is computed from the hardware profile: the kernel's
own work is kept off the worker cores at boot and at run time, and the worker cores sit on the
NUMA node of the ports they serve (ADR-0174).

The Gencore plugins are written in C in VPP's style and loaded next to VPP's own:

- **gfw**, the zone firewall. Release 0.0.2 compiles the zone policy onto VPP's ACL and NAT
  plugins (ADR-0027). Engine v2 builds zone-pair sessions on VPP's stateful data-plane
  framework SFDP: one session table shared by policy, application identification, IPS
  steering, NAT and logging (ADR-0130). Customers move to it in stages: shadow mode first,
  which reports what v2 would decide without enforcing it, then enforcement (ADR-0139).
- **gdpi**, application identification. It runs nDPI inside the graph on the first packets of
  each flow and caches the verdict in the flow. Rules can then match the application
  (ADR-0032). A memory budget stops a flood of new flows from exhausting the appliance: over
  the budget, flows are still forwarded and judged by the rest of the policy, but not
  classified (ADR-0175).
- **gsteer**, IPS steering. Only the flows a rule names are sent to Suricata. Inline, gsteer
  parks the original packet and releases it when Suricata returns the copy, so a packet
  Suricata drops is dropped (ADR-0035, ADR-0038).
- **gcap**, policy-driven and alert-triggered capture into indexed pcapng segments, encrypted
  at rest (ADR-0060, ADR-0124).
- **gshape**, egress shaping with priority queues and ECN marking (ADR-0059).

Changes to VPP itself are kept as numbered patches with a test each (`dataplane/patches/`).
They are written to be offered upstream.

### 2.2 Engines as separate processes

Mature engines that are GPL-licensed run as separate processes. Gencore code never links
against them:

- Suricata for intrusion prevention, fed through shared-memory rings;
- strongSwan for IKEv2, which hands its keys to VPP, where ESP runs;
- FRR for routing, which sees VPP's interfaces through linux-cp.

This keeps the licence boundary clean, and lets each engine be updated on its own schedule.

### 2.3 The agent

`gencore-agent` is the single control process on the appliance, written in Go.

- **One configuration document.** The appliance's whole configuration is one JSON document
  with a published schema. A commit validates it as a whole and stores it as a new version.
- **Renderers.** The agent renders the document into the data plane through VPP's binary API,
  and into the engines' configuration files, generated from typed Go values rather than text
  templates (ADR-0011).
- **Desired-state reconciliation.** The VPP renderer reads back what the data plane holds,
  computes the difference to the desired state and applies only that. Anything changed
  behind its back is reported as drift and repaired.
- **Commit-confirmed.** A change that cuts the administrator off is undone automatically.
- **Least privilege.** The agent runs under a bounded set of Linux capabilities in a
  sandboxed systemd unit. Writing the engines' files and starting their services goes through
  a separate privileged helper, which accepts only a closed set of operations and commands
  declared in the code, never taken from the request (ADR-0158).

### 2.4 Operating system

GencoreOS is a Debian 13 image, built reproducibly with mkosi.

- **Two slots, A and B.** An update is a signed RAUC bundle written to the inactive slot. The
  appliance boots it on trial and falls back by itself if the new system does not report
  healthy (ADR-0007, ADR-0081).
- **Secure Boot.** It runs through shim, with a signed kernel image per slot. Secrets are
  sealed to the TPM where one is present (ADR-0131, ADR-0124).
- **Signed release metadata.** Updates are described by TUF metadata, which prevents rollback
  and freeze attacks; OS bundles carry RAUC X.509 signatures (ADR-0019).

## 3. Packet path

A packet arriving on a LAN port, allowed to the Internet with application control, IPS and
source NAT, goes through these steps:

1. The NIC queue is polled by a worker; the packet is classified as L2/VLAN, then IP.
2. **gfw** looks up its session. If it is the first packet, the zone policy is evaluated and
   a session is created, its reverse direction included.
3. **gdpi** classifies the first packets of the flow. Once the application is known, rules
   that name applications take effect.
4. **gsteer** sends the packet to Suricata if a rule's IPS profile covers the flow. Inline,
   the original waits for the verdict.
5. **NAT** translates the source address and port.
6. The FIB lookup picks the egress interface; IPsec or WireGuard encrypts if the route says
   so.
7. **gshape** queues the packet by priority on a shaped egress port; **gcap** copies it if a
   capture policy matches; flowprobe accounts it for IPFIX.

Replies match the same session and skip the policy evaluation.

## 4. Visibility and analytics

- **Flow records.** The data plane exports flows over IPFIX, with Gencore fields for the
  application, category, TLS server name and JA4 fingerprint. The firewall attributes each
  connection to the rule that allowed or denied it (ADR-0056, ADR-0145).
- **Storage.** The agent writes the flows, IDS alerts, DNS events and Zeek logs into
  ClickHouse, a columnar database, on the appliance or in Central (ADR-0010, ADR-0087).
- **Sessions.** Correlation runs incrementally inside ClickHouse every minute. It merges flow
  records, DPI verdicts, NAT translations, alerts and user identity into one row per
  connection (ADR-0013). That row answers "who, to what, how much, which application, which
  rule, any alert" and links to the packet capture.
- **TLS inspection.** For the clients an administrator chooses, the data plane routes their
  HTTPS through a TAP to Gencore's TLS proxy, an unprivileged Go process in the data-plane
  namespace. It decrypts with certificates from the appliance's own CA or an enterprise
  sub-CA, checks each server's certificate, and never decrypts listed domains and categories
  (banking and financial by default). Each decrypted exchange is logged, and a synthesised
  HTTP copy goes to Suricata over a local VXLAN device, so the IPS rules see inside HTTPS
  without the proxy depending on Suricata (ADR-0181, ADR-0182).
- **Identity.** User identity comes from RADIUS accounting and from the appliance's own VPN
  and directory users (ADR-0050, ADR-0055).
- **Third-party flows.** Central also ingests NetFlow, IPFIX and sFlow from routers and
  switches (ADR-0125).

## 5. Gencore Central

Central is a stateless Go service over PostgreSQL and ClickHouse (ADR-0014). It runs as one
VM or scales out behind a load balancer.

- **Enrolment.** Each appliance generates its own key and receives a 90-day device certificate
  from Central's CA; the key never leaves the appliance (ADR-0015).
- **Configuration.** Central compiles one complete configuration per appliance from its
  group's template, its policy package and its own overrides. The appliance commits that
  document as it would a local change, so both paths share the same validation and history
  (ADR-0018). Appliances pull their configuration, which works through NAT and firewalls.
- **Telemetry.** Appliances send their telemetry through an ingest gateway, buffered in NATS
  JetStream, into a sharded and replicated ClickHouse cluster (ADR-0020, ADR-0107, ADR-0164).
- **Access.** Single sign-on with OIDC and SAML, passkeys and WebAuthn, step-up
  re-authentication for sensitive changes, tenants isolated by row-level security (ADR-0017,
  ADR-0025, ADR-0108, ADR-0136, ADR-0159).
- **Operations.** Staged rollouts of updates and rulesets, alerting, scheduled reports
  (ADR-0021, ADR-0022, ADR-0116).

## 6. High availability

Two appliances form an active-standby pair with VRRP (ADR-0122).

- **Connection synchronisation.** The active node sends its firewall and NAT sessions over a
  dedicated, encrypted link, so connections survive a failover (ADR-0141, ADR-0146).
- **Preemption.** A recovering node does not take the active role back until it holds its
  peer's connections (ADR-0147).

## 7. Security of the product itself

- **Development.** A secure development process, an SBOM with every release, and a scan of
  every image's packages for known vulnerabilities (`docs/plan/05-security-and-compliance.md`).
- **Management access.** The management plane is reachable only on designated interfaces;
  the API requires authentication for everything; every change and every capture download
  is audited (ADR-0009).
- **Signed artefacts.** Signed images, bundles, rulesets and licence files. Licences are
  verified offline and never stop traffic (ADR-0132).

## 8. What is not in the product yet

These are planned after 1.0 (`docs/plan/00-vision-and-scope.md`):

- file and antivirus scanning;
- URL categorisation beyond open lists;
- SD-WAN path steering beyond weighted multi-WAN.

Performance on reference hardware has not yet been measured. Gencore's own figures from
virtual machines, and the targets for hardware, are in the datasheet.
