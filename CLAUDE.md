# Gencore NGFW — Project Memory & Working Rules

This file is the entry point for anyone (human or Claude) working on this repository.
Read it first, then follow the pointers. Keep it short; details live in `docs/`.

## What this project is

**Gencore NGFW**: a commercial, software-defined Next-Generation Firewall platform
built and owned entirely by Gencore. It is a complete product, not a dashboard over
third-party tools:

1. Appliance operating environment (**GencoreOS**, Debian-based, immutable A/B image)
2. High-performance data plane (**FD.io VPP + DPDK**, plus Gencore-authored VPP plugins)
3. Stateful zone firewall, ACL, NAT44/NAT64, routing (FRR), VPN (IPsec, WireGuard)
4. Deep packet inspection (**nDPI** inside the VPP graph) with application control
5. IDS/IPS (**Suricata**, inline via memif) with managed rulesets
6. Network traffic intelligence (IPFIX via VPP flowprobe + Gencore DPI records, GoFlow2 library, ClickHouse)
7. Session correlation and client/user-level analytics (Gencore correlation engine, Go)
8. Network forensics and packet capture (policy-driven capture, indexed PCAP)
9. Centralized management (**Gencore Central**: Go, React, PostgreSQL, ClickHouse)

Research conclusion (2026-11-13): **no existing open-source project covers this scope**.
OPNsense/pfSense are kernel-pf/FreeBSD with proprietary NGFW add-ons; VyOS has VPP but
its firewall is kernel-only and it is GPL; TNSR is closed; DANOS is dormant. We therefore
**assemble best-of-breed permissively-licensed components and write the integration,
firewall engine, DPI/IDS steering, analytics and management ourselves**. See
`docs/research/01-landscape.md` and `docs/adr/0001-build-vs-adopt.md`.

## Hard constraints (from the product owner)

- **Commercial product, state of the art.** Enterprise-grade quality bar: performance CI,
  HA, signed updates, security process, API-first management. No hobby shortcuts.
- **Nothing that must be bought, and no license that restricts our commercial use or
  forces us to open our own code.** Allowed: Apache-2.0, MIT, BSD, MPL-2.0, LGPL (dynamic
  linking only), GPL **only as a separate process** we do not link against (Suricata, FRR,
  strongSwan, Linux). Forbidden: proprietary engines (Zenarmor, ipoque vPACE, nProbe,
  ET Pro, MaxMind GeoLite2 redistribution), AGPL embedded in product (Grafana, MISP as a
  bundled component), SSPL. Full policy: `docs/research/02-license-policy.md`.
  **Every new dependency must be added to `docs/research/02-license-policy.md` before use.**
- Our own code: Gencore proprietary by default (Apache-2.0 where we choose to upstream,
  e.g. VPP plugin fixes). Decide per component via an ADR.

## Repository map

```
CLAUDE.md                     ← you are here (rules + pointers)
README.md                     ← public-facing summary
docs/STATUS.md                ← living status log: what is done, in progress, next (update every session)
docs/OPEN-QUESTIONS.md        ← decisions still needed from product owner / client
docs/GLOSSARY.md              ← terms and acronyms
docs/research/01-landscape.md ← market/tech research, evaluated foundations, component matrix
docs/research/02-license-policy.md ← allowed/forbidden components, dependency register
docs/adr/NNNN-*.md            ← Architecture Decision Records (never edit a decided ADR; supersede it)
docs/plan/00-vision-and-scope.md ← product definition, tiers, personas, non-goals
docs/plan/01-architecture.md  ← system architecture, components, data flows, interfaces
docs/plan/02-roadmap.md       ← phases, milestones, exit criteria, team shape
docs/plan/03-tasks.md         ← work breakdown: task IDs, deliverables, acceptance criteria, dependencies
docs/plan/04-performance-targets.md ← numbers we commit to and how we measure them
docs/plan/05-security-and-compliance.md ← secure development, hardening, certification path
```

Source code (when it starts) will live in:
```
os/        GencoreOS image build (mkosi/debos), RAUC, kernel config, hardening
dataplane/ VPP build, patches, Gencore VPP plugins (gfw, gdpi, gsteer, gcap)
agent/     gencore-agent (Go): config store, renderers (govpp/FRR/Suricata/Kea/Unbound), telemetry, correlation
central/   Gencore Central (Go services) + web/ (React) + migrations (PostgreSQL, ClickHouse)
engines/   Suricata/Zeek/strongSwan packaging, rule pipelines
tests/     conformance, performance (TRex), integration, e2e
tools/     dev scripts, lab automation
```

## Working rules for Claude in this repo

1. **Start every session** by reading `docs/STATUS.md` and the task list in `docs/plan/03-tasks.md`.
   **End every session** by updating `docs/STATUS.md` (date, what changed, next actions).
2. Any architectural choice → write an ADR in `docs/adr/` (copy the template at the top
   of `0000-template.md`). Reference the ADR from tasks that implement it.
3. Any new third-party component → check and record it in `02-license-policy.md` first.
4. Tasks are tracked in `docs/plan/03-tasks.md` with IDs like `DP-03`. Update their
   status field (`todo` / `doing` / `done` / `blocked`) rather than deleting them.
5. Unverified claims from the web (vendor benchmarks, blog numbers) are marked
   "unverified" in docs. Our own measurements replace them as they arrive.
6. Prefer the most recent VPP LTS-quality release (currently track 26.06; 26.10 exists).
   Pin exact versions in `dataplane/VERSIONS`.
7. Language rules: data plane plugins in C (VPP style), everything else in Go; UI in
   React + TypeScript. No Python in product paths (allowed in tests/tools).
8. Commit messages: conventional commits (`feat(dp): ...`, `docs(adr): ...`).

## Key people / context

- Product owner: Gencore (via Nauman). Contractor: Nadeem Yaseen (this workspace).
- Date research completed: 2026-11-13. Re-check component versions quarterly.
