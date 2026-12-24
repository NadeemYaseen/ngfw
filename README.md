# Gencore NGFW

**Gencore NGFW** is a software-defined Next-Generation Firewall, together with the platform
that manages it.

It runs on commodity x86 servers and as a virtual appliance. It combines:

- stateful zone firewalling, NAT, routing and VPN;
- application awareness (DPI);
- intrusion detection and prevention (IDS/IPS);
- network traffic intelligence, per-client analytics and packet forensics;
- management of whole fleets of appliances from one central console.

Gencore builds and owns the product. It is assembled only from permissively licensed open
source components plus Gencore's own code: nothing has to be bought, and there are no
per-feature licences or cloud dependencies.

> **Project status (2026-11):** pre-release, Phase 0/1 of the [roadmap](docs/plan/02-roadmap.md).
>
> - Built, unit-tested and integration-tested: the control and management software, which is the
>   appliance agent and its API, the appliance web UI, Gencore Central and its UI, telemetry,
>   analytics, signed updates and rollouts.
> - Not built yet: the packet data plane (VPP plugins), the GencoreOS image and the Suricata
>   integration. They wait for lab hardware (LAB-01).
>
> The living status is in [docs/STATUS.md](docs/STATUS.md).

## Contents

- [What it is used for](#what-it-is-used-for)
- [What it does](#what-it-does)
- [How it works](#how-it-works)
- [Product tiers and where to deploy](#product-tiers-and-where-to-deploy)
- [Getting started (developers)](#getting-started-developers)
- [Using the components](#using-the-components)
- [Repository layout](#repository-layout)
- [Guidelines for contributors](#guidelines-for-contributors)
- [Documentation map](#documentation-map)
- [Licence](#licence)

## What it is used for

| Who | Typical use |
|---|---|
| ISPs and MSSPs | Managed firewall and IDS for many customers from one Central; per-client traffic intelligence |
| Enterprises and campuses | Perimeter and internal-segmentation firewall with application control, VPN and IPS |
| Data centers | 100 Gbps-class stateful firewall and NAT in front of server farms |
| Government and defence | A fully owned stack: on-premises management, air-gap friendly, signed updates, no vendor cloud |

It replaces a mid-range to high-end commercial NGFW and its management server. You keep full
control of the software, the data and the update chain.

## What it does

1. **Networking:** VLANs, LACP bonds, IPv4 and IPv6, VRFs, static routes, BGP, OSPF and BFD
   (FRR), ECMP, policy routing, a DHCP server and relay (Kea), and a DNS resolver with filtering
   (Unbound).
2. **Firewall:**
   - zone-based stateful policy with address, service, application, user and schedule objects;
   - NAT44 and NAT64;
   - DoS and session limits, and per-rule logging.
3. **VPN:** IPsec site-to-site and remote access (strongSwan for IKEv2, ESP in the data plane)
   and WireGuard.
4. **Application control (DPI):** nDPI inside the data plane identifies applications,
   categories, SNI, JA4 and risk flags, which application-aware rules use.
5. **IDS/IPS:** Suricata, inline or passive per zone pair, with managed rulesets (ET Open,
   abuse.ch, Gencore) and fail-open or fail-closed behaviour.
6. **Traffic intelligence:**
   - IPFIX flow records with DPI metadata, stored in ClickHouse;
   - top talkers, applications, countries and ASNs (GeoIP from DB-IP Lite).
7. **Session correlation and client analytics:**
   - flows, DPI, IDS alerts, NAT translations and DHCP identity are joined into per-session
     records;
   - per-client timelines and device fingerprints (DHCP, user agent, JA4).
8. **Forensics:** policy-driven and alert-triggered packet capture, session search and PCAP
   download.
9. **Management:**
   - every appliance has a web UI and REST API, with local users, TOTP MFA, roles, an audit log
     and backup/restore;
   - **Gencore Central** manages the fleet:
     - enrolment with device certificates;
     - device groups, policy templates and packages, configuration versions, diff, push,
       rollback and drift detection;
     - SSO (OIDC) and RBAC scoped by group;
     - hash-chained audit with SIEM export;
     - alerting by email, webhook and syslog;
     - staged firmware and ruleset rollouts.
10. **Platform:**
    - GencoreOS, an immutable Debian-based image with A/B updates;
    - updates verified with TUF and RAUC signatures;
    - health checks and support bundles;
    - active/passive HA pairs: VRRP in the data plane with interface tracking, DHCP lease sync
      and configuration sync from the primary (ADR-0122).

## How it works

```text
            ┌──────────────────────── Gencore Central (Go, React) ────────────────────────┐
            │ fleet inventory · IAM/SSO · config templates & push · audit · alerting      │
            │ release service (TUF) · staged rollouts · telemetry ingest → ClickHouse     │
            └───────────────▲───────────────────────────────────────────────┬─────────────┘
                            │ mTLS device channel (heartbeat, config,       │ operator API / UI
                            │ telemetry, signed updates)                    │
┌─────────────── Appliance (GencoreOS) ───────────────────────────────────────────────────┐
│ gencore-agent (Go): config store · local API/UI · renderers · telemetry · updater       │
│        │ govpp                   │ config files + reload          │ IPFIX / EVE / leases │
│  ┌─────▼──────────────────┐   ┌──▼───────────────────────────┐  ┌─▼──────────────────┐   │
│  │ VPP + DPDK data plane  │   │ FRR · Kea · Unbound ·        │  │ local ClickHouse   │   │
│  │ gfw · gdpi(nDPI) ·     │◄─►│ strongSwan · Suricata (memif)│  │ flows · sessions · │   │
│  │ gsteer · gcap · NAT ·  │   └──────────────────────────────┘  │ alerts · analytics │   │
│  │ IPsec · WireGuard      │                                     └────────────────────┘   │
│  └────────────────────────┘                                                              │
└──────────────────────────────────────────────────────────────────────────────────────────┘
```

- **Data plane:** FD.io VPP with DPDK, plus Gencore VPP plugins written in C:
  - `gfw`: firewall;
  - `gdpi`: DPI;
  - `gsteer`: IDS steering;
  - `gcap`: capture.
- **Agent:** `gencore-agent`, one Go binary on each appliance.
  - It holds the transactional configuration (candidate, running and startup), validates it and
    renders it into VPP and the service engines.
  - It runs the telemetry pipeline and serves the local API and UI.
- **Central:** `gencore-central`, a stateless Go service on PostgreSQL, with ClickHouse for
  fleet telemetry. Appliances connect to it over mutual TLS.
- **Updates:**
  - The release team signs with offline keys; Central only mirrors and re-signs freshness
    metadata.
  - Every appliance verifies each update against its own TUF root before installing.
  - Details: [ADR-0019](docs/adr/0019-release-signing.md) and
    [ADR-0022](docs/adr/0022-release-service-and-updater.md).

Full design: [docs/plan/01-architecture.md](docs/plan/01-architecture.md).

## Product tiers and where to deploy

| Tier | Hardware | Throughput class (target) | Where |
|---|---|---|---|
| Edge | 4–8 cores, 16 GB, 2×10G | 5–10 Gbps FW, 1–2 Gbps IPS | branch offices, small sites |
| Enterprise | 16–32 cores, 64 GB, 4×25G | 40 Gbps FW, 10 Gbps IPS | HQ perimeter, campus core |
| Datacenter | 32–64 cores, 128–256 GB, 2–4×100G | 100+ Gbps FW, 20–40 Gbps IPS | DC edge, ISP aggregation |
| Virtual | KVM, VMware, AWS, Azure | NIC-bound | cloud VPCs, labs |
| Central | VM or Kubernetes | 1,000+ appliances | NOC/SOC, on premises or private cloud |

The targets are commitments that have not been measured on hardware yet; see
[docs/plan/04-performance-targets.md](docs/plan/04-performance-targets.md). Typical placements:

- inline at the internet edge, between zones (segmentation);
- as a VPN concentrator;
- as a passive IDS on a mirror port;
- Central in the operator's own data center.

## Getting started (developers)

Requirements:

- Linux;
- Go 1.27 (expected at `~/.local/go/bin`; anywhere on `PATH` works);
- gcc and make;
- Node 22 and pnpm 11;
- Docker, for the database-backed tests.

[HANDOVER.md](HANDOVER.md) has the full machine setup.

```sh
git clone <repo-url> ngfw && cd ngfw
export PATH=$HOME/.local/go/bin:$PATH

# Everything without databases (database tests skip)
go test -race ./...
cd web && pnpm install --frozen-lockfile && pnpm check && cd ..

# The full suite as CI runs it, with throwaway PostgreSQL and ClickHouse
docker run -d --name gencore-pg-it -e POSTGRES_PASSWORD=it -e POSTGRES_DB=central \
  -p 127.0.0.1:15432:5432 postgres:18-alpine
docker run -d --name gencore-ch-it --ulimit nofile=262144:262144 -e CLICKHOUSE_SKIP_USER_SETUP=1 \
  -p 127.0.0.1:18123:8123 clickhouse/clickhouse-server:25.8.33.6
GENCORE_PG_URL=postgres://postgres:it@127.0.0.1:15432/central \
GENCORE_CH_URL=http://127.0.0.1:18123 go test -race -count=1 -p 1 ./...

# Build
make appliance       # bin/gencore-agent with the appliance web UI embedded
make central         # bin/gencore-central with the Central web UI embedded
make release-tool    # bin/gencore-release (TUF repository and publishing)
```

ClickHouse needs a CPU with SSE4.2 and PCLMULQDQ. On a VM, use the `host` CPU model.

## Using the components

### Appliance agent (`gencore-agent`)

Run it in development without VPP or ClickHouse. The VPP connection retries in the background.

```sh
mkdir -p /tmp/gc && cat > /tmp/gc/agent.json <<'EOF'
{ "data_dir": "/tmp/gc/data",
  "api": { "listen_addr": "127.0.0.1:8080", "insecure_http": true },
  "telemetry": { "disabled": true } }
EOF
bin/gencore-agent -config /tmp/gc/agent.json -log-format text
cd web && pnpm dev    # appliance UI on http://localhost:5173 (proxies /api to :8080)
```

- **First admin:** on first start, open the UI or call `POST /api/v1/auth/setup` to set the
  first admin password. There is no default password.
- **CLI subcommands:**
  - `validate config.json`: offline check of a configuration document;
  - `backup` and `restore`: encrypted bundles;
  - `set-password`: console recovery;
  - `enroll`: join Central;
  - `geoip-update`: fetch the GeoIP data;
  - `openapi`: print the API contract.
- **References:**
  - [agent/README.md](agent/README.md): every configuration key;
  - [api/openapi/agent.v1.json](api/openapi/agent.v1.json): the API contract.
- Production appliances use HTTPS on `:443` with an operator certificate. GencoreOS ships the
  agent configuration.

### Gencore Central (`gencore-central`)

Single VM with Docker Compose (Kubernetes: `central/deploy/helm/gencore-central`):

```sh
cd central/deploy/compose        # read README.md there first: it creates the secret files
docker compose run --rm central init-ca         # device CA; prints the fingerprint appliances pin
docker compose run --rm central init-release    # online TUF key for the release team (once)
CENTRAL_HOSTNAMES=central.example.com docker compose up -d
printf '%s\n' 'a long admin passphrase' | docker compose exec -T central gencore-central create-user --name admin --role admin
```

- **Enrol an appliance:**
  1. Create an enrolment token in the Central UI (Enrolment page) or with
     `POST /api/v1/enrollment-tokens`.
  2. Run the command it returns on the appliance:

     ```sh
     gencore-agent enroll --central https://central.example.com:8443 --token … --ca-fingerprint …
     ```

  3. Approve the device, unless the token approves devices automatically.
- **Manage configuration:**
  1. Assign a template or policy package to a device group.
  2. Preview the diff.
  3. Deploy. Pushes are commit-confirmed and revert by themselves if the appliance loses
     Central.
- API contract: [api/openapi/central.v1.json](api/openapi/central.v1.json).

### Releases and rollouts (`gencore-release`)

```sh
curl -H "Authorization: Bearer $TOKEN" https://central/api/v1/releases/online-key > online.json
gencore-release init --repo rel --online-key online.json     # ship rel/metadata/1.root.json in images
gencore-release add --repo rel --path os/edge/gencoreos-2026.12.0.raucb --file bundle.raucb \
  --version 2026.12.0 --compatible gencore-edge --reboot
GENCORE_RELEASE_TOKEN=$TOKEN gencore-release publish --repo rel --central https://central
```

Then start a rollout:

```sh
curl -X POST -H "Authorization: Bearer $TOKEN" https://central/api/v1/rollouts -d '{
  "name": "os 2026.12", "target": "os/edge/gencoreos-2026.12.0.raucb",
  "stages": [{"percent": 5, "soak_minutes": 120}, {"percent": 100}],
  "maintenance_window": {"days": [6], "start": "23:00", "duration_minutes": 180, "time_zone": "Europe/Berlin"}}'
```

- Devices receive the offer in their heartbeat.
- They verify it against their own TUF root, install, and report back.
- The rollout pauses automatically on failures.
- The `rel/keys/` files are for development only. Production keys live in HSMs (SEC-02).

### Data plane build

The data plane build makes the VPP `.deb` packages from the pinned versions in
`dataplane/VERSIONS`. It needs about 12 GB of disk. CI builds it in
`.github/workflows/dataplane.yml` (GitHub-hosted, run on demand or on `dataplane/` changes):

```sh
dataplane/scripts/build-vpp.sh    # output in dataplane/out/
```

## Repository layout

```text
agent/        gencore-agent: cmd/, internal/ (configstore, api, auth, render, telemetry, central, updater, …)
central/      gencore-central and gencore-release: cmd/, internal/ (api, store, release, ingest, alerting, …),
              migrations/ (PostgreSQL, ClickHouse), deploy/ (compose, helm), Dockerfile
pkg/          shared Go packages: appconfig, policy, enroll, tufrepo, geoip, correlate, syslogfwd, hwprofile, …
web/          React + TypeScript UIs: appliance (index.html) and Central (central.html) on one design system
api/openapi/  generated API contracts (CI-checked; regenerate with `make schema`)
dataplane/    VPP version pins, build container, plugin allowlist, startup.conf template, patches/
os/ engines/  GencoreOS image and engine packaging (in progress)
tests/ tools/ conformance/perf/e2e suites, lab (KVM), fuzz runner, licence and schema checks
docs/         plan, ADRs, research, security threat models, status
```

## Guidelines for contributors

The binding rules are in [CLAUDE.md](CLAUDE.md) and [CONTRIBUTING.md](CONTRIBUTING.md). In short:

- **Licences:**
  - Allowed: Apache-2.0, MIT, BSD, MPL-2.0, LGPL with dynamic linking, and GPL only as a
    separate process.
  - Never: AGPL embedded, SSPL, paid or proprietary components.
  - Register every new dependency in
    [docs/research/02-license-policy.md](docs/research/02-license-policy.md) before using it.
    CI checks this.
- **Design decisions** get an ADR in `docs/adr/`. Decided ADRs are never edited; write a new one
  that supersedes them.
- **Tasks:** keep task IDs and status (`todo`, `doing`, `done`, `blocked`) current in
  [docs/plan/03-tasks.md](docs/plan/03-tasks.md). Add a dated entry to
  [docs/STATUS.md](docs/STATUS.md) for each session.
- **Languages:** C (VPP style) for data-plane plugins, Go for everything else, React and
  TypeScript for the UI. No Python in product paths.
- **Quality bar:**
  - real tests, including PostgreSQL and ClickHouse integration and end-to-end runs;
  - `go test -race`, golangci-lint, `pnpm check` and markdownlint must pass;
  - fuzz targets for every decoder of untrusted input (`make fuzz`).
- **Commits:** conventional commits (`feat(central): …`, `fix(agent): …`, `docs(adr): …`),
  committed only on green tests.
- **Security:** threat models live in `docs/security/`. Report vulnerabilities privately to the
  maintainers, never in public issues.

## Documentation map

| Document | What it covers |
|---|---|
| [docs/plan/00-vision-and-scope.md](docs/plan/00-vision-and-scope.md) | product definition, tiers, personas, non-goals |
| [docs/plan/01-architecture.md](docs/plan/01-architecture.md) | components, data flows, interfaces |
| [docs/plan/02-roadmap.md](docs/plan/02-roadmap.md) | phases, what is built and what remains |
| [docs/plan/03-tasks.md](docs/plan/03-tasks.md) | every task with acceptance criteria and status |
| [docs/plan/04-performance-targets.md](docs/plan/04-performance-targets.md) | committed numbers and measurements |
| [docs/plan/05-security-and-compliance.md](docs/plan/05-security-and-compliance.md) | secure development and certification path |
| [docs/adr/](docs/adr/) | architecture decision records |
| [docs/STATUS.md](docs/STATUS.md) | session-by-session progress log |
| [docs/OPEN-QUESTIONS.md](docs/OPEN-QUESTIONS.md) | decisions needed from the product owner |
| [HANDOVER.md](HANDOVER.md) | setting up a new development machine |

## Licence

Copyright Gencore. Proprietary: all rights reserved, unless a component states otherwise
(fixes Gencore chooses to upstream, for example VPP patches, are Apache-2.0). Third-party
components keep their own licences, listed in the dependency register.
