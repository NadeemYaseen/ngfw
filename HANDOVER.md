# Handover: picking this repo up on a new machine

Written 2026-11-23 for the move to a new VM. Read this first, then `CLAUDE.md`, `docs/STATUS.md`
and `docs/plan/03-tasks.md`. Everything needed to continue lives in the repository. The only
thing outside it was Claude's local memory, which is copied into §2 below.

## 1. Set up the new VM

```sh
git clone <your GitHub URL> ngfw && cd ngfw     # branch: master
# Go 1.27 (the repo expects it at ~/.local/go; anywhere on PATH works)
export PATH=$HOME/.local/go/bin:$PATH
go version                                      # go1.27
# Node 22 + pnpm 11 for the web UI
cd web && pnpm install --frozen-lockfile && pnpm check && pnpm build && cd ..
# Docker for the database-backed tests
docker pull postgres:18-alpine
docker pull clickhouse/clickhouse-server:26.8.75.5
```

Run the whole suite as CI does, with throwaway databases:

```sh
docker run -d --name gencore-pg-it -e POSTGRES_PASSWORD=it -e POSTGRES_DB=central \
  -p 127.0.0.1:15432:5432 postgres:18-alpine
docker run -d --name gencore-ch-it --ulimit nofile=262144:262144 -e CLICKHOUSE_SKIP_USER_SETUP=1 \
  -p 127.0.0.1:18123:8123 clickhouse/clickhouse-server:26.8.75.5
GENCORE_PG_URL=postgres://postgres:it@127.0.0.1:15432/central \
GENCORE_CH_URL=http://127.0.0.1:18123 go test -race -count=1 -p 1 ./...
pnpm dlx markdownlint-cli2@0.18.1 "docs/**/*.md"
tools/check-deps-registered.sh
```

Without the two environment variables, database tests skip and everything else still runs.
Every test passed at the last commit.

## 2. Rules carried over from Claude's local memory

These lived in `~/.claude/.../memory/` on the old VM, which is not in git.

1. **No paid or restrictive licences (owner rule, 2026-11-13).** Allowed: Apache, MIT, BSD,
   MPL, LGPL with dynamic linking, and GPL only as a separate process (Suricata, FRR,
   strongSwan). Never use AGPL embedded, SSPL, proprietary engines or MaxMind redistribution.
   Register every new dependency in `docs/research/02-license-policy.md` **before** using it.
   CI enforces this with `tools/check-deps-registered.sh`.
2. **Commercial, state-of-the-art quality bar:** real tests (PostgreSQL and ClickHouse
   integration, end-to-end), ADRs for design choices, no shortcuts.
3. **Session routine:** read `docs/STATUS.md` and the task table first. Add a dated entry to
   STATUS and update task rows (`todo`, `doing`, `done`) with every piece of work.
4. **Decided ADRs are never edited.** Write a new ADR that supersedes them. The next free number
   is **0183** on 2026-12-31 (check `ls docs/adr`).
5. **Commits:** conventional commits. The old VM committed with
   `git -c core.hooksPath=/dev/null commit`. On the new VM, ordinary `git commit` is fine if
   hooks work. Gate commits on green tests (`go test … && git commit`, never `;`).
6. **Worktrees:** earlier agent sessions left work in `.claude/worktrees/` (git-ignored). On the
   old VM all of it was already merged into master, so nothing needs carrying over. On the new
   VM, run `git worktree list` at session start if agents are used.
7. Do not run the full VPP Docker build on a small dev box (it needs about 12 GB). CI builds it
   on a GitHub-hosted runner after freeing disk (`dataplane.yml`: on `dataplane/` changes,
   weekly, or on demand). No self-hosted runner is needed until lab performance runs (LAB-01).

## 3. Where things stand

Phase 0/1 software is largely built. Hardware-dependent work is blocked on lab hardware
(LAB-01) and owner answers (OPEN-QUESTIONS Q1–Q3, Q7, Q12, Q13).

| Area | State |
|---|---|
| Appliance agent (`agent/`) | Config store, local API with auth, TOTP and RBAC, audit, telemetry pipeline (IPFIX, EVE, identity), correlation, SIEM forwarding, engine renderers, GeoIP, client analytics, Central enrolment and config sync |
| Appliance web UI (`web/index.html`) | Dashboard, network, policy, explorers, client detail, system pages |
| Gencore Central (`central/`) | Inventory, enrolment and device CA, IAM (local, TOTP, OIDC, group-scoped roles), config templates, packages, push and drift, telemetry ingest gateway and correlation, audit export and compliance, alerting |
| Central web UI (`web/central.html`) | Login, SSO, devices, groups, config, users, audit, alerts, enrolment |
| Deployment | Distroless image, docker-compose, Helm chart, CI jobs |
| Not started (needs hardware or other tasks) | VPP plugins and data plane (DP-03+), GencoreOS image (OS-01/03), Suricata integration, RAUC updates |

Recent decisions: ADR-0014 to ADR-0021 (Central design, enrolment, IAM, OIDC, config push,
release signing, ingest gateway, alerting).

Scale numbers measured with `agent/cmd/gencore-fleetsim` are in
`docs/plan/04-performance-targets.md` §Measurements.

## 4. Good next tasks (no hardware needed)

1. **SEC-03 fuzzing:** done for the Go side (14 targets, weekly job, 2026-11-23). Only the C
   plugin harnesses remain, after DP-03.
2. **CEN-05 + AGT-08 follow-ups** (core done 2026-11-23, ADR-0022):
   - the Central release and rollout pages (UI-08) and the appliance updates page (UI-02) are
     done (2026-11-23);
   - TEL-08 GeoIP delivered through TUF in place of the direct download;
   - standalone mirror-URL mode for appliances without Central.
3. **AGT-07 local override:** done (2026-11-23, ADR-0023). Still open in AGT-07: a gRPC
   stream for commands and lower push latency.
4. **CEN-03 rest:** WebAuthn (ADR-0024) and SAML (ADR-0025) done 2026-11-23. Open: SAML single
   logout and SP key rotation, passwordless passkeys, attestation policy, SCIM, an IdP admin page
   in the UI.
5. **UI-03/UI-04 rest:** BGP/OSPF, VPN, app objects, schedules forms.
6. **CEN-07 rest:** scheduled reports (UI-09).

## 5. Gotchas learnt the hard way

- ClickHouse aliases shadow columns in WHERE and GROUP BY. Qualify the column or use distinct
  alias names.
- Generated OpenAPI documents must be deterministic. Sort anything built from map iteration.
  `api/openapi/*.json` is CI-checked; regenerate it with `make schema`.
- Central session cookies are `Secure`. Use HTTPS, or localhost in a browser; curl over HTTP
  drops them.
- Web lint forbids setState inside effects. Use key-remount patterns, as the existing pages do.
- The VM needs gcc and make (`apt-get install gcc make`); gcc is for `go test -race`.
- ClickHouse needs PCLMULQDQ and SSE4.2. A QEMU VM with the default `qemu64` CPU model crashes it
  with "Illegal instruction". Set the VM CPU model to `host` (host passthrough) to run the
  ClickHouse tests locally.
- Python edit scripts used during development must assert every replacement. Prettier
  reformatting breaks naive string matching.
