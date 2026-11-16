# Agent Config Store and Renderer Framework (design for AGT-02 / AGT-03 / AGT-04)

Status: AGT-02 implemented 2026-11-14 (`pkg/appconfig`, `agent/internal/configstore`); AGT-06 API implemented 2026-11-14 (`agent/internal/api`); AGT-03/04 (renderers) still design. Implements ADR-0006. Owner: backend.

## Goals

- One transactional source of truth per appliance for *everything* the operator configures
  (network, firewall policy, VPN, services, system). The same document is produced by the
  standalone UI, the local API, or Gencore Central.
- Commit is atomic across VPP, FRR, Suricata, strongSwan, Kea, Unbound and systemd: either
  all renderers apply, or the previous running config is restored.
- Every version is kept, diffable, and restorable. Schema upgrades are explicit migrations.
- Deterministic: the same config document always renders the same engine state (drift detection).

## Document model

```text
Config (schema_version, metadata{author, source, message, created_at})
 ├ system   {hostname, timezone, ntp, dns_client, admin_users, api, logging, hw_profile_override}
 ├ network  {interfaces[], vlans[], bonds[], bridges[], vrfs[], static_routes[], routing{bgp,ospf}, dhcp{server,relay}, dns{resolver,rpz}}
 ├ policy   → pkg/policy.Policy (FW-01)
 ├ vpn      {ipsec{connections[], psk refs}, wireguard{interfaces[], peers[]}}
 ├ security {ips_profiles[], capture_profiles[], feeds[], dpi{custom_apps}}
 ├ ha       {mode, vrrp[], peer}
 └ telemetry{flows, central{url, enrolled}, retention}
```

Secrets (PSKs, private keys, passwords) are stored by reference: the document holds
`secret://<id>`; values live in `/data/gencore/secrets/` (0600, TPM-sealed when available, SEC-05).

## State machine

```text
 candidate ──validate──▶ validated ──commit──▶ applying ──ok──▶ running (vN)
     ▲                                     │
     └──────────── edit ◀──────────────────┘ fail ──▶ rollback(vN-1) ──▶ running (vN-1) + error report
 startup = last confirmed running; "commit-confirmed <timeout>" auto-reverts unless confirmed (like JunOS).
```

Storage (as implemented): `/data/gencore/config/versions/<n>.json` (immutable, pretty JSON),
`candidate.json`, and `index.json` holding the running pointer, per-version metadata (n, hash,
kind, author, source, message, ts, parent, result, error, duration) and any pending
commit-confirm. All writes are temp-file + fsync + rename. The index is rebuilt from the version
files when missing; the running document's sha256 is verified at open.

Deviations from the first draft, decided 2026-11-14: no SQLite (a JSON index is sufficient for
the few thousand versions an appliance accumulates and avoids a 10 MB pure-Go dependency), no
zstd (documents are tens of kilobytes; plain JSON keeps them greppable and diffable on the box),
and the running pointer lives in the index rather than a symlink (one atomic write for
pointer + metadata). Revisit if version counts or document sizes grow by two orders of magnitude.

Commit-confirmed: a commit made with a confirm timeout is reverted automatically when not
confirmed in time. If the agent restarts inside the window, Open reverts the *document* (new
version of kind `revert`) and startup re-applies the running document, so engines never keep an
unconfirmed configuration.

Failed applies are recorded as versions with result `failed` (or `failed_rollback` when
re-applying the previous document also failed; the `config` readiness check then fails until a
commit succeeds).

## Validation layers

1. Schema: JSON Schema (generated from Go types; `pkg/policy` already does this).
2. Semantic: cross-references, address overlap, interface uniqueness, zone ↔ interface mapping, VRF consistency, route next-hop reachability, MTU rules.
3. Engine dry-run: each renderer validates its rendered artefact (`suricata -T`, `vtysh -C -f`, `kea-dhcp4 -t`, `unbound-checkconf`, `swanctl --load-all --noprompt` in a sandbox, VPP: API-level dry-run against a shadow model).
Errors are returned as a list `{path (JSON pointer), code, message, severity}`; UI maps them to fields.
Layers 1–2 live in `pkg/appconfig` (`Validate`, generated `schema/config.schema.json`); layer 3 is the
`Applier.DryRun` hook that the renderer pipeline (AGT-03/04) implements.

## Renderer framework (AGT-03/04)

As implemented for the engines (2026-11-16, ADR-0011): `agent/internal/render.Pipeline` implements
`configstore.Applier`. `DryRun` renders each engine into a staging directory and runs its native
validator; `Apply` reconciles against files on disk (only changed files are written; unchanged
engines are just ensured running), reloads the unit, restores the old files if the reload fails,
and stops engines the configuration does not use. The interface below remains the target for the
VPP renderer, which needs `Plan`/`Verify` against live state rather than files.

```go
type Renderer interface {
    Name() string
    // Plan computes the diff between desired and the renderer's view of current state.
    Plan(ctx, desired *Config, current *Config) (Plan, error)
    // Apply executes the plan; must be idempotent and report partial failure precisely.
    Apply(ctx, Plan) error
    // Verify reads back engine state and returns drift (used after apply and periodically).
    Verify(ctx, desired *Config) ([]Drift, error)
}
```

Order of application: system → network interfaces (VPP) → VRFs/routes → services (Kea/Unbound/FRR) →
policy (ACL/NAT) → VPN → IDS/DPI → telemetry. Rollback applies renderers in reverse with the previous
config. VPP renderer uses govpp with a **shadow model** (desired VPP object graph) and reconciles
against `sw_interface_dump`, `acl_dump`, `nat44_ed_*_dump` etc., so a VPP restart (detected by vppconn
OnConnect) triggers a full re-sync without an operator commit.

## API surface (AGT-06, implemented 2026-11-14)

`GET /api/v1/config/status|running|export|candidate|versions|versions/{n}|diff?from=&to=`,
`PUT /api/v1/config/candidate` (full document), `PATCH /api/v1/config/candidate` (RFC 6902),
`DELETE /api/v1/config/candidate`, `POST /api/v1/config/validate`, `POST /api/v1/config/commit
{message, confirm_timeout}`, `POST /api/v1/config/confirm`, `POST /api/v1/config/rollback/{n}`.
All mutations and exports are audited (who, what, result, duration). Store events
(`configstore.Event`) are pushed to `GET /api/v1/events` (WebSocket). Authentication, roles and
the audit log are specified in ADR-0009; the full contract is `api/openapi/agent.v1.json`.

## Snapshots, backup and factory reset (AGT-09, implemented 2026-11-14)

- **Snapshots** are named pointers (`snapshots.json`: name, version, hash) to immutable stored
  versions; restoring one loads that document as the candidate. They cost nothing and survive
  until deleted or until a factory reset.
- **Backup bundle** (`gencore-backup/1`, one JSON file, `agent/internal/backup`): a clear-text
  manifest (host, time, running version, flags, payload checksum) plus the payload (running
  document, snapshots, optional full history, optional secrets and API keys). When a passphrase is
  given, and always when secrets are included, the payload is AES-256-GCM encrypted under an
  Argon2id-derived key with the manifest as authenticated data. Restore writes secrets first, then
  imports the document as candidate or commits it; snapshots are re-imported only when the
  referenced version exists with the same hash. Available via `POST /api/v1/system/backup|restore`
  (secrets require interactive re-authentication) and `gencore-agent backup|restore` on the console.
- **Factory reset** (`Store.Reset`): the factory document is applied through the Applier; only on
  success are all versions, the candidate and snapshots deleted and the factory document written as
  version 1 (kind `reset`). The API layer additionally wipes secrets, API keys and sessions; the
  audit log is kept. The agent then requires first-boot setup again.
- **Process lock**: `Open` takes an exclusive `flock` on `<dir>/.lock`; CLI tools use
  `OpenReadOnly` (no lock, no seeding) for inspection and fail with a clear message when they need
  write access while the agent runs.

## Migration

`schema_version` integer; `agent/internal/configstore/migrations/NNN_*.go` transform documents forward only.
Agent refuses to load a newer schema than it knows (prevents downgrade corruption; RAUC rollback restores the older agent AND the older running config version).

## Open points

- Commit latency target < 1 s for 1k rules (04-performance-targets.md) implies incremental ACL updates (FW-02).
- Decide whether Central pushes full documents (simple, deterministic) or patches (less bandwidth). Default: full documents + server-side diff.
