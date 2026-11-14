# gencore-agent

The appliance control daemon of Gencore NGFW. One binary per appliance; it owns the data plane
(VPP via govpp), the service-plane engines, telemetry and the local API/UI (see
`docs/plan/01-architecture.md`).

Current scope: process skeleton, operational HTTP endpoints and a self-healing VPP binary-API
connection (AGT-01); transactional configuration store (AGT-02). Renderers, telemetry and the
Central link follow in AGT-03+.

## Build

```sh
make agent            # -> bin/gencore-agent (version/commit injected via -ldflags)
go test -race ./agent/...
```

## Run

```sh
bin/gencore-agent -config /etc/gencore/agent.json -log-level debug -log-format text
bin/gencore-agent -version
bin/gencore-agent validate [-json] config.json   # migrate + decode + semantic validation, exit 1 on errors
```

Exit codes: 0 ok, 2 configuration error, 3 startup error (e.g. port in use), 4 component failure.
SIGINT/SIGTERM trigger a graceful shutdown (10 s grace).

## Configuration

Process configuration is JSON; missing file means defaults. Any key can be overridden with an
environment variable `GENCORE_AGENT_<KEY>` (e.g. `GENCORE_AGENT_VPP_API_SOCKET`).

```json
{
  "listen_addr": "127.0.0.1:9100",
  "data_dir": "/data/gencore",
  "log_level": "info",
  "log_format": "json",
  "vpp": {
    "api_socket": "/run/vpp/api.sock",
    "stats_socket": "/run/vpp/stats.sock",
    "reconnect_min": "500ms",
    "reconnect_max": "30s"
  }
}
```

Unknown keys are rejected so typos fail fast.

## Endpoints (on `listen_addr`)

| Path | Purpose |
|---|---|
| `GET /healthz` | liveness: process is up |
| `GET /readyz` | readiness: runs registered checks (`vpp`, `config`), 503 + JSON when any fails |
| `GET /version` | build info |
| `GET /metrics` | Prometheus: Go/process metrics, `gencore_vpp_connected`, `gencore_vpp_reconnects_total`, `gencore_vpp_connect_failures_total` |

## VPP connection behaviour

`internal/vppconn.Manager` keeps retrying while VPP is absent (exponential backoff with jitter,
bounded by `reconnect_min`/`reconnect_max`), follows govpp health-check events, and after a loss
reconnects and re-runs every registered `OnConnect` hook. Renderers use those hooks to re-sync
desired state after a VPP restart. `internal/vppconn.Stats` reads interface counters from the
stats segment lazily and reconnects after errors.

## Configuration store (AGT-02)

`internal/configstore` versions the appliance configuration document (`pkg/appconfig`) under
`<data_dir>/config/`:

```text
versions/000000001.json   immutable committed documents (pretty JSON; sha256 recorded in the index)
candidate.json            the candidate being edited, if any
index.json                running pointer, version metadata, pending commit-confirm
```

Lifecycle: `SetCandidate` / `SetCandidateJSON` / `PatchCandidate` (RFC 6902) → `Validate`
(semantic checks + engine dry-run through the `Applier`) → `Commit` (writes version N, calls
`Applier.Apply(new, previous)`; on failure re-applies the previous document and records the attempt
as `failed`) → optional `Confirm` when the commit was made with a confirm timeout (unconfirmed
commits revert automatically, also after an agent restart). `Rollback(n)` commits version n's
document as a new version; `Diff` returns an RFC 7386 merge patch plus a unified text diff.
Documents carry `schema_version`; `Migrate` upgrades older documents and refuses newer ones.
An empty store is seeded with `appconfig.Factory()` as version 1. The `config` readiness check
fails while the appliance is degraded (a rollback failed).

## Layout

```text
cmd/gencore-agent/   main: flags, logging, signal handling, component supervision
internal/agentcfg/   process config (defaults → JSON file → env), validation
internal/configstore/ versioned appliance configuration: candidate/commit/confirm/rollback, diff, migrations
internal/health/     /healthz /readyz /version /metrics, readiness check registry
internal/vppconn/    VPP binary API connection manager, backoff, stats reader
internal/version/    build info
```
