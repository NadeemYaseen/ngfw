# gencore-agent

The appliance control daemon of Gencore NGFW. One binary per appliance; it owns the data plane
(VPP via govpp), the service-plane engines, telemetry and the local API/UI (see
`docs/plan/01-architecture.md`).

Current scope (AGT-01): process skeleton, operational HTTP endpoints and a self-healing VPP
binary-API connection. Config store, renderers, telemetry and the Central link follow in AGT-02+.

## Build

```sh
make agent            # -> bin/gencore-agent (version/commit injected via -ldflags)
go test -race ./agent/...
```

## Run

```sh
bin/gencore-agent -config /etc/gencore/agent.json -log-level debug -log-format text
bin/gencore-agent -version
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
| `GET /readyz` | readiness: runs registered checks (currently `vpp`), 503 + JSON when any fails |
| `GET /version` | build info |
| `GET /metrics` | Prometheus: Go/process metrics, `gencore_vpp_connected`, `gencore_vpp_reconnects_total`, `gencore_vpp_connect_failures_total` |

## VPP connection behaviour

`internal/vppconn.Manager` keeps retrying while VPP is absent (exponential backoff with jitter,
bounded by `reconnect_min`/`reconnect_max`), follows govpp health-check events, and after a loss
reconnects and re-runs every registered `OnConnect` hook. Renderers use those hooks to re-sync
desired state after a VPP restart. `internal/vppconn.Stats` reads interface counters from the
stats segment lazily and reconnects after errors.

## Layout

```
cmd/gencore-agent/   main: flags, logging, signal handling, component supervision
internal/agentcfg/   process config (defaults → JSON file → env), validation
internal/health/     /healthz /readyz /version /metrics, readiness check registry
internal/vppconn/    VPP binary API connection manager, backoff, stats reader
internal/version/    build info
```
