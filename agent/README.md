# gencore-agent

The appliance control daemon of Gencore NGFW. One binary per appliance; it owns the data plane
(VPP via govpp), the service-plane engines, telemetry and the local API/UI (see
`docs/plan/01-architecture.md`).

Current scope: process skeleton, operational HTTP endpoints and a self-healing VPP binary-API
connection (AGT-01); transactional configuration store (AGT-02); local management API with
authentication, roles, audit log and live events (AGT-06, ADR-0009); backup/restore, factory
reset and snapshots (AGT-09). Renderers, telemetry and the Central link follow in AGT-03+.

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
bin/gencore-agent openapi > api/openapi/agent.v1.json          # regenerate the API contract (also: make schema)
echo 'a-long-passphrase' | bin/gencore-agent set-password admin  # console/recovery: set a local user's password
bin/gencore-agent backup -out b.json [-include-secrets -passphrase-file pp] [-include-history]  # works while the agent runs
bin/gencore-agent restore [-mode candidate|commit] [-secrets] [-api-keys] [-passphrase-file pp] b.json  # agent must be stopped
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
  },
  "telemetry": {
    "disabled": false,
    "clickhouse_url": "http://127.0.0.1:8123",
    "database": "gencore",
    "username": "",
    "password_file": "",
    "flush_interval": "2s",
    "batch_rows": 10000,
    "batch_bytes": 4194304,
    "disk_quota_bytes": 536870912,
    "health_interval": "10s",
    "ipfix_listen": "127.0.0.1:4739",
    "ipfix_pen": 0,
    "eve_socket": "/run/gencore/suricata-eve.sock",
    "correlate": true
  },
  "renderers": {
    "enabled": false,
    "root": "/",
    "strict": true,
    "kea_hook_dir": ""
  },
  "dataplane": {
    "enabled": false,
    "drift_interval": "1m",
    "ports": { "eth1": { "device": "eth1" }, "eth2": { "host": "ens5" } }
  },
  "updates": {
    "disabled": false,
    "seed_root": "/usr/share/gencore/tuf/root.json",
    "rauc_command": "rauc",
    "rauc_system_conf": "/etc/rauc/system.conf",
    "compatible": "",
    "reboot_command": ["systemctl", "reboot"]
  },
  "api": {
    "disabled": false,
    "listen_addr": ":443",
    "tls_cert_file": "",
    "tls_key_file": "",
    "insecure_http": false,
    "session_ttl": "12h",
    "idle_timeout": "30m",
    "lockout_threshold": 5,
    "lockout_duration": "15m",
    "max_body_bytes": 4194304
  }
}
```

Unknown keys are rejected so typos fail fast. `api.insecure_http` is only accepted with a loopback
`api.listen_addr` (development). Empty TLS paths mean `<data_dir>/tls/api.{crt,key}`, generated
self-signed on first start; replace them with an operator certificate for production.

## Endpoints (on `listen_addr`)

| Path | Purpose |
|---|---|
| `GET /healthz` | liveness: process is up |
| `GET /readyz` | readiness: runs registered checks (`vpp`, `config`, `telemetry`), 503 + JSON when any fails |
| `GET /version` | build info |
| `GET /metrics` | Prometheus: Go/process metrics, VPP connection (`gencore_vpp_connected`, `gencore_vpp_reconnects_total`, `gencore_vpp_connect_failures_total`), VPP stats segment (`gencore_vpp_stats_up`, `gencore_vpp_interface_*_total{interface}`, `gencore_vpp_vector_rate`, `gencore_vpp_input_rate`, `gencore_vpp_worker_vector_rate{worker}`, `gencore_vpp_errors_total{counter}` for non-zero counters, `gencore_vpp_buffer_pool_*{pool}`), telemetry, IPFIX and EVE metrics |

## Management API (AGT-06, on `api.listen_addr`, HTTPS)

The same listener serves the web UI at `/` when it is embedded (`make appliance` builds `web/dist`
into the binary via package `webui`); API-only builds answer `/` with a short notice.

The full contract is `api/openapi/agent.v1.json` (also served at `GET /api/v1/openapi.json`).
Design decisions: `docs/adr/0009-local-api-auth.md`.

| Area | Endpoints |
|---|---|
| First boot | `GET/POST /api/v1/auth/setup` — set the first admin password while no admin has a credential (the factory config has **no default password**) |
| Sessions | `POST /api/v1/auth/login` (bearer token + `gencore_session` cookie + CSRF token), `GET /api/v1/auth/session`, `POST /api/v1/auth/logout`, `PUT /api/v1/auth/password` |
| Two-factor (ADR-0012) | `GET /api/v1/auth/mfa`, `POST /api/v1/auth/mfa/enroll`, `POST /api/v1/auth/mfa/confirm`, `DELETE /api/v1/auth/mfa`, `DELETE /api/v1/auth/users/{name}/mfa`; login takes `otp`; `system.api.require_admin_mfa` restricts admins without a factor to enrolment |
| Users / keys (admin) | `GET /api/v1/auth/users`, `PUT /api/v1/auth/users/{name}/password`, `DELETE /api/v1/auth/users/{name}/sessions`, `GET /api/v1/auth/sessions`, `GET/POST /api/v1/auth/api-keys`, `DELETE /api/v1/auth/api-keys/{id}` |
| Configuration | `GET /api/v1/config/{status,running,export,candidate,versions,versions/{n},diff}`, `PUT/PATCH/DELETE /api/v1/config/candidate`, `POST /api/v1/config/{validate,commit,confirm,rollback/{n}}` |
| Snapshots | `GET/POST /api/v1/config/snapshots`, `DELETE /api/v1/config/snapshots/{name}`, `POST /api/v1/config/snapshots/{name}/restore` |
| Backup / reset (admin) | `POST /api/v1/system/backup` (download; secrets need passphrase + password), `POST /api/v1/system/backup/inspect`, `POST /api/v1/system/restore?mode=candidate\|commit&secrets=&api_keys=` (`X-Backup-Passphrase`), `POST /api/v1/system/factory-reset` |
| System / audit | `GET /api/v1/system/{version,health,dataplane,hardware}`, `POST /api/v1/system/support-bundle` (admin; redacted tar.gz), `GET /api/v1/audit`, `GET /api/v1/audit/verify` |
| Analytics | `GET /api/v1/analytics/dashboard?window=15m\|1h\|6h\|24h\|7d`, `GET /api/v1/analytics/{sessions,alerts,clients}` with typed filters and `before` cursors (fixed, parameterised, read-only ClickHouse queries; `analytics:read`) |
| Live events | `GET /api/v1/events` (WebSocket; `hello`, `config.*`, `vpp.state`) |
| Schemas | `GET /api/v1/schemas/config`, `GET /api/v1/openapi.json` |

Authentication: `Authorization: Bearer <session or API key>`, `X-API-Key`, or the session cookie
(browser; mutating requests must add `X-CSRF-Token`). Roles: `auditor` ⊂ `operator` ⊂ `admin`;
every route declares one permission and `TestAuthzMatrix` checks the matrix. Local users and
`system.api.allowed_cidrs` come from the running appliance configuration; password hashes are
`secret://` references resolved from `<data_dir>/secrets/`. Errors are RFC 9457 problem details
(`application/problem+json`) with a stable `code`.

Audit: `<data_dir>/audit/audit.jsonl`, hash-chained JSON Lines (rotated by size); every mutation,
export, login attempt, lockout and denied request is recorded; `GET /api/v1/audit/verify` re-hashes
the chain.

## Telemetry pipeline (AGT-05)

`internal/telemetry` batches rows per ClickHouse table and inserts them through the HTTP
interface (`INSERT … FORMAT JSONEachRow`, gzip). When ClickHouse is unreachable, batches spill to
`<data_dir>/telemetry/<table>/` (quota `telemetry.disk_quota_bytes`) and are replayed in order
once it answers again; flow-like tables drop the newest data when the quota is reached, alert-like
tables evict the oldest. Rows carry `device_id` from `<data_dir>/device-id`. The `telemetry`
readiness check fails only when data is being lost. Metrics: `gencore_telemetry_rows_total`,
`gencore_telemetry_batches_total`, `gencore_telemetry_flush_seconds`,
`gencore_telemetry_disk_buffer_bytes`, `gencore_telemetry_sink_up`. The first source samples
`device_health` (VPP interface counters, agent runtime) every `telemetry.health_interval`.
Design: `docs/adr/0010-telemetry-pipeline.md`.

The embedded IPFIX collector (`internal/ipfix`, TEL-03) listens on `telemetry.ipfix_listen`
(default `127.0.0.1:4739`), decodes VPP flowprobe and Gencore session-context/app-metadata
records (enterprise IEs under `telemetry.ipfix_pen`), joins them on the 5-tuple and writes
`gencore.flows`. Metrics: `gencore_ipfix_packets_total`, `gencore_ipfix_records_total{kind}`,
`gencore_ipfix_joins_total{result}`, `gencore_ipfix_errors_total{reason}`,
`gencore_ipfix_session_contexts`. Design: `docs/plan/06-ipfix-design.md`.

The EVE consumer (`internal/eve`, IDS-05) listens on `telemetry.eve_socket` (default
`/run/gencore/suricata-eve.sock`, mode 0660) for Suricata's EVE output and writes `ids_alerts`,
`dns_events` (EVE DNS v2 and v3), `tls_events` and `http_events`. Suricata side: `engines/suricata/suricata.yaml.tmpl` already points its `eve-log` output
(`filetype: unix_stream`) at this socket.

The consumer never blocks Suricata; pressure is handled by the pipeline policies (alerts evict
the oldest buffered data, protocol events likewise). `flow`, `stats` and `fileinfo` records are
counted and skipped (flows come from IPFIX; `fileinfo` has no table in schema v1). Session ids
and zones are filled by the correlation engine (TEL-06) from `flow_id` and the 5-tuple. Metrics:
`gencore_eve_events_total{type}`, `gencore_eve_errors_total{reason}`, `gencore_eve_connections`.

## Engine renderers (AGT-04)

With `renderers.enabled` (off by default; the GencoreOS image turns it on) the config store's
`Applier` is `internal/render.Pipeline`: FRR (`/etc/frr/frr.conf`), Kea (`/etc/kea/kea-dhcp4.conf`)
Unbound (`/etc/unbound/unbound.conf`) and strongSwan (`/etc/swanctl/conf.d/gencore.conf`) are
generated in Go (ADR-0011), validated on staged
copies during validate/commit (`vtysh --dryrun`, `kea-dhcp4 -t`, `unbound-checkconf`; a missing
tool is an error when `renderers.strict`), written only when changed and reloaded through
systemd; a failed reload restores the previous file. At startup the running configuration is
re-applied.

Every 5 minutes, holding the commit lock, the agent applies the running configuration to the
engines again:

- a file changed or removed by hand is written back, and its engine reloaded;
- an engine that should run is started;
- drift is logged and published as `engines.drift_repaired`.

An Unbound change of `module-config` restarts Unbound rather than reloading it (ADR-0094
addendum). Reference output: `internal/render/testdata/`.

## Data plane renderer (AGT-03, ADR-0026)

With `dataplane.enabled` the configuration store programs VPP over the binary API
(`internal/vpprender`). This is the first stage of the chain, before the engine renderers,
because FRR, Kea and Unbound bind to the linux-cp interfaces it creates.

- **What it programs:** interfaces, VLANs, MTU, MAC, admin state, the DHCP client, VRF tables,
  addresses, linux-cp pairs (netns `dataplane`) and static routes. The management interface
  stays in the host stack.
- **`dataplane.ports`** binds each logical name to a NIC. `device` is a VPP device that
  startup.conf has named. `host` makes the agent create an af_packet interface on a kernel
  interface, for VMs and the lab. An interface without a port is a commit problem
  (`dataplane.no_port`).
- **What it touches:** only objects it owns: interfaces tagged `gc:<name>`, tables named `gc:…`,
  and routes in the `gencore-static` FIB source (priority 15, so static routes win over FRR's
  `lcp-rt`). It never touches untagged interfaces or CLI routes.
- **Reconcile:** each commit reads VPP back, applies the ordered difference, and repeats until
  VPP matches. linux-nl can overwrite an MTU just after the first linux-cp pair appears. A
  commit while VPP is down fails with `dataplane.unavailable`.
- **Re-sync:** every VPP (re)connect re-syncs the running configuration, and
  `dataplane.drift_interval` repairs changes made behind the agent's back. Repairs publish
  `dataplane.drift_repaired`. Metrics: `gencore_vpp_render_operations_total`,
  `gencore_vpp_drift_repairs_total`, `gencore_vpp_render_errors_total`. The readiness check is
  `dataplane`.
- **Firewall (FW-02, ADR-0027):** `policy` compiles onto the ACL plugin. Every zoned interface
  gets `gc:in:<if>` and `gc:out:<if>`, and allow rules become `permit+reflect` at both points,
  because the plugin's sessions are per interface. Zone address sets come from connected subnets
  and static or default routes, by longest prefix match. Rule features the ACL plugin cannot
  enforce (apps, users, schedules, IPS, FQDN/geo objects) are commit errors. `reject` is
  enforced as `deny`, with a warning.
- **NAT (FW-03, ADR-0028):** source NAT (masquerade or pool) uses the nat44-ed output feature on
  the egress zone's interfaces. Port forwards are tagged `out2in-only` static mappings. The
  policy matches traffic after destination NAT, so rules name the internal server and port.
  Static 1:1 and NAT64 rules are commit errors for now.
- **Flow export (TEL-03, ADR-0029):** with `dataplane.flows` (on by default), VPP exports
  flowprobe records over a dedicated TAP (`gc-ipfix`, 169.254.255.2) into the `dataplane` netns.
  The IPFIX collector binds there (`dataplane.netns_path` overrides the path, for example when
  VPP runs in a container).
  - flowprobe observes every data-plane interface except NAT outside interfaces, so rows carry
    inside addresses.
  - The collector drops duplicate transmit records and holds packets that arrive before their
    template.
  - Stage 1 exports IPv4 only.
- **Bindings:** `internal/vppapi` is generated by `tools/gen-binapi.sh` from the `.api.json`
  files of our VPP build (currently 26.10). Regenerate it on every VPP upgrade.
- **Live test:**

  ```sh
  tools/vpp-dev/vpp-dev.sh <dir with the dataplane.yml .debs>
  GENCORE_VPP_SOCKET=$(tools/vpp-dev/vpp-dev.sh socket) go test -run TestLiveVPP ./agent/internal/vpprender/
  tools/vpp-dev/vpp-dev.sh <debs>   # fresh VPP: run the firewall test on its own instance (see STATUS)
  GENCORE_VPP_CONTAINER=gc-vpp GENCORE_VPP_SOCKET=$(tools/vpp-dev/vpp-dev.sh socket) go test -run TestLiveFirewall ./agent/internal/vpprender/
  # likewise TestLiveNAT, each on a fresh instance
  ```

## GeoIP enrichment (TEL-08)

When the DB-IP Lite files exist (`telemetry.geoip_country_file`, `telemetry.geoip_asn_file`,
by default under `/var/lib/gencore/geoip/`), the IPFIX collector adds country and ASN to public
addresses in `flows`. `gencore-agent geoip-update` fetches the month's files, validates them and
swaps them in atomically. The agent reloads them within an hour. The data is CC BY 4.0, so UIs
showing it must credit DB-IP (`geoip.Attribution`).

## Updates (AGT-08)

When the device is enrolled in Central and the image ships a TUF root (`updates.seed_root`),
`internal/updater` handles the update offers in heartbeat replies (ADR-0022 §6). For each offer
it checks the following, and stops at the first failure:

1. it refreshes TUF metadata over the device channel against its own root;
2. it resolves the target through its class delegation;
3. it checks the class, the RAUC `compatible` string, `min_agent_version`, and that the version
   is not lower than the installed one (unless the rollout allows a downgrade);
4. it streams the artefact to disk, verifying TUF's length and SHA-256.

Installers:

- `os` runs `rauc install` (RAUC checks its own signature) and reboots only when the rollout
  allows it and the maintenance window is still open.
- `geoip` validates the DB-IP file and swaps it in.
- `rulesets` and `feeds` are refused until their installers exist.

Progress is reported to `POST /device/v1/updates/status`. State lives in `<data_dir>/updater/`.
A failed offer is retried up to three times, 15 minutes apart. Rejected and installed offers are
final.

The local API shows the updater's state at `GET /api/v1/system/updates`, and the appliance UI
shows it under System › Updates. The state covers:

- installed versions per class;
- the update being applied, if any;
- the last outcome of each offer;
- whether an installed update is waiting for a reboot, meaning it finished after the last boot
  (`btime` in `/proc/stat`).

When updates are off, the response says why: not enrolled, no seed root, or disabled. An admin
session can call `POST /api/v1/system/updates/reboot` to run `updates.reboot_command`. That is
allowed only while a reboot is pending and no update is running. The call is audited.

## Local override (AGT-07, ADR-0023)

An admin can stop Central from changing an enrolled appliance. Use System › Central in the UI,
or `PUT /api/v1/system/central/override` with `{"enabled": true, "reason": "..."}`. Each change
is audited.

The setting is stored in `<data_dir>/central/local-override.json`, outside the configuration
document, so no Central push can turn it off.

While the override is on:

- Central configuration versions are not fetched or committed;
- software update offers are not started;
- neither is reported as failed, so both stay pending in Central;
- heartbeats, drift reporting, telemetry and certificate renewal continue;
- a provisional commit already in place is still confirmed;
- every heartbeat carries the override, and Central shows it on the device.

Turning it off applies Central's desired version and the open offers at the next heartbeat.
That replaces any local changes made in the meantime. A corrupt override file stops the device
channel from opening, rather than silently dropping the override. `GET /api/v1/system/central`
reports the link: Central URL, device ID, last contact and error, applied, pending and rejected
Central versions, and the override.

## SIEM forwarding (TEL-11)

`system.logging.remote` in the appliance configuration lists syslog/SIEM targets
(`address` host:port, `protocol` udp|tcp|tls, `format` rfc5424|cef|json). Every audit entry and
every IDS alert is forwarded to each target; TCP/TLS use octet-counting framing and TLS verifies the
server certificate. Each target has a 10 000-message queue that drops the oldest message when the
SIEM is down (`gencore_syslog_sent_total`, `gencore_syslog_dropped_total`, `gencore_syslog_errors_total`).
Targets are reconfigured on every commit. The RFC 5424 SD-ID uses the IANA example PEN until
Gencore's is assigned.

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
snapshots.json            named pointers to versions (AGT-09)
.lock                     flock taken by the running agent; CLI tools open read-only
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
internal/configstore/ versioned appliance configuration: candidate/commit/confirm/rollback, diff, migrations, snapshots, factory reset, process lock
internal/backup/     backup bundles (gencore-backup/1): manifest + AES-GCM/Argon2id encrypted payload, restore
internal/api/        management API: route table, authn/authz middleware, handlers, OpenAPI generator, WebSocket events, TLS bootstrap
internal/auth/       Argon2id/bcrypt passwords, in-memory sessions, persisted API keys, lockout + IP rate limit
internal/audit/      hash-chained append-only audit log with rotation and verification
internal/secrets/    secret:// store, values AES-256-GCM under the keyring (SEC-05, ADR-0124)
internal/keyring/    key-encryption key: TPM 2.0 sealed (tpm2-tools) or a root-only file
internal/events/     non-blocking in-process event bus
internal/telemetry/  ClickHouse HTTP sink, per-table batchers, disk spill/replay, device_health source
internal/deviceid/   stable appliance UUID (<data_dir>/device-id)
internal/ipfix/      IPFIX/NetFlow v9 collector: GoFlow2 decoder, Gencore IE mapper, session-context join → flows
internal/eve/        Suricata EVE consumer (unix socket) → ids_alerts, dns/tls/http_events
internal/central/    Gencore Central enrolment (pinned CA fingerprint) and mTLS device channel: heartbeat, renewal, config sync (commit-confirmed, drift hash), telemetry sink (via_central)
internal/syslogfwd/  SIEM forwarding of audit entries and IDS alerts (RFC 5424 / CEF / JSON over UDP, TCP, TLS)
internal/support/    support bundle (tar.gz, redaction, best-effort collectors, manifest)
../pkg/correlate/    session correlation engine (ADR-0013): incremental INSERT…SELECT into sessions, watermark
internal/identity/   client identity sources → client_identity (Kea DHCPv4 leases via the control socket)
internal/analytics/  dashboard query catalogue over the ClickHouse HTTP interface (GET = read-only, bound params)
internal/integration/ tests against real services (GENCORE_CH_URL=http://…:8123 go test ./agent/internal/integration/)
internal/render/     engine renderer pipeline (configstore.Applier): FRR, Kea, Unbound, strongSwan; systemd control
internal/health/     /healthz /readyz /version /metrics, readiness check registry
internal/vppconn/    VPP binary API connection manager, backoff, stats reader and snapshot
internal/vppmetrics/ stats segment → Prometheus collector and cached snapshots for the API (TEL-01)
internal/version/    build info
```
