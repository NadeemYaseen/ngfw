# Gencore Central

Fleet management for Gencore NGFW appliances. Design: ADR-0014 and `docs/plan/01-architecture.md` §2.

```text
cmd/gencore-central/   serve | migrate | create-token | openapi | version
internal/api/          API gateway: route table → routing, minimum role, audit, OpenAPI (api/openapi/central.v1.json)
internal/store/        PostgreSQL access: device groups, devices, enrolment, API tokens, hash-chained audit log
internal/ca/           internal device CA: init/load, CSR signing, device listener certificate
internal/api/static.go embedded Central UI (central.html, history fallback, CSP)
internal/ingest/       telemetry gateway: table allow-list, identity stamping, limits, forwarding
internal/chmigrate/    embedded ClickHouse migrations over HTTP
internal/alerting/     alert rules, deduplicated state, webhook/email/syslog delivery (ADR-0021)
internal/reporting/    fleet reports: scope, generation (pkg/reports), leader-elected mail schedule (ADR-0116)
internal/correlator/   session correlation for gateway-fed devices (leader-elected, pkg/correlate)
internal/compile/      template + package + overrides + variables → validated appliance document
internal/seal/         AES-256-GCM sealing of secrets at rest (TOTP seeds, IdP client secrets)
internal/oidctest/     in-process OpenID provider for tests
internal/db/           pool, embedded ordered/checksummed migrations under an advisory lock
migrations/postgres/   NNN_name.sql (forward-only; never edit a released file)
migrations/clickhouse/ analytics schema shared with the appliance (tools/ch-validate.sh)
Dockerfile             web build + Go build → distroless non-root image (~18 MB)
deploy/compose/        single VM with PostgreSQL 18 (see its README)
deploy/helm/           Kubernetes chart (external PostgreSQL, 2 replicas, PDB)
```

## API v1 (CEN-01)

| Area | Operations | Minimum role |
|---|---|---|
| meta | `/healthz`, `/readyz`, `/api/v1/openapi.json` | public |
| inventory | groups list/create/delete; devices list (group, status, `label=k=v`), get, create, patch, delete | auditor reads, operator writes |
| auth | login (password + TOTP), logout, me, password change, TOTP setup/confirm/disable, own sessions | public (login), any signed-in user |
| auth (SSO) | combined OIDC/SAML provider list; OIDC login start and callback; SAML SP metadata, login start and ACS | public |
| iam | users list/create/get/update/delete, bindings, password and MFA reset, security settings, OIDC and SAML providers | admin (global) |
| access | API tokens list/create/revoke | admin |
| enrollment | device CA; enrolment tokens list/create/revoke; approve; reset enrolment | auditor (CA), operator, admin (auto-approve tokens, reset) |
| config | templates, policy packages; group and device assignment (variables, overrides); preview, deploy (device, group, scheduled), versions, diff, redeploy | auditor reads, operator writes (templates/packages global; the rest group-scoped) |
| device channel (`:8443`) | CA fetch, enrol (public, token); renew, heartbeat, config fetch and status, telemetry ingest (device certificate) | device |
| audit | entries (cursor paging, filters), export (CSV/NDJSON), chain verification, compliance summary; SIEM forwarding settings (admin) | auditor |
| alerting | active alerts, history, rules (operator), channels with test (admin) | auditor reads |
| reports | fleet report templates; run (PDF or CSV zip, saved or unsaved); send now | auditor reads and downloads, operator writes and sends (fleet-wide roles) |

Sign in with `POST /api/v1/auth/login`: browsers keep the `gc_session` cookie and send
`X-Gencore-CSRF` on changes, and API clients send the returned `gcs_…` token as a bearer token.
Automation uses API tokens (`Authorization: Bearer gct_…`). Create the first administrator with
`gencore-central create-user --name admin` (password on stdin), or a token with `create-token`.

Roles are auditor < operator < admin, bound globally or to one device group (ADR-0016). A
group-scoped user sees only that group's devices, groups and enrolment tokens; fleet-wide areas
(users, tokens, audit, CA, creating groups) need a global binding. Errors are RFC 9457 problem details with a stable
`code`. Every mutation, every 403 and every presented-but-invalid token is audited.

## Enrolling an appliance (ADR-0015)

```sh
gencore-central init-ca                       # once; prints the CA fingerprint
curl -H "Authorization: Bearer gct_…" -d '{"name":"branch","ttl_hours":24}' \
  http://central:8080/api/v1/enrollment-tokens  # returns secret, ca_fingerprint and the command
# on the appliance:
gencore-agent enroll --central https://central:8443 --token gce_… --ca-fingerprint sha256:…
# approve in Central (unless the token auto-approves), then restart gencore-agent
```

The agent keeps its key in `<data_dir>/central/device.key` (0600). It sends a heartbeat every
minute and renews its 90-day certificate once two thirds of the lifetime has passed. Disabling a
device or resetting its enrolment takes effect on its next call.

## Single sign-on with OIDC (ADR-0017)

Register Central with the identity provider as a confidential client. The redirect URI is
`$GENCORE_CENTRAL_PUBLIC_URL/api/v1/auth/oidc/callback`. Then add the provider:

```sh
curl -H "Authorization: Bearer gct_…" -d '{
  "name": "Corporate SSO", "issuer": "https://login.example.com", "client_id": "central",
  "client_secret": "…", "trust_idp_mfa": true,
  "mappings": [{"claim": "ngfw-admins", "role": "admin", "group_id": null},
               {"claim": "emea-netops", "role": "operator", "group_id": "<emea group id>"}]
}' http://central:8080/api/v1/oidc-providers
```

The login page links to `/api/v1/auth/oidc/<id>/start?return_to=/`. Users are created on first
login. With mappings, their bindings follow their IdP groups at every login. Keep one local admin
as break-glass access.

## Single sign-on with SAML 2.0 (ADR-0025)

SAML needs `GENCORE_CENTRAL_PUBLIC_URL` and the secrets key. Central generates its own
service-provider key pair the first time it is needed.

1. Give the IdP Central's metadata: `$GENCORE_CENTRAL_PUBLIC_URL/api/v1/auth/saml/metadata`.
   That address is also the SP entity ID. The ACS is `…/api/v1/auth/saml/acs` (HTTP-POST).
2. Configure the IdP to send a persistent NameID (or an e-mail NameID). Transient NameIDs are
   refused. Signatures must be SHA-256 or stronger.
3. Add the provider with the IdP's metadata XML pasted in:

```sh
jq -n --rawfile md idp-metadata.xml '{name: "ADFS", metadata_xml: $md,
  username_attribute: "", groups_attribute: "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
  email_attribute: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
  trust_idp_mfa: true,
  mappings: [{claim: "ngfw-admins", role: "admin", group_id: null}]}' |
  curl -H "Authorization: Bearer gct_…" --data @- http://central:8080/api/v1/saml-providers
```

An empty `username_attribute` uses the NameID as the user name. Attributes match on `Name` or
`FriendlyName`. The answer shows the IdP's SSO URL and signing certificates with their expiry.
For a certificate rollover, `PUT` the provider with the new metadata. Central never fetches
metadata by itself.

Only sign-ins started from Central are accepted. To link from an IdP portal, use
`/api/v1/auth/saml/<id>/start?return_to=/`. Single logout works in both directions (ADR-0109).

**Rotating Central's SAML key (ADR-0114).** Central signs requests and decrypts assertions
with one RSA key whose certificate is valid for 10 years. To replace it (a suspected leak, a
yearly rotation policy), use the Sign-in providers page or the `/api/v1/saml/sp-keys` routes:

1. `POST /api/v1/saml/sp-keys/prepare`: the metadata now lists the current and the next key.
   Refresh Central's metadata at every IdP (upload it where the IdP does not fetch the URL).
2. `POST .../activate`: Central signs with the new key. Assertions still encrypted to the old
   key are decrypted for 30 days. An IdP that never received the new metadata refuses
   Central's requests until it does.
3. `POST .../retire` deletes the old key at once; otherwise it goes after 30 days.
   `POST .../cancel` discards a prepared key.

## Security keys (WebAuthn, ADR-0024)

Users can add hardware security keys or platform passkeys as a second factor, alongside or
instead of TOTP. Use **Account security** in the web UI, or the `/api/v1/auth/mfa/webauthn`
routes. The password is still required. After it, the login page offers whichever factors the
account has: `auth.mfa_required` lists them in `mfa_methods`.

The relying party is the host of `GENCORE_CENTRAL_PUBLIC_URL`. It must be `https`; `localhost`
is accepted for development. Changing that host invalidates all registered keys.

An admin can clear a user's TOTP and keys with `DELETE /api/v1/users/{id}/mfa`, for a lost
key. While `require_admin_mfa` is on, an administrator cannot remove their own last second
factor.

**Attestation policy (ADR-0115).** By default any key or passkey can be registered. With
`require_attestation` (`PUT /api/v1/settings/webauthn-attestation`), a new key must prove its
model against the FIDO Metadata Service: an attestation that chains to the model's roots, for
a model not reported compromised. `allowed_aaguids` narrows it to listed models. Synced
passkeys (iCloud Keychain, Google Password Manager) cannot prove a model, so they can no longer
be added. Keys registered before keep working; the compliance summary counts them.

Central downloads the FIDO metadata daily while the policy is on (`download_metadata`). Without
Internet access, download the blob from https://mds3.fidoalliance.org/ elsewhere and upload it
(`PUT /api/v1/settings/fido-metadata`). Central verifies its signature and refuses one older
than the blob it holds. Registration stops when the metadata is more than 30 days past its
next update. A key whose model is later reported compromised can no longer sign in, with or
without the policy.

## Managing appliance configuration (ADR-0018)

A device's document is compiled from three layers. The template comes first, a full appliance
document with `${variables}`. The policy package then replaces `policy`. The device's override
merge patch goes last. Variables resolve device first, then group, then template defaults, then
the built-ins `device.name`, `device.id`, `device.serial` and `group.name`. The result is
validated with the appliance's own validator before it is stored as a version.

Devices pick up the newest due version at their next heartbeat and commit it with
commit-confirmed. The commit is confirmed at the following heartbeat, so a push that cuts a
device off reverts by itself. Each device reports applied or failed. A device whose running
configuration no longer matches its applied version shows `drift: true`; redeploying restores
it.

## Web UI (UI-08)

`make central` builds the web app (`web/central.html`) and embeds it, and the container image
always includes it. Central serves it at `/`, and every client route falls back to the app.
Session cookies are `Secure`, so serve Central over HTTPS (a TLS proxy, or the TLS variables
below). Browsers also accept them on `http://localhost`.

## Telemetry ingest (ADR-0020)

With `GENCORE_CENTRAL_CLICKHOUSE_URL` set, Central creates its ClickHouse schema at start-up.
It then accepts telemetry batches from enrolled devices at `/device/v1/telemetry/<table>`.
Each row is stamped with the device id from the client certificate, and a row naming another
device rejects the batch. One replica, elected through PostgreSQL, correlates sessions for these
devices every minute. Set `GENCORE_CENTRAL_CORRELATE=false` to turn that off. Appliances opt in with `telemetry.via_central: true` in `agent.json`.
They then need no ClickHouse credentials. In compose, start ClickHouse with
`--profile telemetry` and set `CENTRAL_CLICKHOUSE_URL=http://clickhouse:8123`.

## Custom alert conditions (ADR-0117)

Alert rules of kind `telemetry_query` (ADR-0117) are conditions of your own over telemetry:
a metric (traffic, download, upload, connections, blocked connections, distinct clients, IDS
alerts) over the last minutes, with optional filters (application, category, zone, client
network, server port, site, IDS severity), above or below a threshold, per appliance, per
client or for the whole scope. Central builds parameterised read-only SQL from these fields;
no query text is accepted. With `below`, active appliances that sent nothing fire too.

## Third-party flows (ADR-0125)

Central collects NetFlow v5/v9, IPFIX and sFlow v5 from routers and switches.
- **Turning it on:** set `GENCORE_CENTRAL_FLOW_LISTEN` (NetFlow and IPFIX, for example
  `:2055`) and/or `GENCORE_CENTRAL_SFLOW_LISTEN` (`:6343`). ClickHouse is required.
- **Sources:** register each exporter under Flow sources (`/api/v1/flow-sources`). Packets from
  other addresses are dropped; the last 50 such addresses are listed in the UI so they can be
  added with one click. UDP has no authentication, so also restrict the ports to your network
  devices with an ACL.
- **Sampling:** stored bytes and packets are scaled by the sampling rate. The rate is the
  source's override, else the rate the exporter announces (v5 header, v9 and IPFIX option
  records, sFlow samples), else 1. The rate is stored with each row.
- **Interface names** come from the source's manual table or SNMP (v2c, or v3 authPriv with
  SHA and AES; polled every 6 hours and on demand). SNMP needs `GENCORE_CENTRAL_SECRETS_KEY_FILE`,
  which seals the community and passphrases.
- **Storage:** flows go to `gencore.ext_flows` (30 days) and hourly interface load to
  `gencore.ext_interface_1h` (a year). They are kept apart from the firewall's own `flows`.
- **Several replicas:** keep each exporter on one replica (source-address affinity on the UDP
  load balancer), so its NetFlow v9 and IPFIX templates stay in one place. The Helm chart's
  `flowCollector` values do this and keep the source address.

## IPDR: subscriber lookups (ADR-0183)

Who held a public address and port at a time, over every appliance and router of a tenant, with
cases and signed reports. The pages are under **IPDR** for administrators. Users with the role
`ipdr` sign in at `/ipdr/login` (for a tenant: `/ipdr/login?tenant=<id>`) and see nothing else.

- **Needs** ClickHouse for the records. Cases, searches and the signing key are in PostgreSQL;
  the key is sealed with `GENCORE_CENTRAL_SECRETS_KEY_FILE`.
- **Retention:** `GENCORE_CENTRAL_IPDR_DAYS` (1 to 3650). Cases are never deleted, and a tenant
  that has cases cannot be deleted.
- **Other vendors' routers** are added under IPDR › Routers, which also generates their
  configuration. Central takes:
  - NAT logs by syslog of MikroTik (RouterOS) and Juniper (Junos: sessions, port block
    allocation, deterministic NAT), on `GENCORE_CENTRAL_SYSLOG_LISTEN`, UDP and TCP;
  - NAT events in IPFIX and NetFlow v9 (RFC 8158), on `GENCORE_CENTRAL_FLOW_LISTEN`;
  - logins by RADIUS accounting, on `GENCORE_CENTRAL_RADIUS_LISTEN`, and read from MikroTik's API
    every minute (PPP users, DHCP leases, delegated IPv6 prefixes).
- **Accepted senders** are registered addresses only, so the router's source address must reach
  Central unchanged: no source NAT in front (some
  Docker setups rewrite it: the sender then shows under IPDR › Routers as refused). Syslog has no authentication: restrict
  the ports to your routers with an ACL.
- **Times** are those of arrival at Central, not the router's clock. Keep Central on NTP.
- **Nothing is dropped silently:** records wait in memory while ClickHouse is away (512 MiB per
  table); beyond that, and for lost IPFIX messages, a router's silence or Central's own downtime,
  an interruption is stored and answers about that period say so.
- **Several replicas:** keep each router on one replica (the Helm chart's `ipdr.receiver` does).
- **Measured** (one development machine with ClickHouse beside it, 2027-01-01): 137,000
  syslog messages a second over TCP and 20,000 over UDP without loss; at 60,000 over UDP 0.02%
  were lost with the system's small default buffer. Not measured with real routers.
- **UDP buffer:** set `net.core.rmem_max=33554432` (sysctl) on Central's host, so that bursts of
  UDP syslog fit. Messages the kernel still drops are noticed and stored as an interruption.

## Fleet reports (ADR-0116)

Reports are the appliance's reports (ADR-0111) over many appliances: the same sections and
filters, read from Central's ClickHouse, plus an **Appliances** section (traffic per appliance,
silent ones listed with zeros). Top clients are counted per appliance, since private addresses
repeat across sites. A template covers the whole fleet or a group, optionally narrowed to
listed appliances. The scope is resolved at each run, so new appliances in a group are included
and pending ones never are.

Scheduled templates are mailed through alerting email channels (their mail server and
recipients, set by administrators) an hour after each day, week or month ends in the template's
time zone. One replica sends them, holding a PostgreSQL lock. A failed delivery is retried every
15 minutes; a new or rescheduled template starts with the next period. Reports need
`GENCORE_CENTRAL_CLICKHOUSE_URL`; without it the run and send routes answer 503.

## Configuration

| Variable | Meaning |
|---|---|
| `GENCORE_CENTRAL_DB_URL` / `GENCORE_CENTRAL_DB_URL_FILE` | PostgreSQL URL, or a file holding it |
| `GENCORE_CENTRAL_LISTEN` | listen address (default `:8080`) |
| `GENCORE_CENTRAL_TLS_CERT`, `GENCORE_CENTRAL_TLS_KEY` | serve HTTPS directly |
| `GENCORE_CENTRAL_LOG_LEVEL` | debug, info, warn, error |
| `GENCORE_CENTRAL_CA_DIR` | device CA directory (`ca.crt`, `ca.key`); enables the device listener |
| `GENCORE_CENTRAL_DEVICE_LISTEN` | device listener address (default `:8443`) |
| `GENCORE_CENTRAL_DEVICE_HOSTNAMES` | comma-separated names and IPs in the listener's certificate |
| `GENCORE_CENTRAL_SECRETS_KEY_FILE` | 64 hex characters that seal TOTP seeds, IdP client secrets and the secrets Central distributes to devices (ADR-0106); without it they cannot be stored. Back it up separately from the database: the sealed values cannot be opened without it |
| `GENCORE_CENTRAL_HEARTBEAT_INTERVAL` | interval devices are asked to check in at (default `60s`, `10s`–`1h`); shorter means faster pushes, more load |
| `GENCORE_CENTRAL_PUBLIC_URL` | external base URL; required for OIDC and SAML sign-in and security keys (WebAuthn relying party) |
| `GENCORE_CENTRAL_FIDO_MDS_URL` | where the FIDO metadata is downloaded from (default `https://mds3.fidoalliance.org/`; ADR-0115) |
| `GENCORE_CENTRAL_CLICKHOUSE_URL`, `_USER`, `_PASSWORD_FILE` | telemetry store; enables the ingest gateway and ClickHouse migrations |
| `GENCORE_CENTRAL_FLOW_LISTEN`, `GENCORE_CENTRAL_SFLOW_LISTEN` | UDP addresses of the third-party flow collector (NetFlow v5/v9 and IPFIX; sFlow v5), for example `:2055` and `:6343`; need ClickHouse; off when unset (ADR-0125) |
| `GENCORE_CENTRAL_SYSLOG_LISTEN`, `GENCORE_CENTRAL_RADIUS_LISTEN` | addresses for routers' NAT logs (syslog, UDP and TCP), for example `:5514`, and RADIUS accounting, `:1813`; need ClickHouse; off when unset (ADR-0183) |
| `GENCORE_CENTRAL_IPDR_DAYS` | days the NAT log, sessions and logins are kept (1 to 3650); unset: as the tables were created |
| `GENCORE_CENTRAL_CLICKHOUSE_CLUSTER` | name of a ClickHouse cluster (`remote_servers`): the schema is created sharded by device and replicated (ADR-0107); the user's profile must carry the settings in `deploy/clickhouse-cluster/users.xml`, which Central checks at start |

## Tests

`make pg-test` runs everything against a throwaway PostgreSQL 18 container. Without
`GENCORE_PG_URL` the database tests skip; CI runs them in the `central-postgres` job.

Next: enrolment and device certificates (CEN-02), human IAM (CEN-03), policy service (CEN-04).
