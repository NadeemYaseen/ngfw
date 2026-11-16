# Gencore Central

Fleet management for Gencore NGFW appliances. Design: ADR-0014 and `docs/plan/01-architecture.md` §2.

```text
cmd/gencore-central/   serve | migrate | create-token | openapi | version
internal/api/          API gateway: route table → routing, minimum role, audit, OpenAPI (api/openapi/central.v1.json)
internal/store/        PostgreSQL access: device groups, devices, enrolment, API tokens, hash-chained audit log
internal/ca/           internal device CA: init/load, CSR signing, device listener certificate
internal/seal/         AES-256-GCM sealing of secrets at rest (TOTP seeds, IdP client secrets)
internal/oidctest/     in-process OpenID provider for tests
internal/db/           pool, embedded ordered/checksummed migrations under an advisory lock
migrations/postgres/   NNN_name.sql (forward-only; never edit a released file)
migrations/clickhouse/ analytics schema shared with the appliance (tools/ch-validate.sh)
Dockerfile             distroless non-root image (~14 MB)
deploy/compose/        single VM with PostgreSQL 18 (see its README)
deploy/helm/           Kubernetes chart (external PostgreSQL, 2 replicas, PDB)
```

## API v1 (CEN-01)

| Area | Operations | Minimum role |
|---|---|---|
| meta | `/healthz`, `/readyz`, `/api/v1/openapi.json` | public |
| inventory | groups list/create/delete; devices list (group, status, `label=k=v`), get, create, patch, delete | auditor reads, operator writes |
| auth | login (password + TOTP), logout, me, password change, TOTP setup/confirm/disable, own sessions | public (login), any signed-in user |
| auth (OIDC) | provider list, login start, callback | public |
| iam | users list/create/get/update/delete, bindings, password and MFA reset, security settings, OIDC providers | admin (global) |
| access | API tokens list/create/revoke | admin |
| enrollment | device CA; enrolment tokens list/create/revoke; approve; reset enrolment | auditor (CA), operator, admin (auto-approve tokens, reset) |
| device channel (`:8443`) | CA fetch, enrol (public, token); renew, heartbeat (device certificate) | device |
| audit | entries (cursor paging), chain verification | auditor |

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
| `GENCORE_CENTRAL_SECRETS_KEY_FILE` | 64 hex characters that seal TOTP and IdP client secrets; without it they cannot be stored |
| `GENCORE_CENTRAL_PUBLIC_URL` | external base URL; required for OIDC login |

## Tests

`make pg-test` runs everything against a throwaway PostgreSQL 18 container. Without
`GENCORE_PG_URL` the database tests skip; CI runs them in the `central-postgres` job.

Next: enrolment and device certificates (CEN-02), human IAM (CEN-03), policy service (CEN-04).
