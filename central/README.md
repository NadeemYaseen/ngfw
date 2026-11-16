# Gencore Central

Fleet management for Gencore NGFW appliances. Design: ADR-0014 and `docs/plan/01-architecture.md` §2.

```text
cmd/gencore-central/   serve | migrate | create-token | openapi | version
internal/api/          API gateway: route table → routing, minimum role, audit, OpenAPI (api/openapi/central.v1.json)
internal/store/        PostgreSQL access: device groups, devices, API tokens, hash-chained audit log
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
| access | API tokens list/create/revoke | admin |
| audit | entries (cursor paging), chain verification | auditor |

Authenticate with `Authorization: Bearer gct_…`. Create the first admin token with
`gencore-central create-token --role admin`. Errors are RFC 9457 problem details with a stable
`code`. Every mutation, every 403 and every presented-but-invalid token is audited.

## Configuration

| Variable | Meaning |
|---|---|
| `GENCORE_CENTRAL_DB_URL` / `GENCORE_CENTRAL_DB_URL_FILE` | PostgreSQL URL, or a file holding it |
| `GENCORE_CENTRAL_LISTEN` | listen address (default `:8080`) |
| `GENCORE_CENTRAL_TLS_CERT`, `GENCORE_CENTRAL_TLS_KEY` | serve HTTPS directly |
| `GENCORE_CENTRAL_LOG_LEVEL` | debug, info, warn, error |

## Tests

`make pg-test` runs everything against a throwaway PostgreSQL 18 container. Without
`GENCORE_PG_URL` the database tests skip; CI runs them in the `central-postgres` job.

Next: enrolment and device certificates (CEN-02), human IAM (CEN-03), policy service (CEN-04).
