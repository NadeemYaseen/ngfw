# ADR-0136: Central multi-tenancy: tenant scope in the request context, row-level security as the second check

- Status: accepted
- Date: 2026-12-25
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)

## Context

CEN-09 asks for an MSSP model: one Gencore Central serves several customer organisations
(tenants), operated by a managed-service provider. A tenant must never see or change another
tenant's appliances, configuration, telemetry, alerts, reports, users or audit trail. The
provider (the MSSP's own staff) manages every tenant and the installation itself.

Constraints:

- **No change for single-tenant installs.** The customer's Central has one organisation today.
  Migration 025 (stage 1) moved every existing row into the default tenant
  `00000000-0000-0000-0000-000000000001`, and existing users and API tokens became the
  provider's, keeping every right they had.
- **One database, one ClickHouse.** A schema or database per tenant multiplies migrations,
  connection pools and backups and does not suit tens of small tenants; the usual MSSP choice
  (and the one most SaaS platforms make) is a shared schema with a tenant column.
- **Defence in depth.** A forgotten `WHERE tenant_id = …` in one of ~180 store functions must not
  leak data.
- **The audit log is hash-chained** (CEN-01) and append-only; existing chains must keep
  verifying.

## Decision

1. **The tenant travels in the request context.** `central/internal/tenancy` carries a
   `Scope{Tenant, Provider}`: one tenant, or every tenant (provider routes and background jobs).
   The API gateway sets it once per request from the authenticated principal; jobs set it per
   tenant they work on; the device listener sets the device's own tenant. **Every tenant-scoped
   store function takes the tenant from the context**, filters reads on it, and sets
   `tenant_id` explicitly on writes. **A context without a scope is refused**
   (`tenancy.ErrNoScope`): a missing scope is an error, never "everything". Writes into
   tenant tables need one concrete tenant; an all-tenant scope may read and change rows by id
   but cannot create tenant rows unless the tenant is named (for example a device enrolling
   with a tenant's enrolment token takes the token's tenant).
2. **Row-level security is the second check.** Migration 025 forces RLS on every tenant table;
   the pool hook mirrors the scope into the `gencore.tenant` and `gencore.provider` session
   settings that the policies read. Migration 026 drops the `tenant_id` column defaults, so an
   insert that forgets the tenant fails instead of landing in the default tenant.
3. **Central connects as a non-superuser role without BYPASSRLS.** Superusers and BYPASSRLS
   roles skip row-level security. Central checks its role at start-up and logs a warning when it
   is a superuser or has BYPASSRLS; the Central guide shows how to create an owner role.
4. **Provider principals choose a tenant with the `X-Gencore-Tenant` header** (a tenant UUID).
   Without the header they work in the default tenant, so existing scripts, tokens and the UI of
   a single-tenant install behave as before. A tenant principal that sends a different tenant
   is refused (403 `tenant.forbidden`); an unknown tenant answers 404 `tenant.not_found`.
   Provider users with only group bindings may choose the tenants of those groups. A provider
   global role applies in every tenant.
5. **Provider-only routes** run in the all-tenant scope and refuse tenant principals (403
   `auth.provider_only`): tenant management (`/api/v1/tenants`), provider users and API tokens
   (`/api/v1/provider/users`, `/api/v1/provider/tokens`), identity providers (OIDC and SAML),
   SAML service-provider keys, security, WebAuthn and FIDO metadata settings, audit
   forwarding, release publishing (release keys, TUF, artefact publishing), and the provider
   audit chain. These are installation-wide: one sign-in configuration, one release pipeline,
   one SIEM feed.
6. **Users and API tokens are split.** `/api/v1/users` and `/api/v1/tokens` manage the users and
   tokens of the current tenant (tenant admins manage their own); provider users and tokens
   have their own routes. User names stay unique across the installation, so sign-in needs no
   tenant field. Users and tokens of a disabled tenant cannot sign in.
7. **ClickHouse is filtered by the tenant's device set.** Telemetry rows carry `device_id`, not a
   tenant; every ClickHouse query Central runs for a tenant (alert queries, anomaly rules,
   reports, flow-source traffic) restricts `device_id` to that tenant's devices (or to the
   tenant's flow source), taken from PostgreSQL in the same scope. ClickHouse needs no schema
   change, and a device moving tenant takes its history with it.
8. **One audit hash chain per tenant plus one for the provider.** Each entry carries its tenant
   (NULL = provider) and links to the previous entry of the same chain. Actions on a tenant's
   data (including a provider acting in it) go into that tenant's chain, so a tenant can audit
   what the provider did; provider-only routes and provider sign-ins go into the provider
   chain. **Default-tenant entries keep the old hash** (the tenant is not hashed), so the chain
   written before multi-tenancy continues and verifies; other chains hash their tenant id too,
   so an entry cannot be moved between chains. Tenant auditors read and verify their own
   chain; the provider reads any chain (`/api/v1/provider/audit` for its own).
9. **Licences belong to a tenant.** A fleet licence's seats count the devices of its tenant;
   assignments are checked inside the tenant (composite foreign keys of migration 025).
10. **Background jobs run per tenant.** Alerting, reporting, rollouts and the flow collector list
    the tenants and work in each tenant's scope, so a rule, report or rollout only ever sees its
    own tenant's devices and ClickHouse rows.

## Alternatives considered

- **Database or schema per tenant.** Strongest isolation, but N migrations, pools and backups,
  and cross-tenant provider views become federated queries. Rejected for the scale we expect;
  can be revisited for a dedicated-instance tier (one Central per tenant already works).
- **RLS alone** (no store filter). Simpler code, but a superuser connection, a misconfigured
  role or a job forgetting to set the scope would silently see everything. Rejected: RLS is
  the second line, not the only one.
- **Tenant in the URL** (`/api/v1/tenants/{t}/devices`). Explicit, but doubles the route table
  and breaks every existing client. A header with a default keeps the API stable; the tenant
  management routes still use paths.
- **One global audit chain with a tenant column.** A tenant could not verify its chain without
  seeing other tenants' hashes. Rejected.
- **Per-tenant identity providers.** Wanted by some MSSPs; deferred: today one sign-in
  configuration serves the installation, and federated users land in the tenant their IdP
  mapping names (follow-up).
- **A `tenant_id` column in ClickHouse.** Faster filtering, but needs a schema change, a
  backfill and agent changes, and breaks when a device moves tenant. The device-set filter
  uses the existing `device_id` ordering key.

## Consequences

- Positive: a forgotten filter fails closed (no scope → error; RLS refuses); existing installs
  see no change; tenants get their own verifiable audit trail.
- Negative: every store function and job had to be scoped; a query over many devices of a big
  tenant passes a long device list to ClickHouse (bounded by the tenant's fleet).
- Operations: Central must run as a non-superuser owner role (start-up warning otherwise).
- Follow-ups (CEN-09): per-tenant identity providers, per-tenant settings (security, audit
  forwarding) if MSSPs ask, UI tenant switcher and pages.
