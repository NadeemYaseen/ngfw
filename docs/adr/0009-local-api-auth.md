# ADR-0009: Local management API — authentication, authorization, audit and transport

- Status: accepted
- Date: 2026-11-14
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

AGT-06 exposes the configuration store (ADR-0006, design doc 07) to the standalone UI, API
clients and later Gencore Central. The threat model for the agent (`docs/security/threat-model-agent.md`,
TB1) requires: no default passwords, Argon2id local accounts, lockout and rate limiting, TLS 1.3
only, CSRF protection for the browser UI, bearer tokens for API clients, a permission declared per
endpoint with an authorization-matrix test, and a tamper-evident audit log. The security plan
(`05-security-and-compliance.md`) adds scoped, expiring API keys and NDcPP-style session management.

## Decision

1. **One route table is the contract.** Every operation is declared once in
   `agent/internal/api/routes_table.go` with method, path, permission, audit flag and request/response
   types. The router, the authorization check, the audit action name and the OpenAPI 3.1 document
   (`api/openapi/agent.v1.json`, generated with `gencore-agent openapi`, diff-checked in CI) all derive
   from it. A route cannot exist without a permission; the only public operations are login, first-boot
   setup, the OpenAPI document and the configuration JSON Schema, and a test pins that list.
2. **Roles are cumulative and fixed in v1**: `auditor` (read everything, live events),
   `operator` (+ edit/validate/commit/rollback/confirm), `admin` (+ users, API keys). Permissions
   are coarse capabilities (`config:read`, `config:commit`, `apikeys:manage`, …); object-level or
   zone-scoped authorization is deferred until Central's IAM exists (CEN-*). A principal's role is
   re-read from the *running* configuration on every request, so disabling a user takes effect at
   the next request, not at the next login.
3. **Credentials.** Passwords are Argon2id (64 MiB, t=3, p=4, PHC string) stored by `secret://`
   reference in `<data_dir>/secrets/` (SEC-05 adds TPM sealing later); bcrypt hashes are verified
   for imports, sha512-crypt is not supported. Unknown users cost the same Argon2id verification as
   real ones. Five failures lock an account for 15 minutes; logins are rate limited per source
   address (10/min). There is **no default password**: the factory configuration references a secret
   that does not exist, and `POST /api/v1/auth/setup` (or the console command
   `gencore-agent set-password`) must create it before any login succeeds. Setup is refused once any
   enabled admin has a credential.
4. **Sessions** are opaque random tokens kept in memory (an agent restart logs everyone out),
   with an absolute lifetime (`system.api.session_ttl`, default 12 h) and an idle timeout (30 min).
   Browsers get them as an `HttpOnly; Secure; SameSite=Strict` cookie scoped to `/api` and must send
   the per-session CSRF token in `X-CSRF-Token` on mutating requests; API clients use
   `Authorization: Bearer`. A password change revokes the user's other sessions.
5. **API keys** (`gak_<id>_<secret>`) carry a role not above their creator's, optionally expire,
   and are stored as SHA-256 fingerprints in `<data_dir>/apikeys.json` (0600). Keys cannot call
   session-only operations (logout, own password change). Keys are the intended credential for
   automation and for Central enrollment bootstrap (AGT-07).
6. **Audit log**: append-only JSON Lines in `<data_dir>/audit/`, each entry hashed over its
   content and chained to the previous hash; size-based rotation keeps the chain across files;
   `GET /api/v1/audit/verify` and startup re-verify it. Audited: every mutation, configuration
   export, login success/failure, lockout, setup, and every 401/403 on a protected route. Secrets
   and key tokens never enter the log. Off-box export to Central/SIEM is CEN-08.
7. **Transport**: HTTPS only (TLS 1.3, HTTP/2), on a listener separate from the operational
   `/healthz`/`/metrics` port. Without an operator certificate the agent generates a self-signed
   ECDSA P-256 certificate on first start (`<data_dir>/tls/`). Plain HTTP is accepted only on
   loopback for development. Source addresses are filtered by `system.api.allowed_cidrs` (loopback
   always allowed, so console recovery works). Security headers (CSP, HSTS, nosniff, no-store) are
   set on every response; errors are RFC 9457 problem details with a stable `code`.
8. **Live data** is a WebSocket stream (`/api/v1/events`) fed by an in-process bus; publishing
   never blocks and lagging consumers are disconnected with close code 1013.
9. **gRPC is not part of the local API.** The only consumer that needs gRPC is the Central link
   (bidirectional stream, mTLS); it is delivered with AGT-07 using the same route permissions. The
   UI and third-party automation use REST + WebSocket.

## Alternatives considered

- **JWT sessions**: stateless but not revocable without a denylist; our single-process agent gains
  nothing from statelessness. Rejected.
- **PAM / system accounts for admins**: couples management users to the OS image and complicates
  the immutable A/B scheme (ADR-0007). Rejected; SSH console access stays a separate, disabled-by-default
  path.
- **OAuth2/OIDC on the appliance**: belongs to Central (IAM service); standalone appliances need to
  work without an IdP. Deferred.
- **Framework routers (chi, gin, echo)**: the standard library's method-aware `ServeMux` plus one
  wrapper covers routing, and the route table already gives us the metadata a framework would.
  No dependency added.
- **gRPC-gateway for a single gRPC+REST surface**: large code-generation footprint for an API the
  UI consumes as JSON anyway. Rejected for the local API.

## Consequences

- New dependencies: `golang.org/x/crypto` (Argon2id, bcrypt) and `github.com/coder/websocket`
  (ISC); both registered in the license policy.
- AGT-06 is delivered as REST + WebSocket + authn/authz + audit (this ADR); the gRPC item moves to
  AGT-07. SEC-04 builds on this (nftables/punt filters, MFA for admins, TLS policy review).
- UI-02 (setup wizard, users, API keys pages) can start against this API; DOC-01 generates the API
  reference from `api/openapi/agent.v1.json`.
- The management listener port is a process setting (`api.listen_addr`) until the renderer
  framework (AGT-03) manages listeners from `system.api.https_port`.
