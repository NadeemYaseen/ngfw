# Gencore NGFW web UI

React 19 + TypeScript + Vite. Serves both the appliance UI (standalone mode) and, later, Gencore
Central (UI-08). UI-01 delivered the design system; UI-02 the authentication flows and the System
area against the agent API (AGT-06/AGT-09); networking, policy and analytics pages arrive with
UI-03..UI-07.

## Layout

```text
src/design/tokens.css        design tokens (colour, space, type, radii, shadows, z-index), light + dark
src/design/global.css        reset and base typography; imports tokens
src/design/components/       Button, Card, StatTile, Badge/SeverityBadge, Tabs, Input/Select, PageHeader, DataTable
src/design/charts/           EChart wrapper (theme-aware, ResizeObserver), TimeSeriesChart, TopNBarChart
src/design/theme/            ThemeProvider: light | dark | system, persisted in localStorage
src/i18n/                    message catalogue (en.json) and t(), formatBits/Bytes/Number/Time
src/layout/AppShell.tsx      sidebar navigation, header (user, logout, theme), skip link, routed outlet
src/api/                     typed client for api/openapi/agent.v1.json: client.ts (fetch, CSRF, problem+json → ApiError),
                             endpoints.ts, hooks.ts (TanStack Query + WebSocket live invalidation, working config,
                             patch mutation), types.ts, appconfig.ts (appliance document types, JSON Pointer helpers)
src/auth/                    AuthProvider (setup → login → session), RequireAuth route guard
src/pages/auth/              Login, first-boot Setup wizard
src/pages/system/            Overview, Configuration (candidate/commit/versions/diff/snapshots), Users,
                             API keys, Backup & restore (+ factory reset), Audit log, Account; placeholders
                             for Hardware profile (DP-02 API), Updates (AGT-08), Support bundle (OS-08)
src/pages/policy/            Rules (search, enable, reorder, duplicate), Zones, Objects (addresses, services), NAT,
                             Defaults; starter policy for fresh appliances
src/pages/network/           Interfaces (L3 edit, VLANs), Static routes, DHCP, DNS resolver, Advanced (JSON
                             sections); edits are JSON Patch ops on the candidate, guarded by `test` ops
src/pages/                   Dashboard (sample data until TEL-03/UI-05), Placeholder
src/test/                    vitest setup and the fetch mock used by page tests
embed.go                     Go package `webui`: embeds dist/ into gencore-agent (`make appliance`)
```

Authentication: the session cookie set by `POST /api/v1/auth/login` carries the login; the CSRF
token is kept per tab (sessionStorage) and sent as `X-CSRF-Token` on every mutating request. A 401
from any call clears the session and returns to the login page. Buttons and sections are shown
according to the permissions the agent reports for the session.

Rules: components use tokens only (no hard-coded colours); every interactive element is keyboard
reachable with a visible focus ring; every chart has an `ariaLabel`; all user-visible strings go
through `t()`.

## Commands

```text
pnpm install
pnpm dev          # http://localhost:5173, proxies /api to the agent on :8080 (see below)
pnpm check        # typecheck + lint (eslint, prettier) + unit tests
pnpm build        # production bundle in dist/
make e2e          # from the repo root: end-to-end tests, accessibility audit and screenshots (ADR-0097)
```

End-to-end tests live in `e2e/` (`*.e2e.ts`). They start a fresh development agent with the UI
embedded (`bin/gencore-agent`, built by `make appliance`) and run in the Playwright container
(`e2e/run.sh`) so that screenshots compare. After an intended visual change:
`make e2e E2E_ARGS=--update-snapshots`, then review the images in `e2e/__screenshots__`. Results,
traces and the agent's log of a run are in `e2e/out/`.

TypeScript is pinned to 5.9.x because typescript-eslint 8 does not support TS 7 yet.

## Developing against a local agent

```sh
cat > /tmp/agent.json <<'EOF'
{ "data_dir": "/tmp/gencore", "api": { "listen_addr": "127.0.0.1:8080", "insecure_http": true } }
EOF
go run ./agent/cmd/gencore-agent -config /tmp/agent.json -log-format text   # from the repo root
pnpm dev                                                                     # then open http://localhost:5173
```

The first visit shows the setup wizard (the factory configuration has no password). Production
builds are embedded into the agent with `make appliance` and served at `/` with the API under
`/api/v1`.
