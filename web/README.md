# Gencore NGFW web UI

React 19 + TypeScript + Vite. Serves both the appliance UI (standalone mode) and, later, Gencore
Central (UI-08). Task UI-01 delivered the design system; pages arrive with UI-02..UI-07.

## Layout

```
src/design/tokens.css        design tokens (colour, space, type, radii, shadows, z-index), light + dark
src/design/global.css        reset and base typography; imports tokens
src/design/components/       Button, Card, StatTile, Badge/SeverityBadge, Tabs, Input/Select, PageHeader, DataTable
src/design/charts/           EChart wrapper (theme-aware, ResizeObserver), TimeSeriesChart, TopNBarChart
src/design/theme/            ThemeProvider: light | dark | system, persisted in localStorage
src/i18n/                    message catalogue (en.json) and t(), formatBits/Bytes/Number/Time
src/layout/AppShell.tsx      sidebar navigation, header, skip link, routed outlet
src/pages/                   Dashboard (sample data until TEL-03/UI-05), Placeholder
src/api/                     API client (AGT-06) — empty until the agent exposes its REST/WS API
```

Rules: components use tokens only (no hard-coded colours); every interactive element is keyboard
reachable with a visible focus ring; every chart has an `ariaLabel`; all user-visible strings go
through `t()`.

## Commands

```
pnpm install
pnpm dev          # http://localhost:5173, proxies /api to the agent on :8080
pnpm check        # typecheck + lint (eslint, prettier) + unit tests
pnpm build        # production bundle in dist/
```

TypeScript is pinned to 5.9.x because typescript-eslint 8 does not support TS 7 yet.
