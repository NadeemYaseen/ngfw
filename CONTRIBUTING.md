# Contributing

- Read `CLAUDE.md` first (rules, repo map), then `docs/STATUS.md`.
- Branches: `main` (protected, release-ready), `feat/<area>-<short>`, `fix/<area>-<short>`.
- Commits: Conventional Commits. Scopes: `dp`, `agent`, `central`, `web`, `os`, `engines`, `tests`, `docs`, `ci`.
  Example: `feat(agent): transactional config commit with rollback`.
- Every PR: lint + unit tests green, task ID referenced (e.g. `Refs FW-02`), docs updated
  (`docs/STATUS.md`, task status in `docs/plan/03-tasks.md`).
- New third-party dependency → row in `docs/research/02-license-policy.md` in the same PR.
- Architecture change → ADR in `docs/adr/`.
- Languages: C (VPP plugins, VPP coding style, `clang-format`), Go (gofmt, golangci-lint),
  TypeScript (eslint, prettier). Python only under `tests/` and `tools/`.
