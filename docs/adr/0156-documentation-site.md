# ADR-0156: A static, versioned documentation site built from the repository

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore engineering (Claude)

## Context

DOC-01 asks for a documentation site: the administrator guide, a rendered API reference, the
release notes and the hardware list, one set per release. The guide was rendered to one HTML
file and a PDF in each bundle. The API existed only as OpenAPI JSON, which an administrator
cannot read comfortably. Vendors publish versioned documentation portals (docs.paloaltonetworks
.com, docs.fortinet.com), usually static pages with an API reference rendered from OpenAPI.

Constraints:

- the customer may have no Internet access, so the documentation must work from files with
  no server;
- nothing may be bought, and where the site is hosted is not decided yet;
- the generator is documentation tooling, not product code.

## Decision

1. `tools/docsite/build.mjs` builds the site for one release into `<out>/<version>/`:
   `admin-guide.html` (with its screenshots), `release-notes.html`, `features.html`, and
   `api/agent.html` and `api/central.html` rendered from the OpenAPI documents (operations by
   tag with permission, session-only and audit marks, parameters, request and response types,
   and every schema with its fields and constraints, cross-linked), plus the OpenAPI JSON
   itself. It rewrites `<out>/index.html` and `<out>/versions.json` to list every version
   present, newest first.
2. It runs in the pinned Playwright container with marked, like the guide renderer (both
   already registered). `make docsite` builds it into `site/` (ignored by git), and the release
   bundle carries the release's site in `docs/site/`.
3. The pages are plain HTML and CSS with no JavaScript and no external requests. They work
   opened from disk, from the bundle, or served by any static web server; light and dark
   themes follow the system.
4. Publishing is copying `<out>` to a web server. Keeping earlier versions there is what makes
   the site versioned: each build adds its version and relists all of them.

## Alternatives considered

- **Redoc or Swagger UI for the API reference**: a full JavaScript application and a new
  dependency, for a reference that must also open offline from a bundle. Rejected; the
  rendered tables are enough, and the OpenAPI JSON is beside them for tools.
- **A site generator (Hugo, MkDocs, Docusaurus)**: another toolchain (Go binary, Python or
  React) for four pages per version. Rejected for now; worth revisiting if the documentation
  grows into many pages.

## Consequences

- Each release ships its own documentation and API reference, readable offline.
- The hardware compatibility list joins the site when OS-07 produces it.
- The API reference is only as good as the route descriptions in the code; they are now
  visible to customers, so they deserve the same care as the guide.
