# ADR-0061: Downloads are limited by progress, not by total duration

- Status: accepted
- Date: 2026-12-07
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice

## Context

The agent downloads three kinds of files from the Internet: IDS rule feeds (ET Open, 2.3 MB),
the monthly DB-IP GeoIP databases, and TUF update artefacts (up to 4 GB). Each used an
`http.Client` with a fixed total `Timeout`: 2, 10 and 5 minutes. A total limit fails a slow
but healthy link: on 2026-12-07 the lab reached rules.emergingthreats.net at 19 KB/s, the
2.3 MB feed needed 2 minutes, and the 2-minute limit left a fresh installation without IDS
rules, retried every few minutes with the same result. A customer's branch office on a slow
line would never get rules. The updater was worse: it sizes its own deadline from the
artefact's length (64 KB/s, up to 4 hours), but the client's 5-minute limit overrode it, so no
update above about 19 MB could arrive on a slow line.

## Decision

All downloads go through `pkg/download`:

- `download.Client()` sets limits on each step that has a bounded duration: connecting (30 s),
  the TLS handshake (30 s) and the response headers (60 s). It keeps the environment's proxy
  settings. It sets no total `Timeout`.
- `download.Do()` guards the response body with a **stall timeout** (60 s): the request is
  cancelled when no byte arrives for that long, and the read fails with `ErrStalled`. A body
  that keeps arriving, however slowly, completes.
- A caller that needs a ceiling sets it on the request's context, sized for the content: one
  hour for a rule feed, the updater's length-based deadline for an artefact.

This is how package managers and browsers behave (apt's and curl's low-speed limits, browsers'
idle timeouts): a dead connection fails fast, a slow one completes.

## Alternatives considered

- **Raise the total timeouts.** Any fixed number is wrong for some link and some file size, and
  a dead connection then takes that long to be noticed.
- **A minimum-speed rule (curl's `--speed-limit`).** Stricter than needed: a link that is slow
  for a while but recovers is failed. The stall rule is simpler and catches the case that
  matters, a connection that delivers nothing.

## Consequences

- A slow site gets its IDS rules, GeoIP data and updates; a dead connection is reported within
  about a minute instead of after up to 10.
- New code that downloads files uses `pkg/download`; API calls with small, bounded responses
  (Central, ClickHouse) keep their total timeouts.
