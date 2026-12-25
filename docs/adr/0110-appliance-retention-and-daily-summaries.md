# ADR-0110: Appliance retention per data set, and daily summaries

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: TEL-15 (retention part; the reports are ADR-0111)

## Context

The customer asked (2026-12-09) to set retention per data set in the UI, up to two years, and
to see the disk a change needs before saving. Until now retention was fixed: the schema's TTLs,
and three installer variables (flows, sessions, NAT log). Reports and year views over raw
records would read hundreds of millions of rows, and the flows behind them are kept only 30
days.

## Decision

1. **Data sets, not tables.** The configuration (`telemetry.retention`) sets the days for each
   data set; a data set groups the tables kept equally long:
   - flows (with session ends);
   - sessions;
   - web activity (DNS, TLS, HTTP);
   - alerts (IDS and L2);
   - NAT log;
   - per-minute statistics;
   - hourly client traffic;
   - daily summaries;
   - health.

   Captures keep their own setting (ADR-0060). Every data set is limited to 1..730 days.
2. **The agent sets the TTLs.** `agent/internal/retention` compares each table's TTL in
   `system.tables` with the configuration. It issues `ALTER TABLE … MODIFY TTL` only where they
   differ: at start, after each commit, and every hour (so a ClickHouse that was down catches
   up).
   - **A data set left out keeps the TTL it has,** from the schema or the installer. The agent
     never shortens retention an operator did not set.
   - **Shortening takes effect at once:** the ALTER materialises the TTL, and the tables drop
     whole expired partitions (`ttl_only_drop_parts`).
3. **Estimate from what is held.** `GET /api/v1/analytics/retention` returns each data set's:
   - effective days;
   - bytes on disk, rows and oldest record;
   - average bytes per day held;

   and the free and total size of ClickHouse's disk. The UI (System › Data retention)
   estimates a change as bytes per day × days. It refuses a change whose growth exceeds 80% of
   the free disk, leaving room for merges. It warns that shortening deletes data.
4. **Daily summaries** (migration 010): `usage_1d` (per day, client zone, user, client,
   application and category: upload, download, flows, denied) and `sites_1d` (per day, zone,
   user, client, registrable domain of the SNI and web category: bytes, flows, denied).
   - Materialized views fill them from `flows`; a one-time backfill copies the flows still
     held, as migration 006 does.
   - They are kept 730 days by default, so reports and long periods read a few thousand rows
     a day, with client, user and zone filters.
   - Together with the per-minute tables (one year) and hourly client traffic (two years),
     this is the per-minute → hourly → daily rollup the customer asked for.

## Alternatives considered

- **One global retention:** the data sets differ by two orders of magnitude in size per day
  (flows compared with daily summaries), so one number would either fill the disk or lose the
  history.
- **Deleting with `ALTER … DELETE` on a schedule:** mutations rewrite parts and are slow;
  TTLs with partition drops are what ClickHouse is built for.
- **Estimating from row counts and a fixed bytes-per-row:** what is held already measures the
  appliance's real traffic and compression.

## Consequences

- `TestRetentionApplyAndStatus` (real ClickHouse) covers:
  - the installed TTLs reported;
  - a change applied idempotently;
  - unset data sets unchanged;
  - a 10-day-old flow dropped by a 7-day retention, while the daily summary keeps its bytes.
- `tools/ch-validate.sh` checks the summaries' zone and direction attribution, the backfill
  running once, and sites with their categories.
- The installer variables still set the starting TTLs; the configuration overrides them.
- The estimate is crude while a data set holds less than a day; the UI says so.

## Addendum (2026-12-24, ADR-0111)

The summaries of decision 4 are hourly, not daily: `usage_1h` and `sites_1h` (migration 010,
renamed before release). Reports then begin their days at local midnight in the appliance's
time zone. `sites_1h` keeps a flow's web categories as an array, so a site's bytes count once.
The data set is called "summaries" (`telemetry.retention.summary_days`).

## Addendum 2026-12-25: site names of addresses (migration 014)

`sites_1h` named a site with `cutToFirstSignificantSubdomain` alone. That turned the address
10.2.0.10 into "0.10", and an IPv6 address or a single label such as "printer" into ''. These
values reach the view when an HTTP Host header or an SNI is an address (lab 2026-12-25).

Migration 014 replaces the view: an address, or a name without a registrable domain, is now its
own site, as in the agent's web view. It also rebuilds, from the flows still kept, the hours that
have misnamed rows, then deletes those rows. A row is misnamed when its site is '' or two numeric
labels; no real name gives either, since top-level domains are not numeric.

- **Older rows:** misnamed rows in hours whose flows have aged out stay, and age out with the
  table.
- **Rerunning the file:** safe, as the appliance installer does on every install. The rebuild
  only touches hours that still have a misnamed row.
- **One second of flows:** flows ingested in the second the view is replaced in are left out
  of the rebuild. The view's creation time has one-second resolution, and leaving them out
  cannot count a flow twice.
