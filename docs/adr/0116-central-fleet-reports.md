# ADR-0116: Fleet reports in Central (PDF and CSV, scheduled by mail)

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: CEN-07 "scheduled PDF/CSV reports and templates" and UI-09; extends ADR-0111
  (appliance reports) and ADR-0021 (Central alerting)

## Context

Appliances already mail their own reports (ADR-0111). An organisation with several sites
wants the same report for all of them, or for one region: bandwidth, top clients and users,
applications, web categories, blocked traffic, threats and VPN users, plus a comparison of
the appliances. That is what FortiAnalyzer, Panorama and Sophos Central report on.

Central's ClickHouse holds the same telemetry as the appliances, keyed by device, including
the hourly summaries the appliance reports read (`usage_1h`, `sites_1h`; Central migration
010). Central can already mail through its alerting email channels.

## Decision

1. **One report generator for both.** The generator, its PDF and CSV renderers and the period
   rules move from the agent to `pkg/reports`. A `Scope` names what a report covers:
   - **On an appliance:** its own device (the querier supplies the id).
   - **In Central:** a list of device ids, with their names.

   The appliance keeps its scheduler and API, unchanged.
2. **Fleet reports add and adapt sections:**
   - **appliances** (first): traffic, clients, connections and blocked connections per
     appliance. Appliances that sent nothing are listed with zeros, so a silent site stands
     out.
   - **Top clients** are counted per appliance and address. The same private address behind
     two appliances is two clients, and the table names the appliance.
   - **VPN users:** the zones holding WireGuard, IPsec remote-access or OpenVPN interfaces in
     the desired configuration of any appliance covered.
3. **Templates in PostgreSQL** (`report_templates`):
   - **Content:** name, title, sections, and the client, user and zone filters, rows per list
     and formats, as on the appliance.
   - **Scope:** a device group or the whole fleet, optionally narrowed to listed devices. It
     is resolved when the report runs, so devices added to the group are included.
   - **Delivery:** a schedule (daily, weekly or monthly) in the template's IANA time zone
     (Central serves sites in several time zones; the appliance uses its own). It is mailed
     through one or more alerting email channels, reusing their mail servers, sealed
     passwords and recipients. A paused flag stops it.
4. **Scheduling** (`central/internal/reporting`):
   - **Leader:** one replica runs it, holding a PostgreSQL advisory lock as alerting does.
   - **Timing:** it checks each minute and mails a period an hour after it ends (late flow
     records).
   - **State:** the last period sent, the last attempt and the last error are kept on the
     template, so a restart or a new leader neither repeats nor skips a period.
   - **Failures** are retried every 15 minutes.
   - **New templates:** a new or rescheduled template starts with the next period. A Central
     that was down sends only the latest missed period.
5. **API** (fleet-wide roles, like alerting):
   - **auditor:** list and get templates; run one (or an unsaved one, for preview) and
     download it as PDF or as a CSV zip for any period.
   - **operator:** create, change and delete templates (audited); send now (audited).
   - **Not for group-scoped users:** they cannot see fleet reports, since a report shows
     traffic across groups. Group-scoped reports are a later extension.
6. **UI:** Central › Reports lists templates with their scope, schedule and delivery state.
   It offers Download (PDF or CSV, choosing the period), Send now, and an editor with the
   sections, scope, filters, schedule, time zone and email channels.

## Threat model

- **What it reads:** Central's ClickHouse through parameterised queries. Template values are
  parameters, never SQL text, and device ids are UUIDs from PostgreSQL.
- **What it sends:** traffic summaries by mail to the channels' recipients, who are set by
  administrators (channels are admin-only). Operators choose the channel, not the address.
- **CSV injection:** cells are prefixed as on the appliance (ADR-0111).
- **Load:** every query reads the hourly summaries, not raw flows; the querier caps rows and
  execution time (60 s).

## Alternatives considered

- **Collect the appliances' own reports:** neither comparable nor combined, and they depend
  on each appliance being configured.
- **A separate report engine for Central:** two code paths giving different numbers for the
  same traffic.
- **Recipients per template:** operators could then mail traffic data anywhere. Channels keep
  the addresses under administrators' control.

## Consequences

- The appliance and Central produce identical PDFs for the same data and scope. The appliance
  integration test (`TestReportsEndToEnd`) runs on the shared code unchanged.
- `TestFleetReport` loads flows for two appliances into ClickHouse and checks the
  appliances section, the per-appliance clients, the filters and the group scope.
  `TestReportScheduler` checks one mail per period, retries and the start of a new schedule.
