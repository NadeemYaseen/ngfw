# ADR-0111: Appliance reports (PDF and CSV, on demand and scheduled by mail)

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: TEL-15 (reports part; retention is ADR-0110)

## Context

The customer asked (2026-12-09) for reports on the appliance itself: daily, weekly and monthly,
mailed as PDF and CSV, with bandwidth, top clients, sites, categories, applications, blocked
traffic, threats and VPN users. Templates choose sections and narrow them to clients, users or
zones; they are saved and scheduled. Central's reports (CEN-07, UI-09) are separate and later.

Every NGFW in the market sends such reports from the box: Sophos, Fortinet (FortiOS local
reports) and pfSense packages. They mail them as PDF, and many also attach CSV.

## Decision

1. **Templates are configuration.** `telemetry.reports[]` holds each report's:
   - name and title;
   - sections;
   - filters: clients (addresses or networks), users, zones;
   - rows per top list;
   - schedule (daily, weekly or monthly);
   - formats (pdf, csv) and recipients;
   - a paused flag.

   They are validated, versioned and backed up with the rest of the configuration, and Central
   can push them.
2. **Periods are local and complete:** the previous calendar day, the previous ISO week (Monday
   to Sunday) or the previous month, in `system.timezone`. A report is mailed an hour after its
   period ends (flow records of the last hour arrive late).
3. **Reports read the hourly summaries.** Migration 010 is hourly rather than daily (addendum to
   ADR-0110), so a local day is exact in every time zone with a whole-hour offset. Zones with a
   half-hour offset (India, for one) start their day 30 minutes off.
   - **Usage sections** (bandwidth, clients, users, applications, blocked, VPN users) read
     `usage_1h`.
   - **Web sections** (sites, categories) read `sites_1h`. That table keeps each flow's web
     categories as an array, so a site's bytes count once.
   - **Threats** read `ids_alerts` (kept 180 days by default). They have client and zone
     filters but no user filter, and the report says so.
   - **VPN users** are the users of zones that hold a WireGuard or IPsec remote-access
     interface.
   - **Client names** come from `client_identity`.
4. **Rendering.**
   - **PDF:** our own small writer (`pkg/pdfdoc`), producing A4 pages with:
     - PDF's built-in Helvetica fonts, in WinAnsi encoding;
     - tables whose headers repeat across pages, and section titles kept with their first rows;
     - a stacked bandwidth chart in round binary units;
     - footers with page numbers.
   - **CSV:** one file per section, with raw numbers (bytes as integers). Cells that would
     start a spreadsheet formula are prefixed with `'` (CSV injection: site names, user names
     and signatures come from the network).
   - **Download:** CSV comes as a zip; the mail attaches the CSV files individually.
5. **Delivery.**
   - **Mail:** the mail server of `system.notifications.email` (AGT-12). `pkg/mailer` now
     sends multipart/mixed messages with base64 attachments and RFC 2047 subjects.
   - **Scheduler:**
     - it checks every minute and mails each period once;
     - it remembers the last period sent in `<data>/reports/schedule.json` across restarts;
     - a failure is retried every 15 minutes and shown in the UI;
     - a new schedule starts with the next period;
     - an appliance that was off sends only the latest missed period, not a backlog.
6. **API.**
   - `POST /api/v1/reports/run` (analytics:read) generates a saved or unsaved template, so the
     UI can preview a template before saving it.
   - `POST /api/v1/reports/{name}/send` (config:write, audited) mails one now.
   - `GET /api/v1/reports/status` gives each schedule's delivery state.
   - The UI is **Reports** in the main navigation: templates, delivery state, Download…,
     Send now, and the editor.

## Alternatives considered

- **A third-party PDF library** (go-pdf/fpdf, MIT, archived; or gofpdf, unmaintained). Reports
  need text, tables and rectangles. About 400 lines of our own code avoid an unmaintained
  dependency and font embedding. If reports ever need non-Latin scripts, embedding a font is
  the next step (see Consequences).
- **Rendering PDFs from HTML** with a headless browser: far too heavy for an appliance.
- **Daily summaries in UTC** (the first version of migration 010): days would be wrong in every
  time zone but UTC. The hourly tables are about ten times larger, which is acceptable at the
  sizes the retention page shows, and the retention is configurable.
- **One CSV with all sections:** the sections have different columns; one file per section
  opens cleanly in a spreadsheet.

## Consequences

- **Tests:**
  - `TestReportsEndToEnd` (real ClickHouse) checks every section's figures, the client, user
    and zone filters, and the period boundary in Asia/Karachi. With `GENCORE_MAILPIT` set, it
    also checks the mail as it arrives in Mailpit: subject, ten attachments, the PDF intact and
    the clients CSV exact.
  - `TestScheduler` covers the delay, restarts, retries, Send now and deleted reports.
  - The generated PDF was checked with poppler (`pdfinfo`, `pdftotext`, rendering).
- **Limits:**
  - text outside WinAnsi (Latin-1 and a few more) prints as "?" in the PDF; the CSV keeps it;
  - "blocked" counts connections the firewall policy denied, not DNS-resolver blocks;
  - sites are TLS server names only, so plain HTTP hosts are not included.
