# ADR-0089: URL categories (web filtering by site category)

- Status: accepted
- Date: 2026-12-23
- Deciders: Claude (owner direction: settle open decisions by industry practice)
- Relates to: ADR-0034 (application rules in gdpi), ADR-0088 (threat feeds), ENG-04 (Unbound),
  DPI-09, TEL-14

## Context

The customer asked to block websites by category: adult, gambling, malware, social networks
and so on, from a list of 60 or more categories. Commercial NGFWs use a vendor URL database
(PAN-DB, FortiGuard), which is proprietary and forbidden by our licence policy.

The open alternative is the Université Toulouse Capitole blacklists (UT1).

- **Coverage:** about 90 downloadable lists, maintained since 2000.
- **Use elsewhere:** pfSense (SquidGuard), OPNsense and IPFire use it.
- **Licence:** CC BY-SA 4.0, registered as "separate data files with attribution".
- **Format:** each category is a `<category>.tar.gz` holding a `domains` file (one domain per
  line, covering its subdomains) and a `urls` file. Lists change daily.
- **Size:** most categories hold hundreds to thousands of domains. `adult` and `porn` hold
  millions.

Where a category can be enforced:

- **TLS SNI, HTTP Host and QUIC SNI:**
  - gdpi already reads the flow's host name through nDPI at classification;
  - application rules (ADR-0034) already re-verdict a flow at that moment;
  - this covers every client, whatever resolver it uses.
- **DNS** (Unbound RPZ):
  - catches the lookup before the connection, and gives the user a clear failure;
  - only for clients using the appliance's resolver, and Unbound cannot see which rule applies
    per client without per-zone views (ENG-04, open).

## Decision

1. **Categories are application-object terms.**
   - An application object gets `web_categories` next to `apps` and `categories` (nDPI), for
     example `["gambling", "adult"]`. Names are UT1's list names.
   - Rules use them as any application object: deny `lan → wan` for an object naming
     gambling, or allow only for some users or schedules.
   - The renderer passes them to gdpi as `web:<name>` in the rule's application list. This
     reuses the rule model, the compiler and gdpi's application segments unchanged.
   - At most 64 distinct categories can be named (a flow's categories are a 64-bit mask).
2. **The category database is the agent's** (`agent/internal/urlcat`, format in
   `pkg/urlcat`).
   - The agent fetches each category the configuration names, `<source><name>.tar.gz`:
     - from UT1 by default; `security.url_categories.source` names a mirror (HTTPS);
     - daily by default (`interval`, at least 1 h), with `If-Modified-Since` (UT1 sends
       `Last-Modified`, no ETag);
     - at most 64 MiB per archive; the archive is checked before it replaces the cached one;
     - a failure keeps the last good copy, retries hourly and shows in the UI.
   - It reads each archive's `<name>/domains`:
     - lowercased;
     - trailing dots removed;
     - IP addresses and invalid names dropped.
   - It builds one file, `<data_dir>/urlcat/url-categories.db`, when a list or the set of
     categories changes:
     - a header: magic, the number of categories, the number of entries, and up to 64 names;
     - entries sorted by 64-bit hash, each with a 64-bit category mask;
     - the hash is FNV-1a 64 of the domain: a few lines in both Go and C, with no dependency,
       and well distributed for short strings;
     - building holds 16 bytes per domain in memory, whatever the names' lengths.
   - The build's identifier (from its SHA-256) is what the renderer compares with gdpi's, so
     a database is loaded once per build, and again after VPP restarts.
3. **gdpi maps the file and matches the flow's host.**
   - `gdpi_url_db_load` maps the file read-only and checks it (header, size, order) on the
     main thread without the barrier, with the pages populated up front. Only the swap, and the
     rules' category masks, happen under the barrier, so loading tens of MB does not stall the
     workers. A bad file leaves the loaded database in place.
   - The mapping is not in VPP's heap, and the page cache shares it.
   - When classification ends, gdpi looks up the host name (TLS/QUIC SNI, HTTP Host) and
     each parent domain of two or more labels, and ORs their masks into the flow's mask: a
     listed domain covers its subdomains, as UT1 intends.
   - An application rule matches when the flow's application, nDPI category or URL category
     is in its set. Flows without a host name (plain IP connections) have no URL category.
   - A lookup is a binary search, about 22 probes for 4 million domains, once per flow.
   - A hash collision (two domains with the same 64-bit hash) has a probability below
     10^-6 at 4 million entries. It gives one site a wrong category, which an allow rule placed
     above can correct.
   - Like the rest of gdpi, this covers IPv4 flows (DPI-04 lists IPv6 as open).
4. **UI and API.**
   - `GET /api/v1/security/url-categories` returns the catalogue of categories offered, the
     state of each list in use and the database.
   - The UI offers them in the application object editor and lists their state, with UT1's
     attribution (CC BY-SA 4.0).
5. **Later steps.**
   - Categories on flow records and in reports (TEL-14). The host name is already exported,
     so the agent can categorise at ingestion with the same database.
   - Offline appliances: the categories as signed targets, published by `gencore-release`,
     like the threat feeds (ADR-0088). Until then, `source` can name a mirror on the local
     network.
   - DNS enforcement, with per-zone views in Unbound (ENG-04).
   - A block page for plain HTTP. A blocked HTTPS site fails as a dropped connection; common
     NGFWs also inject a block page only for plain HTTP.

## Consequences

- Category filtering works for every client in the data plane, for TLS, QUIC and HTTP,
  without a proprietary database.
- UT1's coverage is not a commercial vendor's (unverified, but generally accepted). The UI says
  so, and a rule can combine categories with threat feeds and applications.
- Encrypted Client Hello (ECH) hides the SNI. Clients using ECH with a DNS resolver other than
  the appliance's are not categorised. Blocking DoH providers (UT1's `doh` category) and DNS
  enforcement (later) narrow this.
- The database holds only the categories rules use. `adult`, a few million domains, costs
  16 bytes each on disk and in the page cache (tens of MB).
- The CC BY-SA licence applies to the lists and the database made from them. They are data
  files, never part of our code, and the attribution is shown with them.
- While building this, the live test found that FW-07's SYN-only TCP entries made gdpi block
  every classified TCP flow when a policy had application rules (and gave IPS, QoS and WAN
  route lookups the wrong entry). gdpi now judges a TCP flow as its opening SYN.

## Alternatives considered

- **Unbound RPZ only.** Rejected as the only mechanism: it is bypassed by any client that uses
  another resolver, DoH or a hard-coded address.
- **A hash table (bihash) in VPP filled through the binary API.** Rejected: millions of API
  messages per update, and the table in VPP's heap. A mapped file, swapped at once, is simpler
  and atomic.
- **nDPI's own category files (`ndpi_load_categories_file`).** nDPI 5.0 categorises by its own
  internal list of hostnames with Aho-Corasick automata. That costs far more memory per name
  and cannot be swapped atomically while flows run.

## Addendum 2026-12-24: offline distribution (as built)

The "offline appliances" step of §5 is built as planned, through the threat feed path:

- `gencore-release urlcat --repo DIR --category gambling,adult [--source https://mirror/]`
  fetches each UT1 archive, checks it with the appliances' reader (`urlcat.ScanUT1`, at least one
  domain, at most 64 MiB) and signs it as `feeds/urlcat/<category>.tar.gz` into the feeds
  delegation when it changed. A failing category keeps its last signed archive and fails the
  run, so the timer alerts; the delegation is re-signed near expiry. It runs daily on the host
  holding the feeds key, followed by `publish`.
- The lists are in the feeds class, not a class of their own: same key, same expiry (7 days),
  same publishing timer, and no new TUF role to provision on existing repositories. The class's
  targets are independent files with their own versions (ADR-0088 addendum).
- `security.url_categories.source: update-repository` takes them from Central or the update
  server (ADR-0085). The feeds installer hands `feeds/urlcat/` targets to the URL category
  manager, which checks them again and installs them in `<data_dir>/urlcat/update`. Only the
  categories the configuration uses are wanted; others are not downloaded.
- The manager treats the installed copy as its source: it reads it when the updater reports it
  and checks it every minute (a stat), so a new list is in the database at once. Until the first
  copy arrives, the list's state says which target is missing.

## Addendum 2026-12-27: categories for reports (TEL-14)

Flows are categorised at ingestion with the same database, so web activity and reports named
only the categories rules used. Firewalls with a vendor database report every site's category.
With UT1, each category is a list to download, so the administrator chooses them.
`security.url_categories.report` names categories downloaded for reporting only. The category
manager wants them alongside the rules' categories (`Wanted`), and they count toward the 64.
They are never enforced: the data plane matches only the categories rules carry, and the
resolver blocks only those of deny rules (`DNSCategoryPlan`). The UI offers a common set of
about twenty everyday categories, leaving out the multi-million-domain `adult` and `porn`.
