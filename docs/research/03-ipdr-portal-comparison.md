# Research: an IPDR portal compared with Gencore NGFW

Date: 2027-01-01, second edition (the first missed about half of the portal). Author: Claude, at
the owner's request.

**Basis.** The source code, database migrations, service configuration, page templates and
documentation of a running IPDR (Internet Protocol Detail Record) portal. The owner built it and
allows its code to be reused here. It was read, not run. This repository is public, so the
operator, its addresses and its systems are not named. Statements about Gencore NGFW were checked
in our code at release 0.0.4. Nothing below is built; section 6 is a proposal.

## 1. What the portal is

It answers one legal question for an ISP: **who held public address X, port Y at time T?** Around
that it has grown into three products in one:

1. **Compliance:** lookups, cases, evidence and reports for law-enforcement requests.
2. **Subscriber support:** one page per subscriber, live sessions, login history.
3. **Network operation:** NAT pool capacity, traffic analytics, feed health, storage planning.

It controls no traffic. Routers of other makers do the NAT; the portal collects their logs. It is
a Flask application on PostgreSQL with TimescaleDB, on one server.

| Part | How it works |
| --- | --- |
| MikroTik feed | One syslog line per new connection; the PPPoE interface name is the subscriber |
| Juniper MX feed | Syslog: deterministic mappings, port blocks, session create and close; two service-card formats |
| Identity | Replicated RADIUS accounting; RouterOS API polls of logins, accounts, leases, ARP and IPv6 prefixes |
| Scale seen | About 765 million connections a day, peak 55 million an hour; 1 TB of raw syslog a day |
| Retention | Translations 395 days, Juniper sessions 30 days, logins and mappings without limit |

## 2. Everything it does, against ours

"Partly" means we have the building blocks but the operator's question is not fully answered.

### 2.1 Lookups and evidence

| Capability | Ours | Detail |
| --- | --- | --- |
| Public address, port and time to subscriber | **Partly** | NAT log and CGNAT lookup find the private address; section 3 lists why the name is often missing |
| 5-tuple lookup, destination confirms the match | **Partly** | Destination is shown where known; it cannot be searched |
| Same port held by several subscribers near T: all shown, flagged | **Partly** | All rows are listed, no warning |
| Private address at time T to subscriber | **No** | Only through the connections of the last 90 days |
| IPv6 address at time T to subscriber | **No** | WAN and delegated prefixes are not recorded per login |
| Subscriber to logins, addresses, MAC and public addresses | **Partly** | The user page has traffic, applications and addresses; no logins, no public addresses |
| Who contacted destination X | **Partly** | Connection log, filter by address; a list of at most 1000 connections, not one line per user |
| Long searches run in the background, results kept 7 days | **No** | Queries stop after 10 seconds |
| Bulk lookup, 100 rows, CSV in and out | **No** | |
| Paste a request as received | **No** | The portal reads agency tables, tcpdump, ACNS XML, X-ARF, firewall and web-abuse reports |
| Ambiguous dates and time zones pointed out | **No** | "05/10 read as 5 October; if the agency meant 10 May, run again" |
| Case: agency, reference, reason, period, priority, assignee, status, notes | **No** | |
| Each lookup stored with its case: asked, answered, method, caveats | **No** | |
| Case report to print, with digest | **No** | |
| Certainty marks: near T, before records began, conflicting, unverified account | **Partly** | Only "mapping history incomplete" |
| Lookup over an API, for a central system that asks several sites | **Partly** | API keys exist on each appliance; Central has no NAT log search |
| Deterministic CGNAT at a past time | Yes | ADR-0140 |
| Connections opened long before T are found | Yes, better | We pair create and delete events; the portal searches start events near T |

### 2.2 Subscribers

| Capability | Ours | Detail |
| --- | --- | --- |
| One page per subscriber: identity, online state, sessions, connections, destinations | **Partly** | Split over the user page, client page and PPPoE page |
| Login timeline, with connections and public addresses per login | **No** | |
| One search box: user, private or public address, MAC | **No** | |
| NAT footprint: public addresses, ports and destinations used | **No** | |
| Customer name and phone with the account | **No** | Network users have one free description |
| Live sessions: PPPoE, VPN | Yes | Separate pages |
| DHCP: current leases | Yes | Also turns a lease into a reservation |
| DHCP: who had this address last month | **No** | DHCP messages are kept 30 days but not searchable by address and time |
| Inventory of fixed devices (switches, OLTs, cameras) | Partly | Clients page, devices without a lease included |
| MAC maker, randomised MAC recognised | Yes, better | Also device type and operating system |
| Quotas, rate profiles, disconnect, block | Yes | The portal has none of these |

### 2.3 NAT capacity

| Capability | Ours | Detail |
| --- | --- | --- |
| Subscribers online against the pool's capacity | **No** | Live session count per mapping only |
| Ports in use per public address | **No** | |
| Busiest subscriber block against its size | **No** | The limit that fails first in deterministic NAT: a full block stops new connections while the pool looks idle |
| Warning at 75 and 90 percent | **No** | |

### 2.4 Analytics

| Capability | Ours | Detail |
| --- | --- | --- |
| Top subscribers, destinations, countries, protocols, timeline | Yes | |
| Applications | Yes, better | Deep packet inspection; the portal guesses from port and network owner |
| Name of the destination's network owner | **Partly** | We show `AS15169`, not "Google"; the name is in the data we already load |
| City | No | Needs the larger DB-IP city file |
| This period compared with the one before | **No** | On the dashboard; fleet reports compare sites |
| "Needs attention" list on the dashboard | **No** | Urgent cases, pools nearly full, silent feeds |
| Country flags, logos of known networks | No | Cosmetic; logos are trademarks |
| Own labels for cache servers in the ISP's network | Yes | Custom applications by server network |
| Totals precomputed for speed | Yes | ClickHouse summaries |

### 2.5 Collection from other vendors' routers

| Capability | Ours | Detail |
| --- | --- | --- |
| Traffic flows (NetFlow, IPFIX, sFlow) | Yes | The portal has none |
| Their NAT translations | **No** | `ext_flows` has no NAT columns |
| Accounts, logins, leases and prefixes from MikroTik | **No** | |
| RADIUS accounting from the ISP's server, stored | **No** | The appliance receives it, keeps it in memory |
| Add a router: form, bulk list, connection test, configuration to paste | **Partly** | Flow sources are registered by hand; no test, no generated configuration |
| Configuration generators: RouterOS, Junos, FreeRADIUS | **No** | |
| Removed router keeps its history | Not checked | |
| Detects a missing rule against traffic to unused private addresses | No | Our zone protection drops private *sources* from the Internet side |

### 2.6 Operation

| Capability | Ours | Detail |
| --- | --- | --- |
| Alarm when a feed falls silent | **Partly** | Service checks; nothing notices that NAT events stopped arriving |
| "Router silent" told apart from "we are behind" | **No** | |
| Alarm mail: failed, recovered | Yes | |
| Reminder while it is still failing | **No** | One mail per change |
| Records survive a database outage | Yes | Disk buffer, replayed in order |
| Records lost in transport are noticed | **No** | Section 3, point 7 |
| Raw log archived and replayable | No | |
| Storage: size and growth per data set | Yes | |
| Storage: "disk full in N days", size once retention is full | **Partly** | Estimate when retention is changed; no forecast |
| Storage calculator per 1000 subscribers | **No** | Useful for quotes |
| Several routers selected as the scope of every page | No | Central shows one appliance at a time, or a report |
| Customer's logo, name and colours | **No** | On screens and reports |
| Accounts, audit log with filters, offline GeoIP updates | Yes | Ours adds two-factor login, lockout and a hash chain |

## 3. Weak points in our product this exposed

These matter even if we never build a portal. Points 6 to 8 are new in this edition.

1. **The name expires before the translation.** The NAT log takes the user and destination from
   `sessions` (kept 90 days by default), while NAT events are kept 180 days.
2. **CGNAT answers stop at the private address.** `CGNATAnswer` has no user field.
3. **Past CGNAT mappings live in the audit log,** which rotates by size (10 files of 64 MiB).
   The answer says when it is incomplete, but evidence should not depend on a rotating file.
4. **Logins are not kept.** RADIUS logins stay in memory; the IPv6 attributes are not read;
   `client_identity` holds only the latest owner of an address. PPPoE records are kept 13 months
   but no lookup uses them.
5. **Any role can search the NAT log.** All three roles have `analytics:read`, and no reason is
   asked for.
6. **The NAT log hides the user it found.** The API returns `client_user`, but neither the page
   nor its CSV export shows it. Both are also cut at 100 rows without saying so.
7. **Lost records go unnoticed.** IPFIX messages carry a sequence number; we decode it and never
   compare it, so a dropped message leaves no trace.
8. **The NAT log's CSV export does not neutralise formulas.** Host names come from the clients
   themselves. Our reports and Central's audit export already have this protection.

Points 6 and 8 are small corrections of a shipped version.

## 4. What to reuse from the portal

The code is the owner's, so its logic can be ported directly. It is Python, which our rules keep
out of product paths: it becomes Go on the server side and React in the interface. Operator names,
addresses and real log lines in its comments and tests must be replaced by documentation values.

| Port | Why it is worth it |
| --- | --- |
| Request parser with its formats, and the date notes | Each format was seen in a real request |
| Junos parsers (two card formats, port blocks, deterministic) and their tests | Written against real routers, which we do not have |
| MikroTik line parser | Same |
| Deterministic arithmetic both ways | A second, independent check of ours |
| Login rules for RADIUS: lost Start, lost Stop, router restart, prefix arriving in an interim update | Each was a wrong or missing answer once |
| Login time from router uptime, not from the poll | Router clocks drift; uptime does not |
| Reconnect recognised when uptime falls or the login time moves | Two logins were shown as one |
| Case and evidence tables, report layout | In use |
| Pairing of session create and close records for dynamic NAT | Written there, not yet used by its lookups |
| Configuration generators | Include the warnings learned, e.g. never add a second accounting server on the router |
| Storage forecast and calculator | Ready method: growth from recent partitions, size at full retention |

Lessons to keep whatever we build:

- Use the collector's clock.
- Use the mapping in force at T, not today's.
- Show every candidate; never pick one silently.
- Watch that *rows arrive*. Services and files looked healthy for hours while nothing was stored.
- Keep a small table for legal lookups, apart from the large session table.
- Never send a searched address to an outside service.
- A page that may take long needs a time limit and an honest "not loaded", not an error.
- Do not log row contents in error messages.

## 5. What to build differently

- **Main feed.** Text syslog costs about 1 TB a day there. MikroTik and Juniper MX can both
  export NAT events as IPFIX, which our collector library decodes (vendor documentation; not
  tested by us). IPFIX runs over UDP and can lose records, so syslog over TCP stays as the option.
- **Evidence.** Reports and exports are made on the server from the stored result, and signed.
- **Access.** Two-factor login, lockout and a separate permission for legal lookups; a reason is
  mandatory; a disabled account loses access at once.
- **Secrets.** Router credentials and RADIUS secrets go to our secret store and are not displayed
  again; router connections verify the certificate.
- **Lookups on ClickHouse.** Much of the portal's effort goes into keeping PostgreSQL pages under
  their time limit. Our store should need less of it; this must be measured at the scale above.
- **Legal citation.** The portal cites section 29 of Pakistan's PECA 2016. In the consolidated
  Act, retention of traffic data is listed as section 32; 29 appears to be the bill's number. Any
  citation we print must be configurable and checked by a lawyer.

## 6. Proposal

Sizes use the scale of `docs/plan/03-tasks.md`.

| Step | What | Where | Size |
| --- | --- | --- | --- |
| A0 | NAT log shows and exports the user, says when it is cut, safe CSV | Appliance | S |
| A1 | Login history: user, MAC, address or IPv6 prefix, start, stop, source; from PPPoE, RADIUS, VPN, portal, DHCP | Appliance | M |
| A2 | NAT log and CGNAT answers name the user from A1; search by destination; certainty marks | Appliance | S |
| A3 | CGNAT mapping history in its own store, kept as long as the NAT log | Appliance | S |
| A4 | One retention floor for NAT log, logins and mappings; own permission and a reason for searches | Appliance | S |
| A5 | Alarm when NAT events stop; lost records counted; recorded gaps shown with each answer; reminder mails | Appliance | S |
| A6 | Subscriber page: logins, public addresses, connections, destinations; one search box; contact fields | Appliance | M |
| A7 | NAT capacity: ports per address, fullest block, subscribers against pool, warnings | Appliance | M |
| A8 | Disk forecast, network owner names, comparison with the period before, "needs attention" | Appliance | S |
| B1 | Lookup across all appliances | Central | M |
| B2 | Cases, evidence, signed report, bulk and pasted requests, background searches | Central | L |
| B3 | Customer's logo and name on screens and reports | Both | S |
| C1 | NAT events from MikroTik and Juniper over IPFIX; syslog option with the ported parsers | Central | L |
| C2 | RADIUS accounting in Central; MikroTik API polls for accounts, logins and prefixes | Central | L |
| C3 | Router onboarding: test, bulk list, generated configuration; storage calculator | Central | M |

- **A** closes section 3 and serves every customer that runs NAT. A0 to A5 come first.
- **B** makes it a compliance product for ISPs that use our appliance for NAT.
- **C** lets Central replace such a portal at ISPs that keep their own routers. It is a new
  product line: it needs the owner's decision, an ADR, and a load test at the scale of section 1.

Left out on purpose: city data, flags and logos of other companies, the raw text archive (C1 may
bring it back with syslog), and the check for traffic to unused private addresses.

## Sources

- The portal's source code, migrations, service files, page templates and documents
- [PECA 2016, consolidated to 2025 (Sindh Judicial Academy)](https://sja.gos.pk/assets/Updated_Laws/The%20Prevention%20of%20Electronic%20Crimes%20Act,%20Rules%20Final%20Index%20(%20Upto%20date%202025).pdf) (from search results; the wording was not read)
- [Article on the 2016 bill (Daily Times)](https://dailytimes.com.pk/63980/heres-what-you-need-to-know-about-prevention-of-electronic-crimes-bill-2016)
- [MikroTik: Traffic Flow, `nat-events`](https://help.mikrotik.com/docs/spaces/ROS/pages/21102653/Traffic+Flow)
- [Juniper: NAT events in flow monitoring format](https://www.juniper.net/documentation/us/en/software/junos/flow-monitoring/topics/concept/services-logging-flowmonitoring-format-nat-events.html)
