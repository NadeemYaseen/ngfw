# Research: an ISP's IPDR portal compared with Gencore NGFW

Date: 2027-01-01. Author: Claude, at the owner's request.

**Basis.** The source code, database migrations, configuration and documentation of a running
IPDR (Internet Protocol Detail Record) portal, which the owner supplied. It was read, not run.
This repository is public, so the operator and its systems are not named here. Statements about
Gencore NGFW were checked in our code. Nothing below is built; it is a proposal.

## 1. What the portal is

It answers one legal question for an ISP: **who held public address X, port Y at time T?** Many
subscribers share one public address (CGNAT), so the answer joins two records:

- the translation, from the routers (public address and port to private address);
- the subscriber, from RADIUS accounting or the router's own login table.

It controls no traffic. Routers made by others do the NAT; the portal collects, stores and
searches their logs. It is a Flask application on PostgreSQL with TimescaleDB, on one server.

| Part | How it works |
| --- | --- |
| MikroTik feed | One syslog line per new connection; the PPPoE interface name is the subscriber |
| Juniper MX feed | Syslog: deterministic mapping once a day, port-block records, session create and close |
| Identity | Replicated RADIUS accounting; RouterOS API polls of logins, leases, accounts and IPv6 prefixes |
| Scale seen | About 765 million connections a day, peak 55 million an hour; 1 TB of raw syslog a day |
| Retention | Translations 395 days, Juniper flows 30 days, raw log compressed and kept |
| Lookups | Address, port and time; 5-tuple; IPv6 address; destination; user; bulk CSV; pasted request |
| Casework | Case with agency, reason, priority, assignee; every lookup stored with it; report with SHA-256 |
| Operation | Silent-feed and disk alarms by mail, NAT pool usage, router configuration to paste |

## 2. Feature comparison

"Partly" means the building blocks exist but the operator's question is not fully answered.

| Capability | Portal | Gencore NGFW 0.0.4 |
| --- | --- | --- |
| Firewall, NAT, IPS, DPI, VPN, QoS, PPPoE server | No | Yes |
| NAT log for our own NAT, create and delete | – | Yes (ADR-0039) |
| Deterministic CGNAT lookup at a past time | Yes | Yes (ADR-0140) |
| Lookup finds a connection opened long before T | No: start events in a window of at most ±6 h | Yes: pairs create and delete, 24 h back |
| CGNAT answer names the subscriber account | Yes | **No**: gives the private address only |
| History of who held an address | Yes | **Partly**: PPPoE records 13 months; RADIUS logins are not stored |
| IPv6 address to subscriber at time T | Yes, by prefix | **No** |
| Translations of other vendors' routers | Yes, syslog | **No**: Central takes their flows but stores no NAT fields |
| Lookup across several devices | Yes | **No**: each appliance's NAT log only |
| Cases, evidence, report with digest | Yes | **No** |
| Bulk lookup and pasted abuse reports | Yes | **No** |
| Answers marked uncertain or conflicting | Yes | **Partly**: only "mapping history incomplete" |
| Known gaps in the record | By hand, in a document | **No** |
| Legal minimum that retention cannot go below | Partly (IPv6 job only) | **No**: 1 to 730 days, no floor |
| Silent-feed alarm | Yes | **Partly**: service and disk checks; no check that NAT events arrive |
| Network owner (ASN) shown | Yes | Partly: stored with flows |
| Searches audited | Yes, in a plain table | Yes, hash-chained; no reason or case field |
| Two-factor login, lockout | No | Yes |

## 3. Weak points in our product this exposed

These matter even if we never build a portal.

1. **The name expires before the translation.** The NAT log takes the user and destination from
   `sessions` (kept 90 days by default), while NAT events are kept 180 days. From day 91 the
   answer has no user or destination. An operator who raises only the NAT retention gets a year
   of private addresses without names.
2. **CGNAT answers stop at the private address.** `CGNATAnswer` has no user field.
3. **Past CGNAT mappings live in the audit log,** which rotates by size (10 files of 64 MiB).
   The answer says when it is incomplete, but evidence should not depend on a rotating file.
4. **RADIUS logins are kept in memory only,** and the IPv6 attributes are not read.
5. **Any role can search the NAT log.** All three roles have `analytics:read`, and no reason is
   asked for.

## 4. What to take over, and what not

**Ideas worth taking** (each was learned from a failure in production):

- Use the collector's clock; router clocks drift.
- Show every candidate when a port was reused. Mark "near T, not proof", "before records began"
  and "account unverified" instead of picking one silently.
- Use the mapping in force at T, not today's.
- Watch that *rows arrive*. Services and files looked healthy for hours while nothing was stored.
- Tell "the router is silent" from "we are behind".
- Keep a small table for legal lookups, apart from the large flow table with short retention.
- Never send a searched address to an outside whois service.
- Parse the formats agencies and abuse desks send: tcpdump lines, ACNS XML, X-ARF, CSV.

**Not to copy:**

- **The code.** It has no licence file, it belongs to someone else, and it is Python, which our
  rules exclude from product paths. Write our own from this description.
- **Text syslog as the main feed.** It costs about 1 TB a day there. MikroTik and Juniper MX can
  both export NAT events as IPFIX, which our collector library decodes (vendor documentation;
  not tested by us). IPFIX runs over UDP and can lose records, so syslog stays as the fallback.
- **The evidence export.** The CSV report is built from result data that the browser sends back,
  so a user can alter it before export. The case report is built from the database, but its
  SHA-256 is unsigned: it shows a change only if the digest was recorded elsewhere.
- **The access model.** Login has no second factor or lockout. The role is read from the
  session cookie, so a disabled user keeps access until the session ends (up to 8 hours idle).
- **The legal citation.** Its reports cite section 29 of Pakistan's PECA 2016. In the
  consolidated Act, retention of traffic data is listed as section 32; 29 appears to be the
  bill's number. Any citation we print must be configurable and checked by a lawyer.

## 5. Proposal

Order by value. Sizes use the scale of `docs/plan/03-tasks.md`.

| Step | What | Where | Size |
| --- | --- | --- | --- |
| A1 | Login history: user, MAC, address or IPv6 prefix, start, stop, source; from PPPoE, RADIUS, VPN, portal, DHCP | Appliance | M |
| A2 | NAT log and CGNAT answers name the user from A1 | Appliance | S |
| A3 | CGNAT mapping history in its own store, kept as long as the NAT log | Appliance | S |
| A4 | Retention floor for NAT log, logins and mappings together; hold for a case | Appliance | S |
| A5 | Alarm when NAT events stop arriving; recorded gaps, shown with each answer | Appliance | S |
| B1 | Lookup across all appliances, with certainty marks | Central | M |
| B2 | Cases, mandatory reason, own permission, signed report, bulk and pasted requests | Central | L |
| C1 | NAT events from MikroTik and Juniper over IPFIX | Central | L |
| C2 | Juniper deterministic mappings and syslog fallback; RADIUS accounting in Central | Central | L |
| D1 | NAT pool usage, destination lookup, router configuration to paste | Central | M |

- **A** closes the gaps of section 3 and is useful to every customer that runs NAT.
- **B** turns it into a compliance product for ISPs that use our appliance for NAT.
- **C** makes Central a replacement for such a portal at ISPs that keep their routers. It is a
  new product line, so it needs the owner's decision, an ADR and a load test at the scale in
  section 1. ClickHouse storage per record at that scale is not measured.

IPv6 attribution needs no NAT log: A1 with prefixes answers it.

## Sources

- [PECA 2016, consolidated to 2025 (Sindh Judicial Academy)](https://sja.gos.pk/assets/Updated_Laws/The%20Prevention%20of%20Electronic%20Crimes%20Act,%20Rules%20Final%20Index%20(%20Upto%20date%202025).pdf) (from search results; the wording was not read)
- [Article on the 2016 bill (Daily Times)](https://dailytimes.com.pk/63980/heres-what-you-need-to-know-about-prevention-of-electronic-crimes-bill-2016)
- [MikroTik: Traffic Flow, `nat-events`](https://help.mikrotik.com/docs/spaces/ROS/pages/21102653/Traffic+Flow)
- [Juniper: NAT events in flow monitoring format](https://www.juniper.net/documentation/us/en/software/junos/flow-monitoring/topics/concept/services-logging-flowmonitoring-format-nat-events.html)
