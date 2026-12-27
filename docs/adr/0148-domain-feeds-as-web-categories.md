# ADR-0148: Domain threat feeds are web categories

- Status: accepted
- Date: 2026-12-26
- Deciders: Gencore (product owner, via the industry-practice rule), Claude (contractor)
- Relates to: ADR-0088 (threat feeds), ADR-0089 (URL categories in gdpi), ADR-0094 (DNS
  enforcement of categories)

## Context

`security.feeds` has had a `domain` type since ADR-0088, but nothing used it: the validator
warned that domain and URL feeds wait for DPI-09. DPI-09 has since built everything a domain
list needs. gdpi matches a hashed domain database on TLS/QUIC SNI and HTTP Host, with parent
domains (ADR-0089). The resolver blocks the same lists through RPZ zones, per client network
(ADR-0094). The agent's URL category manager fetches the lists conditionally, keeps the last
good copy, builds the database and writes the zones.

How others use domain feeds:

- **FortiGate** turns an external "Domain Name" threat feed into a remote category for DNS
  filters and web filters.
- **Palo Alto** uses a domain EDL as a custom URL category in URL filtering profiles.
- **OPNsense and pfSense** (Unbound DNS blocklists, pfBlockerNG DNSBL) apply domain lists in the
  resolver only.

## Decision

1. **A domain feed is the web category `feed-<name>`.** App objects name it in
   `web_categories` like a UT1 category, and rules use the app object. The feed name is
   lower-case letters, digits, `_` and `-`, up to 26, so the category fits the database's
   name field (31 characters, `pkg/urlcat.NameRe`). No UT1 category starts with `feed-`.
2. **The URL category manager fetches it.** It uses the feed's URL and interval (default 1 h,
   as for IP feeds; at least 5 min), the same conditional request and last good copy as the
   UT1 lists, and stores it as `<category>.list`. A changed URL fetches at once. The list
   goes into the same database (counted against its 64 categories and 20 M domains) and,
   when a rule is enforced by DNS, into the category's RPZ zone.
3. **Formats:** one domain per line, hosts files (`0.0.0.0 example.com`) and Adblock domain
   rules (`||example.com^`). `#` and `!` start comments. Anything else is skipped: hosts lines
   with aliases, rules with paths or wildcards, and exception rules (`@@`).
4. **Validation:** a domain feed needs a URL. An app object's `feed-<name>` needs an enabled
   domain feed of that name. URL feeds stay unused, with a warning that points to domain feeds.

## Consequences

- One mechanism covers both kinds of site list. A threat domain is blocked on the same paths
  as a category (SNI, HTTP Host, DNS), and it shows its category in flow records and the web
  activity view.
- A feed's status is its category's status (`security.url_categories`). The Threat feeds
  tab shows it there.
- Domain feeds without a URL (distribution through Central or the update repository,
  `gencore-release feeds`) are not built. Offline appliances use the URL of a local mirror.
- URL feeds stay unused. Blocking a URL feed's host names would block shared hosts (a
  malware URL on a code-hosting or file-sharing site), and path matching needs TLS
  inspection, which the product does not do.

## Alternatives considered

- **A separate domain blocklist stage** (resolver only, as OPNsense does). Rejected: it misses
  clients that use another resolver or DoH, and it adds a second model beside the rules.
- **Feeds in their own gdpi table.** Rejected: the category database already does the
  matching, and its limits and status apply unchanged.

## Addendum 2026-12-27: domain feeds through the update repository

A domain feed without a URL takes its list from the signed update repository, as IP feeds do
(ADR-0088 §3). This is for appliances without Internet access.

- **Publisher:** `gencore-release feeds --domain-feed name=https://…` fetches the list and
  reads it with the appliances' parser (`urlcat.ScanFeed`). It signs the list as
  `feeds/domains/<name>.txt` in the feeds delegation: one domain per line, sorted, without
  duplicates. A list without domains counts as a broken source and is not signed.
- **Updater:** it hands `feeds/domains/` targets to the URL category manager, only for feeds the
  appliance takes from the repository. It checks each list with the same parser and stores it
  as `<category>.list`. The IP feed installer never sees them.
- **Appliance:** the manager reads the installed copy, as it does with UT1 lists from the
  repository. Until the copy arrives, the category's error names the target it waits for.

The consequence above that domain feeds without a URL are not built no longer holds.
