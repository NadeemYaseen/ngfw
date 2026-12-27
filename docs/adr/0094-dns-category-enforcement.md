# ADR-0094: Web categories enforced by the DNS resolver

- Status: accepted
- Date: 2026-12-23
- Deciders: Gencore (product owner), Claude (implementation)

## Context

ADR-0089 blocks web categories in the data plane, by the flow's TLS/QUIC server name or HTTP
Host. That covers every client, but the user only sees a connection that fails. DPI-09 also asks
that a blocked category fail by DNS for clients that use the appliance's resolver: the lookup
fails at once, browsers show "site not found", and apps stop retrying.

Unbound (ENG-04) already runs RPZ zones that operators download. It cannot see the firewall
rules. A rule applies to some clients (zones, source addresses), may be limited to users,
schedules, services or destinations, and may be shadowed by an earlier allow rule. A resolver
that blocks more than the policy does breaks sites the operator allowed. A resolver that blocks
less leaves the data plane to block, as today.

Unbound has the tools for client-specific answers: `define-tag`, `access-control-tag` by
netblock, and RPZ zones restricted by `tags:`.

## Decision

1. **The resolver enforces a subset of the policy; it never blocks more.**
   - A rule is enforced by DNS when it:
     - is enabled, with action deny or reject;
     - names app objects with web categories;
     - has no users, schedule, services or destination addresses;
     - has source addresses that are all address or prefix objects (no FQDN, range or MAC
       objects).
     The resolver blocks the categories of those app objects (an app object's terms are
     alternatives, so each category alone is enough for the rule).
   - The clients are the rule's source zones' networks: the interfaces' connected networks,
     the PPPoE server's pools for its interface and the IPsec remote-access pool. With source
     addresses, only their part inside those networks counts. `any` means all the networks the
     resolver serves.
   - **Shadowing:** a category is dropped from a rule's DNS enforcement when an earlier enabled
     allow rule can match the same clients for it. That is an allow rule whose source zones and
     addresses overlap the deny rule's and whose destination zones overlap its destination
     zones, whatever its users, schedule or services. It must also do one of these:
     - name no app objects (it matches every site);
     - name an app object with DPI applications or categories (a site's flow may be classified
       as one of them, e.g. as plain Web);
     - name an app object with that web category.
   - A deny rule's destination zones are taken to be where the category's sites are (normally
     the WAN zone). A deny towards an internal zone only is unusual for web categories; the
     resolver cannot tell destinations apart.
   - The data plane keeps enforcing every rule. DNS only makes the failure earlier and clearer.
2. **Unbound configuration.**
   - One tag per DNS-enforced rule (`gc_r<n>`, in rule order).
   - For each client netblock of a rule, an `access-control` entry with `allow` (always inside
     a network the resolver already admits) and an `access-control-tag` with the tags of every
     rule whose clients contain that netblock (Unbound uses the most specific element).
   - One RPZ zone per enforced category, `<category>.cat.gencore.`, from a zone file the
     agent writes, with `tags:` naming the rules that block it, `rpz-action-override: nxdomain`
     and `rpz-log`.
   - The `respip` module is on whenever any RPZ zone is configured.
3. **Zone files come from the category lists.**
   - The agent writes `<rpz dir>/<category>.cat.gencore.zone` from each category's cached
     archive (ADR-0089), whenever the archive or the set of DNS categories changes. Each domain
     gets two records (`domain CNAME .` and `*.domain CNAME .`), so its subdomains are blocked
     too, as in the data plane.
   - Total size limit: at most 2,000,000 domains across the DNS categories (about 0.5 GB of
     resolver memory, unverified). Categories are added smallest first. A category over the
     limit gets an empty zone and the status says so. `adult` alone is a few million domains
     and is left to the data plane.
   - A category not downloaded yet gets an empty zone (SOA and NS only), so Unbound always
     starts.
   - After writing, the agent reloads the changed zones with
     `unbound-control auth_zone_reload`. A configuration change restarts Unbound through the
     renderer as before.
4. **Visibility.** The URL categories status in the API gains `dns` per category: `enforced`,
   `pending` (no list yet, empty zone), `too_large`, or absent (no rule the resolver can
   enforce). Policy › Objects › Web categories shows it. Unbound logs each RPZ hit with the zone
   name (`rpz-log-name`).

## Alternatives considered

- **Views per zone (`view:` with `access-control-view`).** Views split the cache and hold
  local-zones, not RPZ zones. Tags give per-client RPZ selection without duplicating zones.
- **Block every configured category for everyone.** It is simple, but it breaks "allow social
  networks for staff" policies, and it is the over-blocking this ADR rules out.
- **Local-zone statements in unbound.conf.** These would put millions of lines into the main
  configuration, and an update would need a full restart. RPZ zone files reload alone.
- **A block page answer (A record of the appliance) instead of NXDOMAIN.** HTTPS sites would
  show a certificate error rather than "not found", and the block page is a separate item
  (ADR-0089 §5).

## Consequences

- Clients using the appliance's resolver get an immediate "not found" for a blocked category.
  Others are blocked in the data plane as before.
- A rule with users or a schedule is not enforced by DNS. The identity of a DNS client is only
  its address, and a schedule would need reloading at its edges. This could come later through
  identity-tagged netblocks.
- The resolver's memory grows with the DNS categories, bounded by the limit above.
- DPI-09 remains open for offline distribution and the lab check with real sites.

## Addendum 2026-12-26: filtering feeds for some zones (ENG-04)

A resolver RPZ feed may name policy zones (`rpz[].zones`). It uses the same mechanism as the
category rules: the feed gets an Unbound tag (`gc_f<index>`), its `rpz:` clause carries `tags:`,
and every served network inside the zones gets the tag through `access-control-tag`, merged
with the category tags so that the most specific element still carries every tag that covers
it. Tags rather than views: Unbound's `rpz:` clauses are global (a view holds local zones and
data, not RPZ), and tags are how a client selects RPZ zones. A feed without zones applies to
every client, as before.

## Addendum 2026-12-27: real sites, and a restart when the module list changes

`tools/lab/dns-category-check.sh` (lab doc 2026-12-27) checked the resolver path on real sites:

- the gambling category's sites answered NXDOMAIN, others resolved;
- the blocks were in the DNS filter log with the client's address (ADR-0153);
- the sites resolved again once the rule was removed.

That removal first failed. It dropped the respip module, and Unbound cannot reload without
respip while it holds RPZ zones. The render pipeline now has an optional `RestartChecker` for
engines: Unbound asks for a restart when its `module-config` line changes, and is reloaded for
any other change.
