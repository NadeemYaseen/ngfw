# ADR-0037: Ruleset manager stage 1: the agent fetches rule feeds and builds gencore.rules

- Status: accepted (stage 1 of IDS-06; Central-signed rulesets over TUF remain open)
- Date: 2026-11-26
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

Suricata on the appliance loads `gencore.rules` (managed) and `local.rules` (operator) from
`/var/lib/gencore/suricata/rules` (render.Suricata). Nothing writes `gencore.rules` yet.

The configuration already has the fields:

- `security.feeds[]` with `type: suricata-rules` and an https `url`, refresh `interval`;
- IPS profiles with `categories` (empty means all) and `drop_on_severity` (ips mode).

Stage 1 of inline IPS drops only on rules whose action is `drop` (ADR-0035), so
`drop_on_severity` had no effect. ET Open is approved as data (BSD, some GPL-2.0 SIDs kept with
their headers; licence policy). It ships as a tarball of `<category>.rules` files.

## Decision

1. **The agent fetches feeds.**
   - The agent fetches each enabled `suricata-rules` feed that has a URL, at its interval
     (default 24 h) and after every commit that changes the feeds.
   - It sends `If-None-Match` and `If-Modified-Since`, caps a download at 64 MiB, and keeps
     the last good copy in its data directory.
   - A feed is a `.tar.gz` of `*.rules` files, the category being the file name without
     `.rules`, or a plain rules file, whose category is the feed name.
   - Feeds without a URL (Central-distributed, ADR-0022 class `rulesets`) are not stage 1.
2. **One ruleset for all profiles.** One Suricata serves every zone, so the profiles that
   enabled allow rules use are combined:
   - **Categories:** a rule is kept if its category is in the union of those profiles'
     categories. If any profile in use lists none, all rules are kept.
   - **Drop conversion:** among the ips-mode profiles in use, take the largest
     `drop_on_severity`, N. An `alert` rule whose severity is N or higher (1 is highest)
     becomes `drop`. The severity is the rule's `priority:`, else its classtype's priority
     from `classification.config`, else 3.
   - Commented-out rules stay out. Every rule keeps its text, so its licence header and
     metadata are kept.
3. **Validate, then reload.**
   - The merged file is checked with `suricata -T` against the rendered `suricata.yaml`,
     loading only that file (`-S`). An invalid result keeps the previous `gencore.rules`, and
     the feed error is reported.
   - A valid one replaces the file atomically, followed by `systemctl reload` (USR2; rules
     and HOME_NET apply without a restart, ADR-0033 addendum).
   - A commit that only changes categories or `drop_on_severity` rebuilds from the cached
     feeds, without fetching.
4. **Status.** `GET /api/v1/security/rulesets` lists, per feed:
   - the last attempt and the last success;
   - the categories and the rule count;
   - the drop conversions and the error.

## Alternatives considered

- **suricata-update** (GPL-2.0, Python). It is a separate tool we could run as a process, but
  it brings Python into the product path (CLAUDE.md rule 7) and its own state directory. The
  subset we need is small.
- **Per-profile rulesets.** Suricata supports multi-tenancy by VLAN or device, not by our zones.
  Stage 1 merges, as the single inspection point already does (ADR-0035).
- **Drop conversion by Suricata configuration.** Suricata has no setting that turns alerts into
  drops by severity; the action is part of each rule.

## Consequences

- Operators get real rulesets: adding the ET Open feed URL is enough.
- `drop_on_severity` now applies to managed rules. `local.rules` are left as the operator wrote
  them. The compiler warning changes accordingly.
- The appliance makes outbound https requests to the feed URLs. Without Internet access the
  last good copy stays in use.
- Follow-ups:
  - signed rulesets from Central over TUF (ADR-0022);
  - per-SID enable and disable;
  - IDS-07 licence audit (GPL SIDs, NOTICE);
  - a UI page for feeds and their status.

## Addendum 2026-11-26: lab findings with ET Open

- **ET Open needs Suricata's standard variables.** The rendered configuration now defines the
  server groups (`HTTP_SERVERS` and the rest, all `$HOME_NET`) and the port groups
  (`HTTP_PORTS` and the rest) of Suricata's default configuration. Without them, about 6,800
  rules failed on undefined variables.
- **A second Suricata for `-T` does not fit.** On the 3 GB lab VM, checking ET Open with
  `suricata -T` beside the running engine got the check OOM-killed. Because the child was in
  the agent's cgroup, systemd stopped the agent, and it restarted 24 times.
  - When Suricata runs, the manager now installs the file and has that Suricata reload it over
    its command socket (`ruleset-reload-rules`).
  - It then reads `ruleset-failed-rules`, prunes those rules and reloads again. A failed reload
    restores the previous file.
  - `-T` remains for a stopped Suricata only, and the lab's agent unit gets
    `OOMPolicy=continue`.
- **Rules Suricata cannot parse are pruned,** from its log (`-T`) or from its failed-rules list
  (reload), and counted per feed (`skipped`).
- **Memory guard.**
  - Loading ET Open peaks far above its file size: 21,540 rules peaked at 618 MB, and the full
    53,084 did not fit in 845 MB. Suricata's low-memory detect profiles changed nothing: the
    peak is in rule parsing.
  - The manager estimates 100 MiB plus 24 KiB per rule and refuses a ruleset that exceeds
    `MemAvailable`, with an error that names the numbers and the remedy. The previous ruleset
    stays, and Suricata is not killed. A dead Suricata would mean uninspected traffic under
    fail-open.
- **Lab result.**
  - The lab profile selects 11 categories, about 4,600 rules, with `drop_on_severity: 1`: 3,603
    alerts became drops.
  - The smoke test passes: alerts arrive, the drop rule blocks, the ruleset is reported.
  - Inline throughput with these rules is 0.37 Gbit/s (TAP transport, one Suricata thread per
    TAP, 4 vCPUs), against 1.84 Gbit/s with the four demo rules.
- **Sizing (unverified beyond the lab).** The full ET Open needs about 1.4 GB for Suricata's
  load peak. Hardware profiles should reserve memory for it (IDS-01).

## Addendum 2026-11-26: review against industry practice

- **Rule management follows suricata-update** (OISF's tool). It applies `disable.conf`,
  `enable.conf`, `drop.conf` and `modify.conf` in that order, then tests and reloads.
  - IPS profiles get `disable_sids`, `enable_sids` (loads rules the feed ships commented out)
    and `drop_sids`, applied in that order.
  - `alert_sids` are per-signature exceptions that never drop, as PAN-OS threat exceptions
    are.
  - Several profiles in use are combined, as for categories. `modify` is not offered: rewriting
    rule text is left to `local.rules`.
- **Vectorscan pattern matching.**
  - Suricata's tuning guide: "On supported platforms, Hyperscan is the best option".
  - The build links Debian's Vectorscan 5.4.11 (BSD-3-Clause, the maintained Hyperscan fork,
    also on ARM). The configuration sets `mpm-algo: hs` and `spm-algo: hs`, and caches the
    compiled databases in `/var/lib/gencore/suricata/cache`.
- **Measured (KVM lab, full ET Open, 53,084 rules).**
  - Load peak: 449 MB with Vectorscan; the default matcher was OOM-killed beyond 723 MB.
  - Load time: 29 s, and 18 s with the cache.
  - Installed live: 35,879 alerts became drops at `drop_on_severity: 1`. The smoke test
    passes, and inline throughput is 0.45 Gbit/s on the TAP transport.
  - The memory estimate is now 100 MiB plus 7 KiB per rule.
- **Sizing for updates without interruption.** A live reload holds the old and the new detect
  engine at once.
  - On the lab VM, with the full ET Open running (443 MB) and 201 MB free, the next reload of
    the same size is refused by the memory guard, and the running ruleset stays.
  - Appliances need free memory of about one ruleset's footprint beyond the running engine:
    about 0.5 GB for the full ET Open with Vectorscan. Hardware profiles (IDS-01) should
    reserve it.

Sources:

- [OISF suricata-update: Update](https://suricata-update.readthedocs.io/en/latest/update.html)
- [Suricata: Hyperscan](https://docs.suricata.io/en/latest/performance/hyperscan.html)
- [Suricata: performance](https://docs.suricata.io/en/latest/performance/index.html)
- [Palo Alto Networks: Vulnerability Protection profiles and exceptions](https://docs.paloaltonetworks.com/network-security/security-policy/administration/security-profiles/security-profile-vulnerability-protection)
- **Measured after the lab VM went to 4 GB.** A hot reload of the full ET Open
  (`drop_on_severity` 1 to 2) peaked Suricata at 834 MB against 448 MB at rest, about twice.
  It completed without a restart. That confirms the sizing rule above.

## Addendum 2026-12-24: rulesets from the update repository, and custom rules (IDS-06)

The two open items of the stage-1 decision, as built:

1. **Signed rulesets.** A `suricata-rules` feed without a URL comes from the update repository,
   as IP feeds do (ADR-0088 §3):
   - `gencore-release rulesets --ruleset <name>=<url>` fetches the feed, checks it with the
     appliances' reader (`pkg/rulefeed`, at least one rule, at most 64 MiB) and signs it into
     the `rulesets` delegation as `rulesets/<name>.tar.gz` (archives) or `.rules` (plain files)
     when it changed. It runs from a timer on the host holding that key, followed by `publish`.
   - Rule feeds are independent files: the class is versioned per target (ADR-0088 addendum),
     and only the feeds the configuration names are wanted.
   - The agent's `rulesets` installer checks the copy again and puts it in
     `<data_dir>/rulesets/update/<name>`. The ruleset manager takes it as the feed's last good
     download when the updater reports it, and checks it every minute (a read). The rest is
     unchanged: categories, drops by severity, SID overrides, validation, live reload.
   - Signing at the source is what "Central-signed rulesets" meant: appliances never trust the
     feed's publisher directly. Central (or the update server) only serves the signed files.
2. **Custom rules** are `security.custom_rules`, a text in the configuration, not an uploaded
   file kept apart:
   - so they are versioned, diffed, rolled back, backed up and pushed by Central with the rest
     of the configuration;
   - the UI's *Add from file* reads a `.rules` file into that text;
   - validation needs one rule per line with an action and a unique sid, and at most 512 KiB;
     it warns about SIDs outside 1000000-1999999, the range for local rules;
   - they are installed in `gencore.rules` after the feeds, as written: their actions are the
     operator's, so profile categories, drops by severity and SID overrides do not apply;
   - a rule this Suricata cannot load is left out like a feed's, counted
     (`GET /security/rulesets` `custom`) and logged with its SID.
   - `local.rules` stays for rules placed on the appliance by hand (support use).
