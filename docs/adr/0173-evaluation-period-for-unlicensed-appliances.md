# ADR-0173: Evaluation period for unlicensed appliances, and licence reminders

- Status: accepted
- Date: 2026-12-28
- Deciders: Gencore (product owner), Nadeem Yaseen (contractor), Claude

## Context

ADR-0132 introduced signed licence files and left three items open:

- when an appliance without a licence stops receiving subscription updates (§6: "a later ADR
  can make unlicensed appliances behave like expired ones after an evaluation period");
- e-mail warnings before expiry, through the appliance's notification settings;
- a Central alert rule for licences that are about to expire.

Gencore has not created its production signing key yet (ADR-0132 §8), so no customer has a
licence. The one deployed site runs 0.0.2 without one and must not lose its ruleset updates
because of a software upgrade.

Industry practice for security appliances: an unlicensed install runs a time-limited
evaluation (commonly 30 days) with every function. When it ends, subscription services
(signatures, threat feeds, URL and GeoIP data) stop. Forwarding and the security policy do not
stop, and OS security fixes are not withheld. Vendors remind customers in the product, by
e-mail at fixed points before expiry (90/60/30/14/7/1 days are common), and in the central
manager. Restarting the evaluation by reinstalling is prevented by recording its start on the
appliance.

## Decision

1. **Evaluation, active only once production keys exist.** When Gencore's production key is
   compiled in (`license.ProductionKeys()` is not empty), an appliance without a licence gets
   a **30-day evaluation**. It starts the first time the agent sees no licence and is recorded
   in the licence store's `state.json` (`unlicensed_since`). It starts once per installation:
   removing a licence later, or restarting, does not start another one. A licence lifts it at
   once. Builds without production keys keep ADR-0132 §6: nothing is withheld.
2. **When it ends,** the appliance behaves like one whose licence is past its grace period.
   Ruleset, threat feed, URL category and GeoIP updates from Gencore stop (`GateClass`). Traffic
   is never affected. GencoreOS updates and feeds with the operator's own URL are not withheld.
   The status API reports `enforced: true` and `evaluation_ends_at`; System › Licence shows
   the date.
3. **E-mail reminders** use the appliance's notification settings (ADR-0044), as a new
   `license` event:
   - 60, 30, 14, 7 and 1 days before expiry;
   - on entering the grace period, and 7 and 1 days before it ends;
   - when subscription updates stop;
   - 14, 7 and 1 days before an evaluation ends, and when it ends.

   Each reminder is mailed once: the licence store records the last one, so a restart does
   not repeat it. A milestone already passed when the agent starts sends only the latest.
4. **Central alert rule `license_expiring`** (`{days}`, default 30, 1–365). It fires for each
   active device whose assigned licence expires within the days, or has expired. It is
   resolved when a renewed licence is assigned. It is scoped by group and tenant like the
   other device rules and is delivered through the rule's channels.

## Alternatives considered

- **Never enforce without a licence.** Rejected: once licences exist, any appliance could
  remove its licence and keep subscription updates for ever.
- **Enforce at once, with no evaluation.** Rejected: new installs and proofs of concept need
  rulesets on the first day, and customers install themselves.
- **Stop traffic or the security policy when the evaluation ends.** Rejected for the same
  reasons as ADR-0132 §3: an expired licence must not cause an outage.
- **Start the evaluation at the build date or the bundle's date.** Rejected: an appliance
  installed from an older image would start already expired.
- **Bind the evaluation to the hardware so reinstalling cannot restart it.** Rejected for now:
  the device id changes on reinstall by design (ADR-0132: licences are not hardware-bound),
  and reinstalling to get 30 more days of rulesets is not worth the support cost of a
  hardware binding.

## Consequences

- Before Gencore ships a build with its production key, every customer appliance must have a
  licence. Otherwise the evaluation starts at the upgrade and, 30 days later, subscription
  updates stop. The release process (09) lists this as a gate for that release.
- Operators who opted into notification events by list must add `license` to receive the
  reminders; the default (all events) includes it.
- Task DOC-04; implementation in `agent/internal/licensing`, `agent/internal/notify` and
  Central's `internal/alerting` (PostgreSQL migration 031).
