# ADR-0105: IDS rule tuning: per-host suppressions and the noisiest-signatures view

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)

## Context

UI-07 leaves "rule tuning" open. The profile settings already cover a signature as a whole:

- `suppress`: no alert anywhere;
- `disable_sids` / `enable_sids`: the rule is left out or loaded;
- `drop_sids` / `alert_sids`: the action changes.

The common false positive is narrower than that. One host trips a signature that is useful
everywhere else: a vulnerability scanner, a build server fetching with curl, a backup system.
Analysts silence it for that host only.

- Suricata's threshold file does this with `suppress … track by_src|by_dst|by_either, ip …`.
- Security Onion, pfSense and OPNsense offer it from the alert ("suppress for this source").

Finding what to tune also takes looking alert by alert today. A summary per signature (count,
how many hosts, the busiest one) is the usual starting point.

## Decision

1. **`security.suppressions`**, a list of up to 2000 entries:
   - `sid`, optional `gid`;
   - `track`: none, `by_src`, `by_dst` or `by_either`;
   - `ips`: addresses or CIDRs, required with a track and refused without one;
   - a one-line `note`.

   It applies to all profiles, because Suricata has one threshold file for its one detection
   engine. The profiles' `suppress` lists stay as they are.
2. **Rendering:** each entry becomes a `suppress` line, one per address because Suricata takes
   one `ip` per line. Every commit validates the file with `suricata -T`. The syntax was checked
   against Suricata 8.0.8:
   - `by_either`, IPv6 and CIDR are accepted;
   - an unknown track is refused.
3. **`GET /api/v1/analytics/signatures`:** the window's signatures by alert count, with:
   - alerts and blocked alerts;
   - distinct sources and destinations;
   - the busiest source and destination;
   - the last time it fired.
4. **The UI:**
   - Threats shows "Noisiest signatures" (top ten). **Suppress…** opens a dialog: everywhere,
     or for source, destination or either addresses. It is pre-filled with the only source when
     there is one, or with the alert's source from the alert dialog. Saving adds the entry to
     the candidate.
   - Policy › Profiles lists the suppressions and removes them.
5. **What a suppression does:**
   - it hides alerts, as in Suricata, so it also stops alert-driven blocks (ADR-0054);
   - it does not turn drop rules into pass rules;
   - to stop a Prevent-mode drop, use `alert_sids` or `disable_sids`, and the guide says so.

## Alternatives considered

- **Per-profile suppression with Suricata multi-tenancy:** a tenant per profile would multiply
  memory by the ruleset size (about 450 MB each, ADR-0037). Rejected.
- **Pass rules for tuned hosts:** they also skip every other signature for that traffic. Too
  broad; rejected.
- **Thresholds (rate limits):** `threshold … type limit` reduces noise without silencing it. It
  could be added later as a further `type`; suppression covers the common case.

## Consequences

- Operators can silence a false positive for one host in two clicks from the alert, and see the
  result at the next commit.
- The noisiest-signatures query runs against `ids_alerts`, grouped by signature over the
  window. It is checked against a real ClickHouse (`TestTelemetryRowsAndDashboardQueries`).
- Up to 2000 entries × 64 addresses is at most 128,000 threshold lines. Suricata loads them in
  its threshold hash; this size has not been measured.
