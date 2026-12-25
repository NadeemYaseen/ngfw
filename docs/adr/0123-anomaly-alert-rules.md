# ADR-0123: Anomaly alert rules over telemetry (seasonal robust baselines)

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: TEL-10; extends ADR-0117 (telemetry query rules) and ADR-0021 (Central alerting)

## Context

Query rules (ADR-0117) alert when a measure crosses a fixed threshold. Many conditions have no
good fixed threshold:

- a client that normally moves 200 MB at this hour suddenly moves 8 GB;
- a branch that is busy at 10:00 on a weekday goes quiet;
- blocked connections triple during the night.

Network analytics products (Kentik, ntopng, Flowmon, the major NGFW vendors' traffic anomaly
features) compare a measure with its own history at the same time of day or week. The task
names "per client/app/zone EWMA + seasonal".

## Decision

1. **A new rule kind, `telemetry_anomaly`.** It takes the query of a `telemetry_query` rule:
   - the metric, its filters, and per device, client or fleet;
   - `op` is the direction: above (more than usual) or below (less than usual);
   - `threshold` becomes the floor: an anomaly is only raised when the current value (above)
     or the usual value (below) is at least this much, so small numbers do not alert.
2. **The baseline is seasonal and robust.** For the current window W, the same window at the
   same time of day (daily) or of the week (weekly) in each of the last K periods gives K past
   values. The rule fires when the current value is more than *sensitivity* robust standard
   deviations from their median:
   - the deviation is 1.4826 × MAD (median absolute deviation);
   - it is at least 10 % of the median and at least 1, so a perfectly flat history does not
     make every change an anomaly.
   - Defaults: weekly, 4 periods, sensitivity 3, window 15 minutes.
   - Bounds: weekly 2..4 periods and daily 3..28 periods, inside the default 30-day flow
     retention; window 5 minutes to 6 hours.
3. **A subject needs history.** It needs a non-zero value in at least half of the past
   periods. A new client, or an appliance whose telemetry started last week, is not an
   anomaly by itself.
4. **No state in Central.** The baseline is computed from ClickHouse at each evaluation:
   - one query reads only the K+1 windows, not the whole span;
   - Go computes the median and MAD per subject.
5. **Messages say what is usual.** For example: "10.0.1.23 on lhr-fw-1: download 8.30 GB in
   15 minutes, usually 1.20 GB (median, same time, last 4 weeks)".

## Alternatives considered

- **EWMA with a seasonal profile kept in Central:**
  - it needs state per subject and season slot, updated every minute, and kept consistent
    across Central replicas and restarts;
  - a past anomaly pulls an EWMA, while it barely moves a median.
  - The median and MAD of the same slot is the robust form of the same idea, and it is
    computed from data ClickHouse already holds. An EWMA can come later for metrics that
    have no history yet.
- **Mean and standard deviation:** an outlier among four samples dominates both. Median and
  MAD are the standard robust replacement.
- **Machine-learned models (Prophet, isolation forest):** these are heavier, harder to
  explain to an operator, and Python is not allowed in product paths. Out of scope for the
  beta.

## Consequences

- A weekly rule is quiet until four weeks of data exist for a subject. Daily rules start
  sooner.
- Each evaluation of a per-client rule reads K+1 windows of flows. Rules are bounded like
  query rules (top 100 subjects), and ClickHouse prunes by time.
- Longer histories (more than 4 weeks) need rollup tables. Most metrics have them
  (client_traffic_1h), but query filters such as site and port do not. This is left for
  later.
