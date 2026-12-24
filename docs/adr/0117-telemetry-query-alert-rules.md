# ADR-0117: User-defined alert rules over telemetry (structured queries)

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: CEN-07 "user-defined query rules"; extends ADR-0021 (Central alerting)

## Context

Central's built-in rule kinds cover device health, configuration and IDS volume. Operators also
want conditions of their own. Examples: a client downloading more than 5 GB in an hour, a site
with no traffic for 30 minutes, blocked connections to gambling sites, BitTorrent on the guest
zone, IDS alerts against the server network. FortiAnalyzer event handlers, Panorama
log-forwarding filters and Sophos Central alert policies all offer these as **filters with a
threshold**, not as free query text.

## Decision

1. **A rule kind `telemetry_query`** whose parameters form a structured query:
   - **Metric** (one of seven): `bytes`, `bytes_up`, `bytes_down`, `connections` and `blocked`
     (from flow records), `clients` (distinct client addresses), `ids_alerts` (IDS events).
   - **Filters** (all optional, combined with AND):
     - application: the nDPI name, matching `YouTube` in `TLS.YouTube`;
     - application category;
     - zone: the client side of the flow, as in reports;
     - client address or network;
     - server port;
     - site: the TLS server name or a domain under it;
     - IDS severity (1 to 4, and worse) and IDS category, for `ids_alerts`.
   - **Window:** 1 to 1440 minutes, ending now.
   - **Condition:** `above` or `below` a threshold (bytes for byte metrics, a count otherwise).
   - **Per:**
     - `device` (each appliance in the rule's scope);
     - `client` (each appliance and client address; `above` only, top 100);
     - `fleet` (one sum over the scope).
2. **No SQL from users.** The engine builds the query from the fields above. Every value is a
   ClickHouse query parameter, and every identifier comes from a fixed table. The query is
   read-only (`readonly=2`), bounded in time (30 s) and in rows.
3. **Subjects and resolution** follow ADR-0021: a subject fires once when the condition starts
   to hold, and resolves when it stops. A rule whose query fails keeps its state.
   - **Subject ids:** a device id; `<device id>/<address>` for clients; `fleet`.
   - **`below` per device** includes active appliances with no records (value 0), so a silent
     site fires. Pending and disabled appliances are left out.
4. **Messages** name the subject, the metric with its filters, the value and the threshold.
   An example: "edge-a: download (app YouTube, zone guest) 6.2 GB above 5 GB in 60 minutes".
5. **UI:** the Alerts rule dialog shows a form for this kind (metric, filters, window,
   condition, per) instead of the JSON parameters.

## Alternatives considered

- **Raw SQL rules:** powerful, but an operator could read any table, including other groups'
  devices, and could load the store heavily. Read-only users and quotas would only narrow the
  harm. Rejected for operators; administrators can still query ClickHouse directly.
- **A query language of our own** (for example `bytes_down > 5GB where app = YouTube`): the
  same expressiveness as the fields with a parser to secure. The form and the JSON are enough.

## Consequences

- Queries read raw flows (kept 30 days) over windows up to a day. The flows table's sort key
  starts with `device_id, ts`, so each evaluation reads one window of the scoped devices.
- The rule count is not capped. Each rule costs one ClickHouse query a minute.
