# ADR-0055: User identity in flows, sessions and reports

- Status: accepted
- Date: 2026-12-05
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice

## Context

The customer's packet flow (step 9, `10-requirements-trace.md`) expects flow records to carry
the user, and reports per user (TEL-13). The appliance already learns who is logged in at which
address from RADIUS accounting (ADR-0050), and uses it for user-based rules. The ClickHouse
schema has had `client_user` columns in `flows` and `sessions` since v1, but nothing fills them
from the logins:

- VPP's flow export knows addresses, not users.
- Sessions take the user from `client_identity`, which only DHCP leases feed (no user), and
  which keeps one row per address: the latest row wins, so it cannot hold a user next to a
  DHCP lease, nor say who had the address *when* the flow ran.

Products map users to traffic the same way: Palo Alto User-ID, FortiGate FSSO and Check Point
Identity Awareness keep an IP-to-user table fed by RADIUS accounting, directory and captive
portal sources, and stamp the user on the session and its logs when the traffic is seen. Reports
group by that stamped user, so a later login on the same address does not rewrite history.

## Decision

1. **The collector stamps the user** on every flow row as it is collected: the user logged in
   at the *client* address (the source of `fwd` records, the destination of `rev` records) at
   the time the flow started. The agent's identity lookup answers it; today its only source is
   the RADIUS login table, and later sources (captive portal, directory) plug into the same
   lookup. Rows reach Central already stamped.
2. **Logins are remembered after they end**, for 15 minutes: a flow record arrives up to a
   minute after its packets, and a flow that started before a logout belongs to that user.
   The lookup takes the flow's start time, so an address passed to another user is not
   mistaken either.
3. **Sessions take the user from their flows** first, then from the previous session row, and
   only then from `client_identity`.
4. **Per-user aggregates** (migration 005): `user_stats_1m` (minute, device, user, client
   address, application: bytes, packets, flows), filled by a materialised view from `flows`
   rows with a user. Reports read it instead of scanning flows.
5. **API and UI:**
   - `GET /api/v1/analytics/users`: users in a window with traffic, connections, addresses,
     top application and last seen;
   - a `user` filter on sessions and clients; the clients list shows the user seen in the
     window's traffic, before the identity table's;
   - a Users view in the UI, with a link from each user to their sessions.

## Alternatives considered

- **Join users at query time** from a login history table: every report would join on address
  and time range, which ClickHouse does poorly, and Central would need the login history too.
- **Write logins into `client_identity`:** it keeps one row per address, so DHCP and RADIUS
  rows would overwrite each other, and it has no history.
- **Carry the user in VPP's IPFIX export** (gdpi information element 13 exists): the data plane
  would need the login table, for no gain over stamping at collection.

## Consequences

- TEL-13. ClickHouse migration 005; the collector and the session merge change.
- The user is the one known when the flow was collected: traffic before a login, or from a
  user whose login was never reported, has none.
- Groups are not stamped; user-based rules still match groups at the data plane (ADR-0050).
