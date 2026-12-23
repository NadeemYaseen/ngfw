# ADR-0093: ISP subscriber management: quotas, accounting and the notice page

- Status: accepted
- Date: 2026-12-24
- Deciders: Claude (owner direction: settle open decisions by industry practice)
- Relates to: ADR-0044 (notifications), ADR-0057/0066 (gdpi queues), ADR-0091 (network user
  directory), ADR-0092 (PPPoE server); tasks DP-21, DP-17, AGT-12, AGT-13

## Context

The customer runs the appliance as a small ISP's access server (customer list 2026-12-09). On top
of the PPPoE server (DP-17) they need these things:

- volume and time quotas per day and per month, with an action when a quota is reached (block,
  or a slower profile);
- an accounting record of every session (start, interim, stop, bytes, time), kept on the
  appliance and exportable;
- optionally, accounting sent to an external RADIUS server;
- a notice to the subscriber when they are expired or over quota, shown in the browser, and a
  notice to the operator.

The acceptance is that a user over quota moves to the slow profile within 60 s, and that an
expired user cannot get online and sees the notice.

Access servers handle this in a common way:

- Quotas and their actions belong to the service plan (MikroTik User Manager "limitations" on
  profiles, RADIUS servers' plans).
- Usage is counted from the session's byte counters.
- An expired or exhausted subscriber is admitted into a walled garden whose DNS and HTTP lead to
  a notice page, rather than refused. A refused PPPoE login shows nothing in a browser; it only
  makes the CPE redial.
- Operating systems open such a page by themselves: their captive-portal probes use plain HTTP
  and the DNS server they were given.

## Decision

1. **Quotas on profiles.**
   - `network.pppoe_server.profiles[].quota` has `daily_mb`, `monthly_mb`, `daily_minutes` and
     `monthly_minutes`; each is optional, and 0 or absent means no limit.
   - Volume counts both directions. Time counts online minutes.
   - Days and months follow the appliance's time zone (`system.timezone`).
   - `over_quota_profile` names the profile a user moves to when any quota is reached. Its
     limits apply from then on, and its own quota is not counted. Empty means the session is
     blocked, as in item 4.
   - Quotas reset at the start of the day or month: a moved user goes back to their profile,
     and a blocked user can get online again, with no redial needed.
2. **Usage from VPP's counters.**
   - Every 10 s the agent reads the counters of each session interface (`<server>:<id>`) from
     the stats segment and adds the change since the last read to the user's day and month.
   - Counters that run backwards (VPP restarted) count from zero.
   - Usage is kept in `<data dir>/pppoe-server/usage.json`, written every minute and when a
     session ends. At most the last minute of usage is lost in a power cut, in the user's
     favour.
3. **Moving a user to the slower profile is done live.**
   - The user's effective profile changes, and their session's /32 joins that profile's queue.
     The queue table's dynamic user entries already override pool entries (ADR-0066 §1).
   - The address, the session and the open connections stay.
   - The change takes at most 10 s (the check) plus a reconcile.
4. **Notice mode (walled garden), when `notice_address` is set.**
   - Users who are expired, or over quota without a slower profile, are admitted in notice
     mode. Disabled or deleted users stay refused, which is the operator's intent.
   - In notice mode the session gets a pool address and, as DNS, the notice address: a second
     /32 on the anchor.
   - Its interface is bound to a notice ACL pair instead of the anchor's. It permits DNS
     (UDP and TCP 53), HTTP (TCP 80) and ICMP to the notice address and denies everything
     else, so no NAT, rule or route is involved.
   - The agent serves the notice address in the data-plane namespace, reached through the
     anchor's TUN pair like the server address:
     - DNS answers every A query with the notice address, and other types empty (TTL 10 s);
     - HTTP answers every request with a page that names the reason (account expired, or
       daily or monthly quota used up, with the time it resets) and the operator's message
       (`notice_message`).
   - HTTPS is not intercepted. The OS captive-portal probe (plain HTTP) opens the page.
   - A session that becomes blocked while online is ended. Its redial lands in notice mode.
   - A notice session ends at the next check after its reason is gone (a new day or month, the
     expiry moved, the user moved to another profile), so the CPE redials into normal service.
   - Without `notice_address`, expired users are refused as before (ADR-0092), and an
     over-quota user without a slower profile is ended and refused until the reset.
5. **Accounting records on the appliance.**
   - Each session writes a start record, interim records every `interim_minutes` (default 5),
     and a stop record. Records carry the user, MAC, address, profile, session ID, start,
     duration, bytes in and out, and the stop cause (user request, lost carrier (LCP echo),
     admin disconnect, revoked, quota, server stop).
   - Records are JSON lines in `<data dir>/pppoe-server/accounting/YYYY-MM.jsonl`, kept 13
     months.
   - `GET /api/v1/network/pppoe-server/accounting?from=&to=&user=` returns them, as JSON or as
     CSV (`format=csv`).
   - The per-user day and month usage, with its limits, is in
     `GET /api/v1/network/pppoe-server/usage`.
6. **External RADIUS accounting (optional).**
   - `accounting_servers[]` holds an address, a port (default 1813) and a secret reference.
   - The agent sends RFC 2866 Accounting-Request Start, Interim-Update and Stop to each server,
     with Acct-Session-Id, User-Name, Framed-IP-Address, Calling-Station-Id,
     Acct-Input/Output-Octets and -Gigawords, Acct-Session-Time and Acct-Terminate-Cause.
   - Requests are retried 3 times, 3 s apart, and then dropped with a log line; the local
     records stay complete.
   - The agent sends from the host namespace (the servers sit on the management or a data
     network). The management VRF is out of scope.
7. **Operator notifications.**
   - A new notification event, `subscribers`, mails when a user reaches a quota (moved, or
     blocked) and when a user enters notice mode. Mails are batched like the other events
     (ADR-0044).
   - The events also go to the event bus.
8. **Time quota and expiry in the login answer.** Access-Accept carries Session-Timeout: the
   smaller of the time to expiry and the time quota left, when that ends the session (no slower
   profile). The agent's 10 s check remains the authority.

## Alternatives considered

- **Quotas per user.** This is flexible but duplicates the plan on each user. Plans are how ISPs
  sell service. A per-user override can be added later without changing this model.
- **Refuse expired users (no walled garden).** It is simple, but the subscriber sees no
  explanation and the CPE redials forever. It fails the acceptance.
- **DNAT all HTTP of notice sessions to the appliance.** It catches typed IP addresses too,
  but needs per-session NAT rules ahead of the zone firewall. The DNS approach is what captive
  portals use, and the OS probes rely on DNS anyway.
- **Accounting in ClickHouse.** ClickHouse is optional (it is off below 16 GB), and records must
  exist on every appliance. JSON lines are small (about 300 bytes per record). ClickHouse can
  import them later.
- **Counting bytes in pppd.** VPP carries the data, so pppd's counters stay near zero.

## Consequences

- The agent gains a small DNS responder and an HTTP notice server, bound only to the notice
  address in the data-plane namespace.
- The renderer gains a second address on the anchor, a notice ACL pair, and an effective
  profile per session for the queue table.
- E-mail and SMS to subscribers are not built. Users have no contact fields yet; the notice page
  covers the acceptance. Add them when the customer names a gateway.
- Usage survives agent restarts. A session that was online during an agent restart is counted
  from the first read after the restart, so at most 10 s of traffic is lost.

## Addendum 2026-12-23: as built

- **Counting.** Usage is counted on every refresh of the server's state, every 2 s, not every
  10 s: the stats segment is shared memory, and one read per refresh costs little. The
  standing (profile in force, notice reason) is decided at the same refresh, so a move to the
  slower profile takes about 2 s plus a reconcile (live test: under 3 s). The first read after
  an agent start takes the counters as they are, so traffic during the restart is not counted
  (at most one refresh interval).
- **Stop causes.** pppd ending on its own cannot be told apart from the outside: a PADT, an
  LCP terminate and an LCP echo timeout are all recorded as `user-request` (RFC 2866 cause 1).
  The agent's own ends are `admin-reset`, `revoked`, `quota`, `expired`, `notice-change` (the
  session must redial into or out of notice mode), `duplicate` (the user dialled in again) and
  `server-stop`.
- **Notice mode is decided at login and checked at each refresh.** The login records the mode
  it gave; a session whose mode no longer matches the user's standing is ended so that it
  redials. Notice sessions carry no zone, DPI or queue of the anchor, only the notice ACL pair;
  their traffic is not counted against quotas.
- **Records** are JSON lines with the user, MAC, address, profile, notice reason, session ID
  (`%04X%08X` of the PPPoE session ID and start time), start, seconds, bytes in and out, and the
  cause. The API's CSV has the same columns. External accounting carries `NAS-Identifier` (the
  hostname) and `Acct-Delay-Time` when a request waited.
- **Reach.** The notice page's DNS (53) and HTTP (80) are declared exposures on the anchor's
  interface, so the namespace filter (ADR-0068) admits them. Unbound never binds the notice
  address; the agent's responder owns port 53 there.
- **Events.** Subscriber events go to the mail notifier (`subscribers`) and to the event bus as
  type `subscribers`.
- **Found with this work (fixed separately, DP-17):** the pppoe plugin parks a deleted
  session's interface for the next session without VPP's delete-time cleanup. A server
  session's unnumbered link to the anchor survived and later pointed at whatever interface took
  the anchor's index; a later address add then looped in `ip_interface_address_add` and hung
  VPP. The renderer now undoes unnumbered before an interface goes.
