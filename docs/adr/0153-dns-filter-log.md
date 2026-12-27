# ADR-0153: The DNS filter log, from Unbound's RPZ log lines

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore engineering (Claude)

## Context

The appliance's resolver blocks names with filtering feeds (ENG-04, RPZ) and web categories
(ADR-0094). Nothing records what it blocked. An administrator cannot answer "why can't this
laptop reach that site?" or "which clients look up malware domains?". Every DNS filter shows its
blocks: pfBlockerNG's DNSBL log, Pi-hole's query log, the DNS security logs of Palo Alto and
FortiGate.

ENG-04 also left dnstap open, as the way to log the resolver's queries. dnstap was tested on
Unbound 1.26.3:

- A client response carries the client, the question and the answer. An RPZ block is an
  NXDOMAIN with AA set and, with `rpz-signal-nxdomain-ra`, RA cleared.
- Nothing in the message says which feed or category blocked the name. Unbound has no RPZ field
  in dnstap, and its RPZ answers carry no SOA and no Extended DNS Error.
- Blocks with the `drop` action send no answer at all, so dnstap has nothing to log.

Unbound's `rpz-log` line has everything:
`rpz: applied [kids] *.bad.example. rpz-nxdomain 10.0.1.20@43459 x.bad.example. A IN`
(the list, the matching rule, the action, the client, the name and the type). It is written for
every action, `drop` included, at the default verbosity. The renderer already enables it for
every feed and category, and Unbound sends it to the journal.

## Decision

1. **Source: the `rpz-log` lines in the journal.** The agent follows Unbound's journal
   (`journalctl --follow --lines=0 --output=json --unit=unbound.service`) and parses each
   `rpz: applied` line:
   - when journalctl exits, it is restarted after a pause;
   - lines from before the agent started are not read again, so a restart of the agent can miss
     the blocks of those seconds.
2. **The log name says what blocked:** `feed:<name>` for a filtering feed, `category:<name>`
   for a web category, so a feed named like a category is not confused with it.
3. **Rows go to ClickHouse `dns_blocks`** (migration 019): time, client address, name, type, list
   kind and name, the matching rule and the action. They are kept like the other protocol events
   (retention data set "web", 30 days).
4. **Reading:** `GET /api/v1/analytics/dns/blocks` gives the window's blocks:
   - the most blocked names, the clients with the most blocks, and the blocks per list;
   - the latest blocks (optionally of one client, or matching a text).

   The DNS page shows the summary. The client page shows the client's latest blocks.
5. **dnstap is not used.** ENG-04's dnstap item is closed by this decision:
   - dnstap cannot attribute a block, and misses dropped queries;
   - gdpi already records DNS answers per client (ADR-0129).

   A full query log of the resolver would be a separate feature, with its own volume budget.

## Alternatives considered

- **dnstap, and match the blocked names against the lists in the agent:** rejected. The feeds'
  contents are downloaded by Unbound, not by the agent. Matching millions of names in a second
  place, and keeping it in step, would only reconstruct what the log line already says.
- **An Unbound Python module (as OPNsense and pfBlockerNG use):** rejected. It means Python in a
  product path, and a module inside the resolver's process.
- **A distinct action per feed (a CNAME to a marker name):** rejected. It changes what clients
  receive, and cannot apply to `drop`.
- **Unbound writing its log to a file the agent reads:** rejected. The journal already rotates,
  bounds and timestamps the lines, and the support bundle collects it.

## Consequences

- Administrators see what the resolver blocked, for whom and by which list.
- Volume is the blocks only (not every query): a few rows per client per minute even on a busy
  network.
- The agent depends on journalctl and on the log line's format. A parser test pins the format
  of Unbound 1.26, and lines that do not parse are counted, not stored.
- Queries that clients send to other resolvers (DoH, other DNS servers) are not covered. Rules
  and DNS interception (ADR-0094) handle those.
