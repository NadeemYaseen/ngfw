# ADR-0180: HA session sync at scale

- Status: accepted
- Date: 2026-12-29
- Deciders: Gencore (product owner), Nadeem Yaseen (contractor), Claude

## Context

ADR-0141 syncs running connections from the active node to the standby, and ADR-0146 adds their
NAT sessions:

- each second, the active node exports **every** connection and **every** NAT session from VPP
  and sends the ones it has not sent before;
- every 30 s it sends them all again, in one burst, so the standby's copies do not time out;
- the messages are JSON, sealed with the pair key.

ADR-0141 put the cost at "about 2 MB of JSON every 30 s" for 1 million connections (unverified).
AGT-11's open item was to measure it at scale. Measured on 2026-12-29:

- **Synthetic, on this host (i9-10900K):** a connection with its NAT session is 224 bytes
  sealed in JSON. Sealing costs 1.0 µs and opening 2.1 µs. At 1 million connections a full
  send is 224 MB, not 2 MB: the estimate was about 100 times too low.
- **Live, on the dev VPP** (`TestLiveSessionSyncScale`, 54,000 judged connections, 154,000 NAT
  sessions):
  - exporting connections costs 1.3 µs each and NAT sessions 0.55 µs each;
  - importing either costs 1.2 µs each.
  - The exports run on VPP's main thread, and the agent ran both every second. At 1 million
    connections that is about 1.9 s of work each second. The sync stops keeping up at about
    500,000 connections.
  - The entry tier commits to 4 million concurrent sessions (`04-performance-targets.md`).
- Each step also kept a Go map of every connection and NAT session sent: hundreds of
  megabytes at 4 million.

Practice elsewhere: pfsync (OpenBSD, pfSense, OPNsense) and conntrackd (Linux) send per-state
events, compact and binary, and keep bulk transfers for a peer that has just started.

## Decision

1. **New connections come from a data-plane filter.** `gfw_v2_session_dump` gains `since`, and
   lists only sessions judged at or after it (gfw.api 0.7.0). Each step asks for those judged
   since the last step, minus a 10 s lookback: a TCP connection is judged at its SYN and exported
   once established, within the embryonic timeout. The step skips those it already sent, kept
   by SFDP session id for the lookback. The query scans the table in C (about 16 ns an entry)
   and sends only what is new.
2. **The refresh is a paced pass.** A pass walks the whole table once every SessionFull (30 s),
   a slice each step, in index order, from the dump's paging.
   - Each slice is sized so the pass ends in time even if the table has grown by every new
     connection since the last pass.
   - A pass starts SessionFull after the last one began.
   - Its messages are `full`, and its last one is `end`. The standby's preempt hold (ADR-0147)
     ends with that `end`, as before.
3. **Starting over sends everything at once.** This covers the first step after the agent
   starts, after the node becomes active, and after a failed step (a peer that was away). The
   pass is not paced, so a standby that just came up has every connection before its hold ends.
4. **NAT sessions:** patch 0013's export has no filter or paging, and nat44-ed keeps no
   creation time.
   - The agent runs the full NAT export at most every SessionFull, and as often as each
     second, so that it takes at most 5 % of the time. This is measured from the last export.
   - Each export sends the sessions not sent before, or all of them every SessionFull.
   - Sessions are told apart by a 64-bit hash, not a map of whole sessions.
   - At 4 million NAT sessions the export takes about 2.2 s, once every 30 s. New NAT'd
     connections are then synced up to 30 s late. Below about 90,000 NAT sessions it runs each
     second.
5. **Packed messages.** Connections and NAT sessions travel in a compact binary form (`k`,
   version 1, `packed.go`): 62 bytes a connection with its NAT session, sealing 0.14 µs,
   opening 0.26 µs.
   - A receiver says in each ack that it reads packed messages.
   - A sender packs only after such an ack, and goes back to JSON after a failed step.
   - So in a rolling upgrade the new node reads JSON from the old one, and writes JSON to it.
   - The decoder checks every count against what is left of the message, and is fuzzed
     (`FuzzUnpack`).

## Alternatives considered

- **Keep the full export each second and only pack the messages.** Rejected: the export, not
  the link, is the limit (1.9 s each second at 1 million connections).
- **Events pushed from VPP on session create and delete,** as pfsync and conntrackd do.
  Rejected for now: it needs a ring the plugin fills and the agent drains, plus loss handling.
  The `since` filter gets the same new-connection cost with one field, and the paced pass
  covers deletions (the standby lets unrefreshed connections time out).
- **Send the deletions instead of refreshing.** Rejected: the standby's copies need their
  timers moved anyway (they end at the established timeout), and a refresh survives a lost
  message.
- **Compress the JSON.** Rejected: compression before encryption leaks the size of content an
  attacker can partly choose (CRIME, BREACH). Packing is smaller and cheaper without that risk.
- **Change patch 0013 now** (a creation stamp, `since` and paging for the NAT export). Deferred
  to DP-22: it needs the CI VPP build, and the pacing in decision 4 bounds the cost meanwhile.

## Consequences

- At 4 million connections each step costs about 65 ms of VPP main-thread scan for new
  connections, plus a slice of about 133,000 connections (about 170 ms). The NAT export adds
  about 2.2 s every 30 s. Before, it was about 7 s of work every second, so it never kept up.
- The sync link carries about 62 bytes a connection per 30 s (about 17 Mbit/s for 1 million
  connections), plus the new ones. Before, it was 224 bytes a connection in 30 s bursts.
- The agent keeps the ids of recent connections only, and a hash per NAT session. These are
  small enough for the 4 million target.
- A policy change re-judges connections on their next packet, and they come back as new
  connections. This is a burst of up to the whole table, once, spread over the connections'
  packets.
- The status's `known` is now the last pass's count plus the connections new since. The table
  holds at most that.
- Below about 90,000 NAT sessions nothing changes for the customer: everything still syncs
  each second.
- The figures are from this host and the dev VPP (af_packet, one thread). Still to run:
  - the lab's failover test (`tools/lab/ha-failover.sh`) with this sync, on the lab host;
  - a failover with a large table on hardware.
- Follow-up DP-22: patch 0013 gets a creation stamp, `since` and paging, and NAT sessions are
  then synced like connections.

## Addendum 2026-12-29: NAT sessions by page and creation time (DP-22)

Decision 4 is replaced where the data plane carries VPP patch 0021:

- **The export.** `nat44_ed_ha_session_v2_dump` lists at most `max` sessions from a worker and
  session index on. It can also list only those created at or after a unix time.
  - Each session carries its position and its creation time.
  - nat44-ed sets `ha_last_refreshed` only when it allocates a session, so that field is the
    creation time. The session struct does not change.
  - The existing dump is unchanged, and the agent's cursor is the worker in the high 32 bits,
    the index in the low.
- **The sync.** NAT sessions now go like connections:
  - each step, the sessions created since the last step minus the 10 s lookback, less those
    already sent;
  - a refresh pass of its own, paced over SessionFull, in pages of 1,000;
  - everything at once at the first step and after a failed export.
  - The sessions sent as new are remembered by their identity, with the state they were sent
    in. A TCP session that becomes established within the lookback is sent again without being
    counted twice.
- **Fallback.** A data plane without patch 0021 does not know the message. The agent then
  goes back to decision 4: the whole export, paced to 5 %. The bundle ships the agent and the
  data plane together, so this covers only development data planes.
- **Measured** on the dev VPP with the nat plugin built out of tree, on 154,022 NAT sessions:
  - the query for new sessions takes 1.8 ms (about 12 ns a session);
  - a page of 1,000 takes 0.9 ms;
  - the whole dump took 84 ms.
- **At 4 million NAT sessions**, by the same rates (unverified), each step costs about 50 ms
  for the new sessions plus a slice of about 133,000 (about 120 ms), instead of 2.2 s every
  30 s. New NAT'd connections are synced within a second at any table size.
