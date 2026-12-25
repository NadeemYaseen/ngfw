# ADR-0134: Zone flood protection and per-source session limits on gfw v2

- Status: accepted
- Date: 2026-12-25
- Deciders: Gencore (product owner, via the industry-practice rule), Claude (contractor)

## Context

FW-06 v1 (ADR-0041) added anti-spoofing, bogon filtering and control-plane policing. SYN-flood
protection and per-source session limits were left open because they need a session layer.
Stage 1, the ACL plugin, has no rate meters and no per-source counts. gfw v2 (ADR-0130) now gives
every connection one SFDP session, judged on its first packet.

Industry practice for this:

- **PAN-OS zone protection profiles:** flood protection per ingress zone for SYN, UDP, ICMP,
  ICMPv6 and other IP. Each has *alarm*, *activate* and *maximum* rates in connections per
  second, with random early drop (RED) between activate and maximum. Separately, DoS
  protection policies cap the concurrent sessions per source.
- **FortiGate DoS policies:** `tcp_syn_flood`, `udp_flood` and `icmp_flood` thresholds, plus
  `ip_src_session`, the concurrent sessions per source.

## Decision

1. **Model.** `policy.zones[].protection.flood` has:
   - `syn`, `udp` and `icmp`, each `{alarm, activate, maximum}` in new connections per second
     arriving on the zone. Maximum is required; activate defaults to maximum, which means no
     RED; alarm is optional. ICMP covers ICMPv6.
   - `max_sessions_per_source`, at most 1,000,000.

2. **Behaviour.**
   - Above activate, a new connection is dropped with probability
     (rate − activate) / (maximum − activate). Above maximum, every new connection is dropped.
   - The rate is the offered rate, dropped connections included. It is measured over a sliding
     one-second window.
   - Alarm only raises the zone's alarm, which stays raised for 10 s and is shown in the API and
     the UI.

3. **Where each check runs.**
   - **SYNs** are metered in `gfw-input`, before SFDP looks the packet up. A flood therefore
     never creates sessions and cannot fill the table. A SYN means SYN set and ACK clear.
   - **UDP and ICMP** have no "new" flag, so they are metered when gfw first judges the session.
     A dropped one is put on the drop chain and expires at the embryonic timeout, as an
     enforced deny does.
   - **Per-source counting** happens at the same first judgement. Only admitted sessions are
     counted. A count is released in SFDP's deleted-sessions callback, which covers expiry,
     eviction and kill.
   - A rejudge after a policy change keeps the session's earlier protection outcome.

4. **Per-source counts.** Counts live in a count-min sketch: two rows of 65,536 counters
   (512 KB), keyed by source address and zone, updated atomically and shared by the workers.
   - It can only overcount, and only when both of a source's slots collide with busy sources.
     A false refusal is therefore possible but rare, and a limit is never exceeded.
   - An exact per-source table would cost memory that grows with the number of sources, and a
     table shared by all workers.

5. **Workers.** Each worker meters what RSS gives it, against its share of the thresholds:
   the threshold divided by the number of workers, rounded up. This is what an RSS-sharded
   firewall can do without a shared counter on the fast path. A skewed RSS spread makes
   protection stricter on the busy worker, never looser in total.

6. **Modes.** Protection is enforced in both v2 modes. It is configured explicitly, and stage 1
   has no equivalent to compare it with. A zone with flood protection makes the agent run v2
   even when `security.firewall_engine` is v1, in shadow mode for the policy. Without gfw v2 or
   SFDP in VPP, the existing "gfw v2 unavailable" warning applies and nothing is enforced.

7. **Interfaces.**
   - gfw.api 0.3.0 adds `gfw_v2_flood_set` and `gfw_v2_flood_dump`.
   - The agent reconciles both, and `GET /api/v1/firewall/v2` adds `flood`: per zone, rate,
     alarm and drops for each class, plus drops over the source limit.
   - In the UI, the zone dialog has the thresholds and Policy › Defaults shows the live state.

## Consequences

- **Measured on the dev VPP:** a 300-connection SYN burst into a zone limited to a maximum of
  40/s let 29 through; 11 were dropped at random and 260 over the maximum. A source limited to
  4 sessions got 3 of 8 connections, the fourth slot still held by a closing session.
  (`TestLiveFloodProtection`)
- Closing sessions count until SFDP removes them, which happens at the TCP closing timeout.
- UDP and ICMP floods still create sessions, though short-lived ones. A table-full flood is
  counted as `unjudged.table_full` and passed to stage 1 (ADR-0130 addendum).
- SYN cookies would need TCP proxying in the data plane. They are not done; RED is the
  industry-standard alternative.
- Other-IP floods and per-destination limits are left for later, if a customer needs them.
