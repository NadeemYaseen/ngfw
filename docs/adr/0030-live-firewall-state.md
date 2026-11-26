# ADR-0030: Live firewall state from the stage-1 data plane (FW-05)

- Status: accepted
- Date: 2026-11-25
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

FW-05 asks for a live connection table, per-rule hit counters, and logging of denied traffic.
Stage 1 enforces the policy with VPP's ACL plugin (ADR-0027) and NAT with nat44-ed (ADR-0028).
On our VPP 26.10 build we measured what each one exposes:

- **ACL plugin sessions.** The binary API has no session dump. The CLI prints per-interface
  counts. `show acl-plugin sessions thread <t> index <i>` prints one session, but only as a raw
  hex key; it cannot enumerate the valid indexes, and the format is internal.
- **ACL per-rule counters.** `/acl/<n>/matches` combined counters (packets, bytes) exist in the
  stats segment, one per ACL entry. They stay at zero until `acl_stats_intf_counters_enable` is
  on, and they count only packets matched by a rule, not by an existing session.
- **nat44-ed sessions.** `nat44_user_dump` and `nat44_user_session_v3_dump` return every session
  with the inside, outside and external endpoints, packets, bytes and idle time.
  `nat44_del_session` deletes one.

## Decision

1. **Rule hits come from the ACL counters.**
   - The renderer turns the counters on at every VPP connect, because the setting does not
     survive a VPP restart.
   - The compiler records the origin of each ACL entry: the policy rule id, `preamble`,
     `intra:<zone>` or `default`. This is compile-only data, kept apart from the ACL entries.
   - The agent sums the counters per origin and enforcement point. It reports
     `packets = max(input, output)`: a connection passes both points, and a port forward only
     matches at the output point.
   - **Meaning:** for allow rules, the number of connections opened (each opening packet). For
     deny rules, the packets dropped. API: `GET /api/v1/firewall/rule-hits`.
2. **The live connection table is nat44-ed's sessions.**
   - Each connection is shown with its translation, packets, bytes and idle time. Port forwards
     are marked `static`. API: `GET /api/v1/firewall/connections`.
   - `POST /api/v1/firewall/connections/close` deletes one NAT session, which is audited and needs
     commit permission. The next packet of a masqueraded connection gets a new mapping that the
     remote end answers with a reset, so the connection ends. Measured: the server stopped
     receiving.
3. **Connections not translated by NAT are not listed live in stage 1.** The ACL plugin tracks
   them but does not expose them, and parsing an internal hex dump is not a product interface.
   The response says so (`note`), and those connections remain visible as correlated sessions
   (analytics). gfw v2 on SFDP (FW-08) has one session table for all traffic and replaces this.
4. **Denied traffic is counted, not logged per connection.** Deny-rule and default-action hits
   give counts. Per-connection deny records need a logging point that the ACL plugin does not
   have, and they also come with FW-08.

## Alternatives considered

- **Parsing `show acl-plugin sessions` output.** It cannot enumerate sessions, the key is
  internal, and it would break on VPP upgrades without any compile-time signal.
- **A small VPP plugin to dump ACL sessions.** This is possible, but it means C code against
  acl-plugin internals that FW-08 replaces anyway.
- **Building "live" connections from flow records.** These are delayed by the flowprobe timers
  and cannot be closed. They are what the analytics sessions already show.

## Consequences

- Hit counters restart from zero with VPP, and the API response says so. History over time would
  need sampling into ClickHouse (a follow-up).
- The UI policy table can show hits per rule (UI-04), and a connections page can list and close
  NAT'd connections. Both are follow-ups.

## Addendum 2026-11-26: preamble counts include masqueraded return traffic

Measured on the KVM lab, where the agent programs VPP 26.10 on DPDK virtio ports. After an iperf3
run, *Appliance and infrastructure traffic* (`preamble`) showed 8 M hits, and *LAN to WAN* showed 6.

- **Why.** Return packets of a masqueraded connection arrive addressed to the WAN address. The
  WAN input ACL runs before nat44-ed translates them back, so they match the preamble's "to own
  addresses" entry (ADR-0027 §4) instead of an existing session.
- **Effect.** Security is unchanged: the LAN output ACL still enforces the policy after
  translation. Allow-rule hits still mean connections opened. Only the preamble count is
  inflated: it is roughly "packets to or from the appliance's addresses, including NAT return
  traffic".
- **UI and API.** The preamble is not shown as a rule in the policy table; it appears in the API
  with id `preamble`.
- **Fix.** gfw v2 (FW-08) runs one session table before NAT and removes the effect.
