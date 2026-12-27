# ADR-0057: Bandwidth limits per rule, application and user, and DSCP marking (DP-08)

- Status: accepted
- Date: 2026-12-05
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice

## Context

The customer requires bandwidth limits per user and per application (10-requirements-trace,
packet-flow step 7). The policy model has had `rate_limit_kbps` and `dscp` on allow rules
since FW-01; the compiler accepts them with "has no effect yet". Egress shaping with priority
queues is a separate task (DP-12). This decision covers policing (drop above a rate) and
marking.

What a limit has to follow:

- **The rule a connection matched.** That includes rules with applications, which decide a
  flow only once gdpi has classified it (ADR-0034), and rules with users (ADR-0050).
- **Both directions of the connection, with a separate rate for each.** Operators think in
  download and upload, and an Internet link is asymmetric.
- **Scope.** A shared limit is one budget for everything the rule matches ("guest Wi-Fi 50
  Mbit/s in total"). A per-user or per-client limit gives every user, or every address, its own
  budget ("each guest 5 Mbit/s"). FortiGate (shared and per-IP shapers), Sophos (shared and
  individual) and pfSense limiters (masks) all offer both kinds.

What the data plane offers:

- **VPP's policer** (`policer` plugin) is a token bucket bound to an interface or a classifier
  session. It cannot be selected per connection, rule or application. In 26.10 it is also
  thread-affine: the first worker to use it owns it, and other workers hand their packets off
  to that worker. Its functions are inline in another plugin, so gdpi cannot call them across
  plugins without carrying their code.
- **gdpi** (ADR-0032, ADR-0034, ADR-0038) is the stage-1 per-flow engine:
  - every IPv4 flow has an owner worker, so both directions meet there;
  - the flow knows its policy rule from its first packet (the IPS decision) and again after
    classification (the app walk);
  - it already marks and drops packets per flow.

## Decision

1. **The model: bandwidth profiles.** A new policy object `bandwidth_profiles` has:
   - `name`;
   - `download_kbps` and `upload_kbps`, either of which may be 0 (unlimited). Upload is the
     direction from the side that opened the connection; download is the reverse;
   - `per`, which is one of:
     - `rule`: one budget shared by every connection the rule matches;
     - `user`: one budget per logged-in user (ADR-0050). Addresses without a login get one
       budget per address;
     - `client`: one budget per initiating IPv4 address.

   An allow rule refers to one profile with `bandwidth_profile`. The existing
   `rate_limit_kbps` field stays valid. It means a profile with that rate in both directions,
   `per: rule`; a rule may not set both. A limit on an application is a rule with `apps` and a
   profile, placed above the general rule.
2. **Marking.** An allow rule's `dscp` (0–63) rewrites the DSCP field of the IPv4 packets of
   its connections, in both directions. ECN bits are kept, and the checksum is updated
   incrementally.
3. **Enforcement point: gdpi, per flow.**
   - When gdpi creates a flow, it looks up the rule's QoS class: the profile and the DSCP of the
     matched ACL entry. It does this in the same lookup that decides the IPS mode.
   - When an app walk decides the flow (ADR-0034), the class becomes that of the deciding
     rule. An app segment carries its rule's class. A plain segment carries a class per entry.
   - Every later packet of the flow is policed in its direction and marked, in the first gdpi
     node that sees it (input or output, `GDPI_BUFFER_F_INSPECTED`).
   - Packets above the rate are dropped and counted per class. The packets that open the flow
     are policed too, so a SYN flood does not bypass a limit.
4. **The token bucket, shared by workers.**
   - Each budget is a single-rate, two-colour bucket of bytes in a shared pool.
   - A worker does not touch the shared bucket for every packet. It takes a lease of tokens
     (at most 1 ms of the rate, or what remains) under the bucket's spinlock and spends it
     locally. So one flow on one worker gets the whole rate, and contention is one lock per
     lease.
   - The burst is the larger of 100 ms of the rate and 16 full-size packets. That lets TCP
     reach the rate without a queue. The live acceptance test confirms it within 5%.
   - Per-user and per-client budgets are created on demand in a class-wide hash, (class, key)
     → bucket, and expire after 5 minutes without traffic. The pool is bounded at 64k budgets;
     past that, the flow is not limited, and this is counted.
   - The agent sends gdpi the address → user map from the login table. gdpi keeps it like the
     blocked addresses: it is changed under the barrier, and a generation counter makes flows
     re-read it.
5. **The agent compiles** profiles into classes:
   - one class per pair of profile and DSCP that rules use;
   - per interface and direction, a class per ACL entry (as for the IPS modes);
   - a class per app rule and per plain-segment entry.

   It programs them with new gdpi messages. A class carries its rates, its scope and its
   DSCP. Without gdpi, or with DPI off, limits and marking are commit warnings
   (`dataplane.not_enforced`) and are not silently claimed.
6. **Scope of stage 1.**
   - **IPv4 only, like gdpi.** IPv6 connections of a limited rule pass unlimited, with a
     compiler warning when the rule's zones have IPv6 addresses.
   - Flows gdpi does not track (its table is full) pass unlimited, and are counted.
   - Policing drops packets; queueing and priorities are DP-12.
7. **Visibility.** Per class: bytes and packets passed and dropped in each direction, and the
   number of active per-user or per-client budgets (`GET /api/v1/firewall/bandwidth`). They
   are shown with the rules in the UI.

## Alternatives considered

- **VPP policers selected by classifier tables.** A classifier session per rule cannot follow
  applications or per-flow rule decisions. Per-user budgets would need a classifier session per
  address, rebuilt on each login. The policer's worker handoff would also add a second
  ownership scheme next to gdpi's.
- **A per-worker split of the rate (rate / workers).** This needs no shared state, but one
  connection then gets only its worker's share. That fails the requirement for exactly the
  common case of one big download.
- **A spinlock or atomic operation per packet.** Correct, but all workers contend on the bucket
  of a busy shared limit at line rate. The lease keeps the cost per lease, not per packet.
- **Shaping (queueing) instead of policing.** Shaping is gentler on TCP but needs per-class
  queues and a scheduler on egress, which is DP-12. A policer with a 100 ms burst meets the
  limit requirement now.

## Consequences

- gdpi becomes the stage-1 home of per-flow QoS, next to app control and IPS steering. In
  stage 2 the class decision moves into the FW-08 service chain unchanged, with the bucket code
  as one service.
- Limits depend on DPI being on (gdpi). This is the default, and the compiler says when it is
  not.
- New gdpi API messages (classes, entry classes, segment classes, user map, counters) and a
  binding regeneration.
- Follow-ups: IPv6 in gdpi (all its features at once), DP-12 shaping and priority queues.

## Addendum 2026-12-26: an app rule's class only once the application is known (DPI-04)

The first live test of a QoS class on an app rule (`TestLiveQoSApp`: DSCP 46 on a custom
application by port, above a plain allow of the same zones) found two faults in how §3 was
compiled:

1. **Every undecided flow took the app rule's class.** An app rule's allow stays in the
   interface ACL as a pending permit (ADR-0034 §1), so every flow that might be the
   application matches it on its first packet, and gdpi gave the flow that entry's class.
   - A plain flow of the same zones was marked DSCP 46 until gdpi decided it was not the
     application.
   - With a rate limit, every other flow's first packets would be charged to the
     application's budget ("YouTube at 2 Mbit/s" slowing the opening of every connection).
2. **The app segment's class applied only through that pending entry.** gdpi applies QoS on an
   interface only through its point (the class map of the interface ACL), so the class of the
   deciding app segment was in VPP but never reached a flow on its own.

Decision:

- An app rule's pending entries in the interface ACLs carry no class. A flow gets its class
  when the app walk decides it: the app segment's for the application, the plain segment's
  for the rules after it.
- This is how App-ID firewalls apply QoS: after the application is identified. The first
  packets of a flow already pass before identification, and the commit's `app_pending`
  warning says so.
- An interface whose app segments carry classes keeps a point, with every entry classless if
  need be.

Tested: `TestLiveQoSApp` passes on the dev VPP (the application's segments are marked 46, the
other flow's 0). `TestLiveQoS`, `TestLiveQueues`, `TestLiveCustomApps` and
`TestLiveURLCategories` still pass. `TestQoSAppRule` fails without the change.

## Addendum 2026-12-27: one TCP connection at short round trips (lab probe)

`tools/lab/policer-rtt-probe.sh` measured one TCP connection through a 5 Mbit/s rule limit on
the lab appliance (lab doc 2026-12-27).

- **Rates:** about 50% of the limit at 0 ms of added delay, 52% to 71% at 1 ms, and 96% at 5 and
  20 ms. Download and upload are alike, and so are NAT on and NAT off. The limit was never
  exceeded.
- **Not the cause:** NAT's handoff, and the client's segmentation offload (its bursts).
- **At short round trips:** the sender recovers from the policer's drops with retransmission
  timeouts (56 in a 12 s upload) instead of fast retransmit, as at 20 ms.

This is policing's known weakness for TCP and not a defect of the bucket. Rule limits stay
policers, as decided. The shaper (ADR-0059) is the alternative where a short-round-trip
connection must reach its rate.

## Addendum 2026-12-27: limits per application on the lab

`tools/lab/app-limit-check.sh` (lab doc 2026-12-27) measured allow rules with an application
and a rate limit. Two runs, with 20 ms of delay on the server's side:

- a custom application by port (DPI-06) reached 96% to 98% of 8 Mbit/s each way;
- nDPI's YouTube, recognised from the HTTP Host, reached 97% of 4 Mbit/s;
- traffic of the same zones without the application ran unlimited (136 to 659 Mbit/s).
