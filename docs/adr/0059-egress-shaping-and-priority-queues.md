# ADR-0059: Shaping and priority queues on the WAN link (DP-12)

- Status: accepted
- Date: 2026-12-05
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice

## Context

The customer requires that priority traffic keep its share and its latency when the Internet
link is full (packet-flow step 7, second half; 10-requirements-trace rows 38 and 82). DP-08
(ADR-0057) polices: it drops above a rate. Policing does not control latency, and it does not
decide which traffic waits.

**Where the queue forms.** The bottleneck of an Internet link is the line, not the appliance
port. A 1 Gbit/s port feeds a 100 Mbit/s PPPoE line, so the queue builds in the ISP's modem or
access equipment, where the appliance cannot order it. Practice (SQM in OpenWrt, OPNsense's
FQ-CoDel shaper, pfSense limiters) is therefore:

1. Shape slightly below the line rate. OPNsense starts at 85% of the advertised rate. That
   moves the queue into the router.
2. Count the per-packet link overhead, or small packets overrun the line.
3. Keep that queue short with flow-fair queueing and AQM: FQ-CoDel, or CAKE with priority
   tins.

**What VPP 26.10 offers.**

- **No scheduler.** VPP's DPDK HQoS (`rte_sched`) integration was deprecated and moved to
  `extras/deprecated/dpdk-hqos`. The DPDK linked into `dpdk_plugin.so` keeps its symbols
  internal (checked on the 26.10 CI build), so another plugin cannot call `rte_sched`
  without linking a second DPDK.
- **Packets for one port come from every worker.** Priority between a voice packet on one
  worker and a bulk packet on another, and fairness between flows, need one scheduler that
  sees both.

## Decision

1. **Model.**
   - `network.shapers[]` lists the shaped interfaces. Each entry has:
     - `interface`;
     - `upload_kbps`, which shapes the interface's egress;
     - `download_kbps`, which shapes the interface's ingress (the download of a WAN link);
     - `overhead_bytes`.
   - The UI and guide recommend 85–95% of the line rate.
   - `overhead_bytes` is added to every packet when counting the rate. The default is 38 for
     Ethernet (preamble, gap, header, FCS) and 46 on a PPPoE interface (+8 for PPPoE and PPP).
   - Any routed interface can be shaped, including PPPoE sessions and VLANs.
   - A policy allow rule may set `priority` to `voice`, `video`, `best_effort` or `bulk`. It
     places its connections in that class without rewriting their DSCP.
2. **Classes: four tins, as CAKE's `diffserv4`** (tc-cake(8); the mapping is CAKE's).

   | Tin | DSCP when no rule priority applies | Priority share |
   | --- | --- | --- |
   | voice | CS7, CS6, EF, VA, CS5, CS4 | 25% |
   | video | AF4x, AF3x, CS3, AF2x, CS2 | 50% |
   | best_effort | CS0, AF1x, everything else | 100% |
   | bulk | CS1, LE | 6.25% |

   - A tin is served in priority order (voice first) while it is under its priority share.
   - Once tins exceed their shares, they share by deficit round robin, weighted by those
     shares. So voice cannot starve the rest, and bulk still progresses.
   - Inside a tin, flows (5-tuple hash, 1024 queues per tin) share by deficit round robin with
     a quantum of one MTU.
   - Each flow queue runs CoDel (RFC 8289: target 5 ms, interval 100 ms) at dequeue.
3. **The tin of a packet.**
   - The rule's `priority` decides when the rule has one. gdpi stores it per flow and puts it
     in the buffer's QoS metadata (`vnet_buffer2(b)->qos`, the field VPP's own QoS record and
     mark features use).
   - Otherwise the packet's DSCP decides. That includes DSCP set by a rule's `dscp` (DP-08),
     so a policy rule with applications or users can steer traffic either way.
   - Where gdpi does not see the flow (IPv6, the WAN's download direction before NAT), the
     DSCP decides.
4. **Enforcement: a new Gencore plugin `gshape`, with one owner thread per shaped direction.**
   - **Enqueue:**
     - an `ip4-output`/`ip6-output` feature (upload), last before `interface-output`;
     - an `ip4-unicast`/`ip6-unicast` feature (download), after the ACL and NAT out2in, before
       `ip4-lookup`;
     - each hands the packet to the direction's owner thread with VPP's frame-queue handoff.
       The owner queues it.
   - **Dequeue:** an input node in polling mode, on the owner thread only.
     - It refills the direction's token bucket at the configured rate.
     - It picks packets as in §2 and sends them to the next feature of the arc they came from.
       The arc position is saved in the buffer, as nat44-ed does.
   - **Owner threads:** spread over the workers (the main thread without workers), upload and
     download on different workers where possible.
   - **Queue limits:**
     - each direction holds at most 250 ms of its rate and at most 1/8 of the buffer pool;
     - when full, the packet is dropped from the longest flow queue (FQ-CoDel practice), not
       from the arriving flow;
     - drops are counted per tin and cause.
   - IPv4 and IPv6; non-IP traffic (ARP, ND) is not shaped.
5. **Visibility.** `GET /api/v1/network/shapers` reports, per shaper, direction and tin:
   - packets and bytes sent;
   - drops by CoDel and by overflow;
   - backlog;
   - the highest queue delay in the last interval.

   The Interfaces page shows them. The policy validator refuses `priority` on rules other than
   allow, and a shaper on an interface that does not exist.

## How this meets the requirement

- **Guaranteed share:** a priority class keeps its share under congestion through the tin
  shares, and keeps its latency through priority while under that share.
- **Maximum rates per user or application** stay with DP-08's policers (ADR-0057).
- **Classes by application or user** are policy rules with apps or users that set `priority`
  or `dscp`.
- **No full hierarchy.** A hierarchy of guaranteed rates per user, as an HTB tree in
  LibreQoS, is not part of this decision. Four tins plus per-user limits cover the customer's
  requirement. A tree can follow on the same scheduler if a customer needs one.

## Alternatives considered

- **DPDK `rte_sched` (VPP's former HQoS).** Deprecated upstream and not callable from a
  plugin in 26.10. It also needs a dedicated thread per port, as the owner design does, while
  being tied to DPDK ports. That would exclude PPPoE sessions and VLANs.
- **Per-worker shapers, the rate split by workers or shared through leases (as DP-08).**
  - A split rate gives one flow on one worker only its share.
  - Leases share the rate, but each worker would still queue and prioritise alone. A voice
    packet on one worker waits behind nothing, while a bulk backlog on another worker still
    fills the line, so neither priority nor fairness holds across workers.
- **Linux `tc` (CAKE, FQ-CoDel) on a tap.** This sends all WAN traffic through the kernel,
  out of the fast path, at a fraction of the rate and with a second copy of every packet.
- **Policing only, with DSCP marking (DP-08).** Already built. It drops above a rate, but it
  neither queues nor orders traffic, so latency under congestion is set by the modem.

## Consequences

- One core handles every packet of a shaped direction (handoff, queueing, scheduling). The
  shaped rate per direction is bounded by that core. That is enough for Internet lines up to
  a few Gbit/s (estimate, **unverified**; PERF measures it on LAB-01). Unshaped interfaces are
  not affected.
- Shaping adds the queue delay it is designed to keep short (CoDel target 5 ms) and a
  cross-core handoff.
- When the configured rate is above the real line rate, the queue still forms upstream. The
  guide explains how to measure and set the rate, and the API shows the delay.
- gdpi gains a per-flow tin. The agent gains a shaper compiler and reconciler, `network.shapers`
  and `rule.priority` in the schemas, and a new package `gencore-vpp-plugin-gshape`.
- In stage 2 (FW-08) the tin decision moves into the session engine. The scheduler stays.

## Addendum 2026-12-05: implementation

Built as decided, with these details settled in the code:

1. **Order of the shares (§2).** Best effort's share is 100%, so under "while under its share"
   it would always come before bulk, and bulk would starve.
   - Voice, video and bulk are served in that order while under their shares.
   - Best effort has no guaranteed share. It takes what the guaranteed classes leave, and its
     weight in the round robin.
   - Bulk's 6.25% is therefore a guaranteed minimum.
   - Over its share, a class competes with its weight. It gets the larger of its share and its
     weighted part of the rest, not their sum, since both draw on the same clock (measured:
     voice asking for 40% got 25% beside saturating TCP).
2. **The rule's priority (§3)** is a field of the gdpi QoS class (`gdpi_qos_class_set.priority`;
   gdpi API 0.6.0).
   - A rule with only a priority gets a class without limits or marking.
   - gdpi sets `VNET_BUFFER_F_QOS_DATA_VALID`, with `qos.source` 0xa5 and `qos.bits` the tin.
     gshape trusts only that source.
3. **Arc position (§4).** VPP 26.10 keeps feature configurations in one shared heap, and a
   buffer no longer carries its arc.
   - gshape resolves the next feature at enqueue, on the owner thread, against the feature
     node of the arc. That node follows from the direction and the IP version.
   - gshape stores the target node with the queued packet and sends with
     `vlib_put_frame_to_node`.
   - Handoff uses VPP's handoff queues (`vlib_handoff_alloc_queues`), one per direction,
     allocated with the first shaper when there are workers. The owner thread queues its own
     packets directly.
4. **Length counted.**
   - The IP packet plus `overhead_bytes`.
   - A GSO packet counts as its segments, each with headers and overhead.
   - Measured on the dev VPP (af_packet, GSO): within 0.5% of the configured rate.
5. **CoDel at low rates.** As CAKE does it:
   - target = max(5 ms, 1.5 MTU at the rate);
   - interval = max(100 ms + target − 5 ms, 2 × target).
6. **Queue limit.** The smaller of 250 ms of the rate (at least 64 MTU) and 1/8 of the buffer
   pool in packets.

**Verified on the dev VPP (`TestLiveShaping`), without workers and with 2 workers.** Shaped at
20 Mbit/s up and 10 Mbit/s down:

- TCP reached 20 087 and 10 048 kbit/s of IP packets.
- Beside 8 saturating TCP flows, a 4 Mbit/s UDP stream lost:
  - 0.0% as EF;
  - 43.8% unmarked;
  - 0.0% unmarked when placed in voice by a rule's priority.
- Voice waited at most 2.4 ms.
- With workers, upload and download ran on different workers, with no handoff drops.

Not done yet: the lab measurement on real NICs (the per-core rate bound in Consequences) and
ECN marking instead of dropping.

## Addendum 2026-12-28: ECN

The CoDel stage marks packets of ECN-capable transports instead of dropping them, as FQ-CoDel
and CAKE do by default (RFC 8290 §4.1, RFC 3168). The logic follows Linux's CoDel:

- IPv4 ECT(0) or ECT(1) becomes CE, with the header checksum updated incrementally. In IPv6
  the traffic class's two low bits are set.
- In the dropping state, a mark ends the round and the next signal follows the control law.
- Overflow drops (a full queue) are never replaced by marks.

The per-tin counter is `ecn_marks`: in the API (gshape 0.2.0), `GET /api/v1/network/shapers`,
`show gshape` and the UI. Marking is always on; there is no setting, as with CAKE's default.
TestLiveShaping checks it with ECN-capable TCP, with 0 and 2 workers: about 580 marks and no
CoDel drops; the rate stays within 5%.
