# ADR-0147: An HA node holds preempt until it has the peer's connections

- Status: accepted
- Date: 2026-12-26
- Deciders: Gencore (product owner, via the industry-practice rule), Claude (contractor)
- Relates to: ADR-0122 (HA pair), ADR-0141 (gfw v2 session sync), ADR-0146 (NAT session sync)

## Context

The primary node of an HA pair runs its VRRP groups at a higher priority, with preempt on by
default (ADR-0122 §1). When it comes back after a failover (a reboot, a power cut, an agent or
data-plane restart), it takes its groups back as soon as its virtual routers run.

The first HA lab run (2026-12-26, `tools/lab/ha-failover.sh`) measured this. Node A took its
groups back 2 s after its API answered. By then it had received no connections from node B:
its session sync status read `received 0 imported 0`. Every connection opened through B during
the outage then met a node that did not know it. For TCP that means a reset or a stall, and
for NAT'd traffic a new translation.

Two things caused this:

1. **Nothing holds the VRs back.** VPP's VRRP preempts at once when a backup of higher priority
   hears a lower-priority master.
2. **The active node did not resend at once.** A failed session step kept the "already sent"
   set, so when the peer came back it got only the connections opened since the last
   successful step. The rest came with the next full step, up to `SessionFull` (30 s) later.

How others handle it:

- **OpenBSD pfsync** raises the CARP demotion counter at boot and during a bulk update, and
  lowers it when the bulk update is in or after a timeout.
- **FortiGate** has the `override` setting (preempt), a configurable HA uptime difference,
  and session pickup with a delay.
- **PAN-OS** has a preemption hold time (1 minute by default) before a preferred peer takes
  over again.

The common practice is that a returning preferred node waits until it has the state, with an
upper bound.

## Decision

1. **The hold:**
   - It starts when the agent starts. During it, a node runs its virtual routers with preempt
     off.
   - Without preempt, a backup does not take a group from a running master, but it still
     becomes master when there is none (RFC 5798). A node that starts alone still comes up.
   - The hold ends when the node has imported a full session sync from the active peer, or
     after 60 s (`hasync.Options.PreemptHold`).
   - There is no hold without `active-passive` HA or without session sync.
   - With firewall engine v1 the active node's full step is an empty message, so the hold ends
     within about a second.
2. **A full step has an end.** The last message of a full session step carries `end: true`,
   and the standby ends its hold only on it, once every connection and NAT session is
   imported. A peer of an older version sends no end, so its partner holds for the full 60 s.
3. **A failed step makes the next one full.** A peer that was away gets every connection
   in its first step back, so the hold usually lasts about a second after its sync listener
   is up.
4. **A master is never restarted for preempt.**
   - VPP changes a VR's preempt flag only by restarting the VR: `vrrp_vr_update` stops and
     starts it too, so a master would hand its addresses away.
   - The diff leaves a master running when preempt is its only difference. A master does not
     use the flag. This covers an agent restart on the active node (the hold begins) and the
     end of the hold on a node that became master while holding.
   - A backup is re-created with preempt when the hold ends. That is harmless for a backup.
   - If a master later turns backup with the stale flag, the next drift check re-creates it.
5. **When the hold ends, the agent renders again** (`OnHoldEnd`). Before the sync node exists,
   the renderer holds for the first minute after the agent started, so the first render does
   not preempt either.
6. **Status:** `/api/v1/ha` shows `sessions.preempt_hold`, and the HA page shows "Waiting for
   the peer's connections" while it lasts.

## Consequences

- A returning primary takes its groups back about a second after its session sync has run,
  instead of at once. The lab measurement with patch 0013 (NAT sync) is still to come.
- **Preempt waits up to a minute** when the peer is up but the sync fails, for example with a
  wrong pair key. That is the timeout's purpose. The sync error is shown, as before.
- **A data-plane restart with the agent kept running** is not covered: the hold runs from the
  agent's start. The agent reconnects and renders the VRs with preempt on. This is left as it
  is, because a VPP restart also loses the local connections.
- Not configurable for now. PAN-OS exposes its hold time; we add a setting when a customer
  needs one.
