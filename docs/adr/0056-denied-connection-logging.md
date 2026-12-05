# ADR-0056: Logging denied connections in stage 1 (gfw deny log)

- Status: accepted
- Date: 2026-12-05
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice

## Context

Packet-flow step 4 (`10-requirements-trace.md`) and FW-12 ask that denied connection attempts be
visible, with the rule that denied them. The policy model has had a `log` mode on every rule and
on the defaults since FW-01. Until now the compiler only warned that it has no effect.

Stage 1 enforces the policy with VPP's ACL plugin (ADR-0027). The plugin cannot log:

- A deny sends the packet to `error-drop` and counts it per ACL entry. Nothing records the
  5-tuple.
- flowprobe and gdpi run after the ACL on both feature arcs (measured on the dev VPP, 26.10).
  Denied packets therefore leave no flow record at all.

What other firewalls do:

- Logging is per rule, and on the implicit deny. Palo Alto, FortiGate and Check Point all offer
  it, with the implicit deny off by default because it is noisy.
- A denied attempt is one log line, not one line per packet. A TCP client retransmits its SYN,
  and that is still one attempt.
- Deny logging is rate-limited, so a flood or a scan cannot exhaust the logging path. FortiGate
  and Palo Alto both drop and count log records above a rate.

VPP has a feature arc on `error-drop`. Every dropped packet passes it before it is freed, still
carrying the error that dropped it (`b->error`). The ACL plugin also exports its matcher
(lookup contexts), which gdpi already uses (ADR-0034, ADR-0038).

## Decision

1. **A `gfw` plugin observes ACL drops on the `error-drop` arc.** gfw is the Gencore firewall
   plugin reserved by ADR-0003, and this is its first function. Its node:
   - keeps only packets whose error is "ACL deny" from one of the four ACL nodes
     (`acl-plugin-{in,out}-ip{4,6}-fa`). That error tells it the direction and the IP version.
   - finds the interface (receive for input, transmit for output) and re-matches the packet
     against that interface's ACL through its own lookup context. The result is the ACL entry
     that denied it.
   - records the packet if that entry is marked for logging.

   The packet is already being dropped and gfw only reads it, so logging cannot let anything
   through, and no VPP patch is needed. The node is enabled on every interface while deny
   logging is on, because the drop node picks the arc's features for a whole frame from one
   packet's interface.
2. **What is logged.**
   - Deny and reject rules whose `log` is not `none`. The modes start, end and both mean the
     same for a denied attempt.
   - The default inter-zone action and the zones' intra-zone deny, when `defaults.log` is not
     `none`. It is off by default, as in other products.

   The agent sends gfw, for each interface and direction, the ACL bound there and the indexes
   of its logged entries (`gfw_deny_log_interface_set`, read back by a dump, as ADR-0026
   reconciles everything else).
3. **Rate control in the data plane, on each worker.** Every limit has a counter, shown by
   `show gfw` and read by the agent.
   - *Deduplication:* the same 5-tuple, interface and direction is recorded once per 10 s, so
     SYN retries are one attempt.
   - *Record budget:* 1000 records per second for the appliance by default, split across the
     workers, with a burst of 2 s. Records above it are counted as rate-limited.
   - *Inspection budget:* 100 000 re-matches per second per worker. Under a spoofed flood the
     second ACL lookup cannot double the cost of dropping. Packets above the budget are counted,
     not inspected.
4. **Export over IPFIX**, the same way gdpi exports (ADR-0029, 06-ipfix-design §5):
   - observation domain 3, source port 4741;
   - an IPv4 and an IPv6 template carrying the 5-tuple, TCP flags, interface, direction (ingress
     for input, egress for output), time, bytes, `packetDeltaCount` 1, and `gencoreVerdict` 2;
   - two new Gencore IEs: 18 `gencoreAclIndex` and 19 `gencoreAclEntry`.
5. **The agent turns each record into a connection-log row** with verdict `deny`:
   - The rule comes from the entry's origin in the applied configuration (the ADR-0030 hit map):
     a policy rule id, or `default` or `intra:<zone>`.
   - Zones come from the interface and the user from the login table (ADR-0055).
   - The rows reach Sessions, and the Threats and Firewall views, through the existing flow path.
     Records whose ACL changed since they were sent may name the entry's new rule for up to a
     second after a commit. This is accepted.
6. **Without gfw** (a VPP built without it), the compiler warns that deny logging is
   unavailable, as it did before. Enforcement is unchanged.

## Alternatives considered

- **Patch the ACL plugin** with a "deny+log" action and a hook. It would need a carried patch on
  every VPP update. An unpatched plugin would also treat the new action value as a permit
  (`next = action ? feature_next : drop`), so a version mismatch would fail open. The drop arc
  needs no patch and cannot fail open.
- **Compile logged denies as permit and drop them in a Gencore node.** This fails open whenever
  that node is missing or disabled on an interface.
- **Per-entry ACL counters only** (already read for rule hits). They give counts but no
  addresses, which does not answer "who was blocked".
- **pcap drop trace.** It is a debugging tool: one global filter, files on disk, and no rule
  attribution.

## Consequences

- FW-12. A new plugin package, `gencore-vpp-plugin-gfw`, which install.sh and the upgrade path
  enable like gdpi. Two IPFIX IEs are added to 06-ipfix-design §4.
- Dropped packets of every kind pay one comparison per packet while deny logging is on. ACL
  drops pay one more lookup, up to the inspection budget.
- Reject stays a silent drop in stage 1 (ADR-0027 §6). It is logged as deny.
- gfw v2 (FW-08) logs at the session level and replaces the re-match, but keeps the export
  format and the agent path.
