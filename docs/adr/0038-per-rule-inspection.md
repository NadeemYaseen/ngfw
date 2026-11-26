# ADR-0038: IPS profiles apply per rule: gdpi selects flows, gsteer follows its mark

- Status: accepted
- Date: 2026-11-26
- Deciders: Nadeem Yaseen (contractor), on the product owner's instruction to follow industry
  practice

## Context

Stage 1 inspected whole zones. A rule with an IPS profile made Suricata inspect all traffic of
the rule's zones (ADR-0033, ADR-0035), and the compiler warned about it.

Industry practice is per rule. Palo Alto Networks: "A Vulnerability Protection security profile
is active only when you attach it to a security policy rule" (PAN-OS documentation). Fortinet
and Cisco attach IPS policies to firewall or access-control rules in the same way.

Facts:

- gdpi already tracks every flow on the DPI interfaces, both directions on one thread (DPI-07).
  It runs before gsteer on both arcs.
- gdpi already looks flows up in ACLs through the ACL plugin's lookup contexts (ADR-0034).
- The interface ACLs are first-match in policy order, and the renderer knows which policy rule
  produced each entry (`ACLOrigins`, ADR-0030).

## Decision

1. **gdpi decides once per flow.** For each DPI interface and direction, the renderer sends the
   interface's firewall ACL and the IPS mode of each of its entries (`gdpi_ips_policy_set`):
   - 0: not inspected;
   - 1: copy, for an ids-mode profile;
   - 2: inline, for an ips-mode profile.

   At a flow's first packet, gdpi matches the initiator's 5-tuple against that ACL, where it
   first saw the flow, and stores the entry's mode in the flow. This is the rule the firewall
   matched, so first-match order is the firewall's own.
2. **gdpi marks, gsteer follows.**
   - Every packet of the flow, both directions, carries the mode in buffer flags
     (`VNET_BUFFER_F_AVAIL5..7`, shared between gdpi.h and gsteer.h).
   - Steered interfaces are in a per-flow mode: the mark decides, and "not inspected" passes
     at once (`not_selected`).
3. **No silent gaps.** A packet without a mark gets the interface's zone-level mode
   (`undecided`). That covers flows gdpi does not track (table full, not TCP/UDP/ICMP) and
   policies not yet programmed.
4. **Without gdpi, per zone.** Without the gdpi plugin, or with DPI off, inspection falls back
   to the zone level of ADR-0035. The compiler warns only then.
5. **A policy change applies to new flows.** Existing flows keep the mode they started with,
   until they expire.

## Alternatives considered

- **A flow table in gsteer.** It duplicates gdpi's table, its expiry and its owner-thread
  handoff.
- **An ACL lookup per packet in gsteer.** Replies do not match the initiator's rule, and the
  cost is paid on every packet instead of once per flow.
- **Separate ACLs per IPS rule (like the app segments of ADR-0034).** The interface ACL already
  has the entries in first-match order; one lookup gives the matched entry.

## Consequences

- Traffic of rules without a profile no longer goes through Suricata. Lab: the same web shell
  request is dropped under the inspected rule, and passes, uninspected, under a rule without a
  profile (TCP 8081).
- One extra ACL lookup per new flow on the DPI interfaces.
- `show gdpi ips-policy` lists the modes per interface. `show gsteer` counts `not_selected` and
  `undecided`.
