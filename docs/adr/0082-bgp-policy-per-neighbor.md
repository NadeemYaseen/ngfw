# ADR-0082: BGP routing policy as structured settings per neighbor, not route maps

- Status: accepted
- Date: 2026-12-23
- Deciders: Claude (owner direction: settle open decisions by industry practice)

## Context

UI-03 lists "route maps" as open. Today the BGP model (ADR-0048) has a fixed, safe policy:

- **Outbound:** every neighbor gets only the networks the appliance originates
  (`gc-announce4/6`), so learned routes are never passed on and two ISPs never transit through
  the appliance.
- **Inbound:** a neighbor sends all its routes, or only a default route (`accept: default`).

Edge deployments with two ISPs, or a site connected to a provider's MPLS network, need
more:

- **Prefix filtering:** accept only the provider's own prefixes (for example the head office's
  networks over MPLS, never a default route).
- **Primary and backup link, outbound traffic:** prefer the routes learned from one neighbor
  (local preference).
- **Primary and backup link, inbound traffic:** make the appliance's networks look worse through
  the backup ISP, with AS-path prepending or, towards a single neighbor AS, MED.

FRR offers this through prefix lists and route maps. A free-form route-map language in the
appliance document would be hard to validate, hard to show in a form, and easy to get wrong:
an empty or mistyped route map drops every route. The firewall products we compare with give
the edge cases above as fields of a neighbor or a simple filter list (from public
documentation; not checked in detail).

## Decision

1. **Settings per neighbor, rendered into FRR prefix lists and route maps by the agent.**
   `network.routing.bgp.neighbors[]` gains:
   - `accept: "prefixes"` with **`accept_prefixes`**, a list of `{prefix, max_length}`:
     - a route is accepted when it lies inside `prefix`, with a length from the prefix's own
       length up to `max_length` (FRR `le`; default: the prefix's own length, an exact match);
     - IPv4 and IPv6 entries go into separate FRR lists (`gc-in4-<n>`, `gc-in6-<n>`);
     - a family without entries accepts nothing from that neighbor.
   - **`local_preference`** (0–4294967295; unset: FRR's 100): set on every route accepted from
     the neighbor. The higher value wins, so the primary link gets, for example, 200.
   - **`prepend`** (0–10): the appliance's own AS number is added that many extra times to
     the routes announced to this neighbor.
   - **`med`** (0–4294967295): the multi-exit discriminator announced to this neighbor (lower
     is preferred by the neighbor AS).
2. **The outbound limit stays.** Announcements remain the originated networks only. There is no
   setting to pass learned routes on: a firewall at the edge is not a transit router, and a
   leak is the costliest BGP mistake.
3. **Rendering:**
   - The prefix lists stay as they are; prefix lists and route maps apply together in FRR.
   - Route maps are written only for neighbors that use the new fields: `gc-in-<n>` (local
     preference) and `gc-out-<n>` (prepend, MED).
   - A neighbor without the new fields renders exactly as before, so existing configurations
     and their golden output do not change.
4. **Validation** in the appliance document:
   - `accept_prefixes` is required with `accept: prefixes` and refused with the other modes;
   - each prefix is a CIDR;
   - `max_length` lies between the prefix length and 32 (IPv4) or 128 (IPv6);
   - `prepend` is at most 10.
5. **UI:** the BGP neighbor form gets the accept mode with a prefix list editor ("prefix" or
   "prefix up to /len" per line), local preference, prepend and MED, with a hint for the
   primary/backup case.

## Alternatives considered

- **Free-form route maps and prefix lists in the document** (names, sequence numbers, match
  and set clauses), as on a router. Rejected for now:
  - it is the full FRR language under another name;
  - it cannot be checked beyond syntax;
  - the edge cases above do not need it.
  It can be added later as an expert section, beside these fields, if a customer needs
  communities or conditional advertisement.
- **Passing learned routes on (transit).** Rejected (point 2).
- **Weight** (Cisco/FRR's local, per-router preference). Not added: local preference covers
  the case and is the standard attribute.

## Consequences

- Two ISPs with a primary and a backup link work in both directions, and a provider network
  can be limited to its own prefixes.
- Communities, conditional advertisement and route-map matching on AS paths are not available.
  They need the expert section described above.
- The FRR renderer's tests cover the new lines. vtysh is not installed on the development
  machine, so the dry-run parse happens on the appliance at commit (ADR-0048) and in the lab's
  dynamic-routing check.
