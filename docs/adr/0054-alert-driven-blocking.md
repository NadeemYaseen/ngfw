# ADR-0054: Alert-driven blocking for copy-mode inspection

- Status: accepted
- Date: 2026-12-04
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice

## Context

In copy mode (an `ids` profile, ADR-0035/0038), Suricata sees a copy of the traffic and can
only alert: the original packets have already been forwarded. The customer's packet flow
(step 8, `10-requirements-trace.md`) expects an alert's verdict to block the rest of the
session (IDS-12).

Products that run IDS out of the forwarding path do this the same way:

- Snort's and Suricata's "block offenders" on pfSense and OPNsense;
- Palo Alto's and FortiGate's quarantine of the attacker IP for a period.

The alert's flow, and optionally its source or destination address, is blocked for a while.
The block expires, operators keep an exception list, and every block is logged.

The pieces exist:

- **gdpi** tracks every flow on DPI interfaces. One owner thread holds each flow, and gdpi
  already drops the packets of flows that application control blocks (ADR-0034).
- **The IPS mode:** gdpi knows each flow's IPS mode from the firewall rule the flow matched
  (ADR-0038).
- **The agent** consumes Suricata's alerts (ADR-0036).

What is missing:

- a way to block one flow, or one address, from the agent;
- knowing which IPS profile a flow belongs to. Suricata only sees the capture interface, so
  the alert alone cannot be tied to the firewall rule and its profile.

## Decision

1. **gdpi remembers the flow's IPS profile.**
   - `gdpi_ips_policy_set_v2` gives each ACL entry a mode and a profile number: the profile's
     position in `security.ips_profiles`, at most 64 profiles. The `_v2` dump matches it.
   - gdpi stores the profile in the flow with the mode.
   - The v1 messages stay, with an unknown profile. An agent and plugin that do not match fail
     the binary API's CRC check at connect, instead of silently losing inspection.
2. **Blocking a flow:** `gdpi_flow_block` carries a 5-tuple (either direction) and a 64-bit mask
   of profiles.
   - The handler runs under the worker barrier (gdpi's handlers are not mp-safe). It finds the
     flow in its owner thread's table, and blocks it if its profile is in the mask.
   - From then on, every packet of the flow in both directions is dropped at gdpi, on every
     DPI interface. The counters say why: `alert`, distinct from `application`.
   - The reply says whether the flow was found, whether it is blocked, and its profile, so the
     agent knows which profile's address policy applies.
3. **Blocking an address:** `gdpi_addr_block` adds or removes an IPv4 address; `_dump` lists them.
   - A generation counter makes the check per packet a single comparison, until the list
     changes. Then each flow re-checks its two endpoints once.
   - Flows with a blocked endpoint, new or existing, are dropped. When the address is removed
     (expiry or an operator's unblock), the flows it blocked pass again: pings and other traffic
     that never goes idle would otherwise stay blocked. Flows an alert blocked stay blocked.
   - gdpi keeps no timers. The agent owns expiry and re-applies its list after a VPP restart, so
     the data plane never holds a block the agent does not know about.
4. **The policy is part of the IPS profile** (`ips_profiles[].block`):
   - `on_severity`: block when the alert's severity is this or higher, where 1 is the highest
     and 0 turns blocking off;
   - `categories`: optional; only alerts in these categories block;
   - `address`: `none`, `source`, `destination` or `both`, the address of the alerting packet to
     block. The default is `none` (the flow only), as `both` is on pfSense;
   - `address_minutes`: how long an address block lasts (default 60, at most 7 days).

   `security.block_exceptions` lists CIDRs that are never blocked: no flow with an endpoint in
   them, and no such address. The appliance's own addresses are always exceptions.
5. **The agent's blocker** (`agent/internal/alertblock`) handles alerts from the EVE consumer:
   - **Decision:** it finds the profiles whose policy matches the alert, then calls
     `gdpi_flow_block` with their mask. When the flow is blocked and its profile blocks
     addresses, it blocks them for the configured time.
   - **Deduplication:** one call per flow. Repeated alerts for a flow already blocked are
     counted but not sent.
   - **Rate limit:** 20 calls a second, bursts of 100, because each call stops the workers
     briefly. Alerts beyond that are counted and logged, never queued without bound.
   - **Persistence:** address blocks survive an agent restart (state file) and a VPP restart
     (reconciled every 30 s).
   - **Record:** every block and every manual unblock goes to the audit log and to a list in
     the API and UI (Threats › Blocked).
6. **Limits, stated in the guide:**
   - only traffic through DPI interfaces can be blocked;
   - only IPv4 and flows gdpi tracks (TCP, UDP, ICMP);
   - the first packets up to the alert have passed. That is the nature of copy mode; inline
     mode drops them.
   - The flow's packets are dropped rather than reset.

## Alternatives considered

- **Attribute the alert to a rule in the agent** (`MatchRule`): this needs the ingress
  interface, which the alert does not have. Re-deriving it from routes and NAT would be fragile.
- **An ACL deny entry per block:** every block would be a policy commit, which is slow, and
  would grow the ACLs. ACL entries do not expire, and blocking an address would cut flows to
  the appliance itself as well.
- **Timers in the data plane:** two owners of the same state. The agent must know and list the
  blocks anyway.
- **TCP resets to both ends:** this ends the sessions faster, but needs packet construction in
  gdpi. It is a follow-up if dropping proves too slow for clients that wait on a timeout.

## Consequences

- IDS-12. Plugin API change: `tools/gen-binapi.sh` bindings are regenerated, and the agent uses
  the `_v2` messages.
- A per-flow `blocked` reason: `show gdpi` counts flows blocked by alerts and by addresses
  separately from application control.
- New configuration (`block`, `block_exceptions`) in the schema, guide and UI.

## Addendum 2026-12-27: the cut time measured

`tools/lab/ids-cut-check.sh` (lab doc 2026-12-27) measured, in copy mode on the lab appliance,
the time from an attack response reaching the client to its connection's last data. Five trials:

- 0.06 s to 0.16 s (median 0.10 s), against the 1 s acceptance;
- a clean connection on the same rule ran to its end every time.
