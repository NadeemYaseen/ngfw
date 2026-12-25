# ADR-0090: IPS flow bypass (elephant flows and trusted applications)

- Status: accepted
- Date: 2026-12-23
- Deciders: Claude (owner direction: settle open decisions by industry practice)
- Relates to: ADR-0004 (IDS/IPS integration), ADR-0035 (gsteer), ADR-0038 (per-rule
  inspection), ADR-0054 (alert-driven blocking); task IDS-04

## Context

Every packet of a flow that an IPS profile inspects goes to Suricata. Inline (Prevent), each
packet also waits in gsteer for Suricata's echo. Most of the bytes on an Internet link come from
a few large flows: video streaming, software updates, backups and cloud sync. Inspecting them in
full costs most of Suricata's capacity. Yet the detection they give is limited:

- Suricata reassembles only the first 1 MiB of each TCP direction (`stream.reassembly.depth`,
  its default, which we keep). After that, stream and app-layer rules no longer see the
  payload. Only packet rules still match.
- Encrypted traffic past the TLS handshake is opaque. Suricata stops inspecting it
  (`encryption-handling: bypass`, set already). We still pay to copy it to Suricata and, inline,
  to hold every packet until Suricata returns it.

Industry practice:

- **Suricata:** `stream.bypass` gives up on a flow once it passes the reassembly depth. With a
  capture method that supports it, the flow is also bypassed in the kernel or NIC.
- **Cisco Secure Firewall:** has elephant-flow detection with a bypass or throttle remedy. It is
  configurable and the remedy is off by default (vendor documentation, unverified for current
  releases).
- **Others:** Fortinet and Palo Alto let an administrator exempt trusted applications from
  inspection (app override or flow offload).

In every case the choice is the administrator's, and the default inspects everything.

gdpi already decides per flow whether gsteer inspects it (ADR-0038). It marks each packet with
the IPS mode of the flow's rule. So bypass belongs there, with no change to gsteer.

## Decision

1. **A bypass policy per IPS profile.** Add to `security.ips_profiles[]`:
   - `bypass_after_mb`: once a flow has carried this many MiB, both directions together, it is
     no longer sent to Suricata. Range 1–100000; 0 (the default) means never.
   - `bypass_apps`: nDPI application names, in the same form as app objects (`YouTube`,
     `TLS.YouTube`, `cat:Streaming`). Once gdpi identifies a flow as one of them, the flow is no
     longer sent to Suricata. Empty by default.

   Both are off by default: a profile inspects everything until the administrator chooses
   otherwise.
2. **gdpi enforces it.** It keeps the bypass policy by profile index, the same 0–63 index as
   ADR-0054. The new API message `gdpi_ips_bypass_set` (profile, bytes, apps) uses the app
   rule resolver of ADR-0034, so an unknown name fails the commit.

   On every packet of a flow in copy or inline mode, gdpi checks the bypass policy of the
   flow's profile:
   - when the byte count reaches the threshold, or classification finishes as a listed
     application, the flow is marked bypassed;
   - from then on its packets carry the "decided, not inspected" mark, which gsteer already
     passes as `not_selected`;
   - bypass is one-way: the flow stays bypassed until it ends.

   Packets already parked in gsteer complete normally. Suricata's state for the flow times out.
3. **Visible.** gdpi counts flows bypassed per reason, by size and by application, and shows
   them in `show gdpi`, the bypass dump, the agent's inspection status and the Threats page. `show gdpi flows verbose`
   shows a flow's bypass.
4. **Alert-driven blocking still applies.** An alert raised before the bypass can still block
   the flow (ADR-0054). Blocking is a separate mark, so a bypassed flow is still dropped.
5. **Suricata bypass events are not used.** In af-packet copy mode, Suricata's own bypass is
   local to Suricata: VPP keeps sending it the packets. The gdpi byte threshold does the same
   job in the data plane, where it saves the copy.

## Alternatives considered

- **Feed Suricata's bypass decisions back to VPP** (EVE `flow` events with `bypass`, or a
  callback). This would pick up Suricata's own reasons, such as the reassembly depth and
  encrypted payload, but the events arrive late and asynchronously. It also needs a new
  control channel from the agent to gdpi per flow. A later addition can do it if the size
  threshold proves too coarse.
- **Bypass by default after 1 MiB, matching Suricata's depth.** This is the largest saving.
  Rejected as a default because packet rules, and rules on later application messages in
  long-lived connections, would silently stop matching. Vendors keep the remedy opt-in.
- **Throttle elephant flows instead of bypassing.** Queues and limits do that already
  (ADR-0057, ADR-0066), so we did not add a second mechanism.
- **Bypass in gsteer.** gsteer has no flow table. gdpi has the flow, its bytes and its
  application.

## Consequences

- Inline inspection capacity rises by the share of traffic in bypassed flows. Operators choose
  what to give up for it. The guide states plainly that bypassed traffic is not inspected.
- The flow record gains no new field. The verbose flow view and the counters show bypass.
- API: gdpi 0.12.0 (`gdpi_ips_bypass_set`; `gdpi_ips_bypass_dump` returns each profile's
  policy with its counters); CLI `gdpi ips-bypass`.
- Follow-ups: feeding Suricata's bypass events back to VPP is not done (see Alternatives).
