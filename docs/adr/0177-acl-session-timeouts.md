# ADR-0177: The v1 firewall's sessions follow the policy's timeouts

- Status: accepted
- Date: 2026-12-28
- Deciders: Gencore (product owner), Nadeem Yaseen (contractor), Claude

## Context

`policy.defaults.session_timeouts` (ADR-0065) sets how long idle connections are kept. NAT
(nat44-ed, det44) and gfw v2 (ADR-0130) take them. The v1 firewall, which is the default
engine, keeps its connections as sessions of the VPP ACL plugin (ADR-0027). ADR-0065 left those
sessions on VPP's timeouts:

| Session | VPP's timeout |
| --- | --- |
| idle TCP | 24 hours |
| UDP | 600 seconds |
| TCP being opened or closed | 120 seconds |

The plugin can be set only from the CLI, which ADR-0026 rules out for the renderer: no
structured errors and no read-back. So:

- on an appliance without NAT, an idle connection stayed open in the firewall for a day,
  whatever the operator configured;
- with NAT, the firewall and NAT disagreed on when a connection ends.

FW-07's conformance suite could not test TCP idle expiry.

Industry practice: one set of connection timeouts governs the firewall's state table and NAT
alike (pf, FortiGate session TTL, PAN-OS application timeouts).

## Decision

1. **VPP patch 0020** adds two messages to the ACL plugin's binary API (version 2.1.0; existing
   messages unchanged, so it can go upstream):
   - `acl_plugin_session_timeouts_set`: UDP idle, TCP idle and TCP transient, in seconds; 0
     leaves one unchanged;
   - `acl_plugin_session_timeouts_get`.
2. **The renderer sets them from the policy** (`State.ACLTimeouts`) whenever a policy exists:
   - TCP idle = `tcp_established`;
   - TCP transient = `tcp_closing`;
   - UDP idle = the longer of `udp` and `icmp`, because the plugin has one idle timeout for
     every non-TCP session.

   They are reconciled like any object: read back with `get` and set again on drift. A VPP
   whose plugin lacks the messages (`NoACLTimeouts`) keeps VPP's timeouts, and the agent warns
   once.
3. **The timeouts are global**, as the plugin's are. They apply to existing sessions at their
   next check.

## Alternatives considered

- **The CLI through `cli_inband`.** Rejected by ADR-0026: CLI syntax is not a contract, and it
  gives no read-back.
- **startup.conf `startup-config` with the CLI command.** It applies only at VPP start, so a
  change would need a restart of the data plane. Rejected.
- **Wait for gfw v2 to replace v1.** v2 already takes the timeouts, but v1 remains the default
  engine until v2 is measured on hardware.

## Consequences

- An idle connection leaves the v1 firewall when the configured timeout passes. Without NAT,
  this is 2 h 4 min by default, instead of 24 h.
- The ACL plugin checks each timeout list every half timeout from the time a session was
  queued, and queues a session that was active since then again. A silent connection
  therefore loses its session between one and one and a half timeouts after its last packet:
  with the default 2 h 4 min, up to about 3 h 6 min.
- Verified on the dev VPP, with the ACL plugin built out of tree from v26.10 with patches 0011
  and 0020. `TestLiveConformanceTCPIdle` sets `tcp_established` to 60 s: a connection silent
  for 100 s (past 1.5 × 60 s) loses its session and one silent for 5 s does not. A first
  version of the test waited 75 s and failed in about one run in three, which is how the
  half-timeout check was found. The CI build carries the patch
  from the next dataplane run.
- Task FW-07. ADR-0065 gets an addendum.
