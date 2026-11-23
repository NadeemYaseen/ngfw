# ADR-0023: Local override mode on the appliance

- Status: accepted
- Date: 2026-11-23
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

ADR-0018 delivers Central configuration by pull: every heartbeat reply names the desired
version, and the agent fetches and commits it. ADR-0022 delivers software updates the same way.
ADR-0018 §5 left room for an agent option that refuses Central changes. The agent threat model
(TB2) relies on it too: an operator on site must be able to stop a misbehaving or compromised
Central from changing the appliance.

Typical uses:

- an incident on site, where the local team needs the box to stay as it is;
- a change freeze;
- a branch whose local team owns the configuration for a while;
- a suspected compromise of Central.

## Decision

1. **The switch lives only on the appliance.** It is a state file in the agent's Central
   directory (`local-override.json`: enabled, since, by, reason). It is not part of the
   configuration document, so no Central push can turn it off. An admin sets it through the
   local API (`PUT /api/v1/system/central/override`, audited) or the appliance UI.
2. **While it is on, the agent applies nothing Central sends.** It does not fetch or commit
   configuration versions, and it does not start update offers.
3. **Refused changes are not reported as failures.** Configuration and update offers stay
   pending in Central. When the operator turns the override off, the next heartbeat applies the
   desired configuration and the open offers. That replaces any local changes made in the
   meantime, and the UI says so before switching off.
4. **The device channel keeps running.** Heartbeats, health, drift reporting, telemetry and
   certificate renewal all continue. A provisional Central commit already in place
   (commit-confirmed) is still confirmed: it is already running, and the operator can roll it
   back locally.
5. **Central is told.** Each heartbeat carries the override (since, by, reason). A heartbeat
   without it means the override is off, so the state cannot go stale. Central stores it per
   device and shows it in the fleet table and the device page. It warns before a deploy to an
   overridden device, but still stores that deploy as the desired version.

## Alternatives considered

- **A field in the appliance configuration document.** Rejected: Central owns that document
  for managed devices, so a push could switch the override off.
- **Reporting refused changes as failed or rejected.** Rejected: both are final in Central
  (`FailedVersion`, rejected offers). They would need a redeploy after the override ends, and
  Central would show errors for a deliberate local decision.
- **Refusing on the Central side.** Rejected: the purpose is local control that does not depend
  on Central behaving correctly.
- **Separate switches for configuration and software updates.** Deferred: one switch covers the
  "do not touch this box" cases. It can be split later without changing the protocol.

## Consequences

- An operator can freeze a managed appliance without unenrolling it. Central keeps visibility
  and the device stays reachable.
- A device left in override drifts from its template. Central shows the override and the drift
  together. An alert rule for long-running overrides belongs with CEN-07.
- Changes: `pkg/enroll` gains `Heartbeat.LocalOverride`; agent `internal/central` holds the
  state; migration 010 adds `devices.local_override`; the agent API gains
  `GET /api/v1/system/central` and `PUT /api/v1/system/central/override` (AGT-07).
