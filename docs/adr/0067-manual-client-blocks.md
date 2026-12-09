# ADR-0067: Blocking a client or user by hand

- Status: accepted
- Date: 2026-12-09
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice

## Context

The customer wants to cut a client off ("punishment"): enter a client's address or a user,
and its Internet access stops at once, whatever the policy allowed it before. Firewalls offer
this as a runtime ban list next to the policy, not as policy rules: FortiGate's quarantine and
banned IPs, Sophos's and Palo Alto's dynamic block lists, MikroTik's address lists with a
timeout (vendor documentation, unverified).

The appliance already has such a list in the data plane: gdpi's blocked addresses (ADR-0054),
fed by IDS alerts. gdpi drops every packet to or from a listed address on the DPI interfaces,
before policy, including packets of connections already open; the agent keeps the list,
persists it, expires entries and re-applies it after a VPP restart.

## Decision

- Manual blocks are entries in the same list, owned by the same agent component
  (`alertblock`), marked manual, with the operator, a reason, and an end time or none (until
  unblocked). An alert never shortens or replaces a manual block.
- **User blocks**: an operator can block a user name. Every address the user is logged in at
  (identity sources: RADIUS accounting today, PPPoE and captive portal later) is blocked, and
  the list follows logins at each reconcile (30 s).
- Not in the policy document: a block is instant (no candidate and commit), audited
  (`security.block_address`, `security.block_user` and their unblocks), and kept in the agent's
  state file across restarts. Blocking an address of the appliance itself is refused.
- API: `POST /security/blocks/block` (`addr` or `user`, `minutes`, `reason`),
  `POST /security/blocks/unblock` (`addr` or `user`); the list in `GET /security/blocks`.
- UI: Block and Unblock on the client page; the list with both kinds on Threats › Blocked.

## Consequences

- A blocked client loses all traffic through the data plane, not only the Internet: also
  other zones it reached through the appliance. Traffic within its own LAN segment (switched)
  never passes the appliance. gdpi runs on every data interface; with DPI turned off
  (security.dpi.disabled) blocks do nothing, as for alert blocks, and the UI says so.
- IPv4 only, like gdpi's list. Blocking by MAC follows with FW-13.
- A user's new address is blocked within 30 s of its login being reported.
