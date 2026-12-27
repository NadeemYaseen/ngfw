# ADR-0169: End a device's connections when its network access ends

- Status: accepted
- Date: 2026-12-27
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

Network access control (ADR-0112) restricts a device of a controlled zone to the appliance until
it is approved or its user signs in. The firewall applies this as ACL entries. When an approval
is revoked, a sign-in ends, a session expires or a user is no longer admitted, the agent
recompiles at once. New connections are then restricted.

Established connections were not. VPP's ACL plugin keeps a reflexive session for each allowed
connection and does not re-check it when an ACL changes. On the lab (2026-12-24, §2) an iperf3
stream kept 50 Mbit/s for 11 s after a revocation, and a ping kept working. An administrator who
revokes a device expects it to lose access. NAC products end or re-check its sessions: a change
of authorization moves the device and its traffic stops (RFC 5176 change of authorization is
the RADIUS form of this).

We measured VPP's own answer, the ACL plugin's `reclassify sessions` option, on the lab appliance
(2026-12-27). With it, the ACL plugin deletes a session made under an older policy at its next
packet and checks that packet again. An allowed iperf3 stream stopped for good at an unrelated
commit, so the option is not usable.

The ACL plugin can clear sessions only for a whole interface, which would cut every device of
the zone.

## Decision

1. **gdpi ends the flows.** A new message, `gdpi_addr_cut` (gdpi API 0.15.0), adds or removes
   a cut: the device's address, and with an addition a list of addresses to keep.
   - From its next packet, every gdpi flow that began by the cut with the address at one end
     is dropped (`GDPI_BLOCK_CUT`), unless the flow's other end is a kept address.
   - Flows that begin later are not affected: the firewall decides them, restricted to the
     appliance.
   - A cut lasts until it is removed. Removing it lets the flows it blocked pass again.
     Removing the zero address removes every cut. At most 4,096 cuts are kept; beyond that
     the oldest goes.
   - The check runs once per flow and change, through the generation counter that address
     blocks already use (ADR-0054). Cut flows are checked again at each change, as
     address-blocked ones are.
   - `show gdpi` counts the cut flows and the cuts.
2. **The kept addresses are the appliance's own**, on all data-plane interfaces. A restricted
   device may still reach the appliance (DHCP, DNS, the sign-in page). Its flows to the
   appliance therefore continue; otherwise a DNS flow from a fixed port would stay blocked
   while the device keeps using it.
3. **The renderer decides when.** The compiled state carries the access state (on, and the
   allowed sources). Once a reconcile converges, by when the firewall already restricts the
   device, the renderer acts:
   - **Cut:** each single address that the last applied state allowed and the new one does
     not, if access control stays on. One place covers revoke, sign-out, expiry and users no
     longer admitted.
   - **Uncut:** each single address allowed now and not before. Without this, a device
     approved again would keep a flow that outlived its cut blocked; a ping, which gdpi tracks
     as one flow, is such a flow.
   - **Uncut everything:** when access control is turned off.
   - **First reconcile after the agent starts:** the agent does not know what was allowed
     before, so it uncuts every allowed address, or everything if access control is off. It
     keeps no cut state, and what it sends is right whatever gdpi holds.
4. **Without gdpi there is no cut.** With `security.dpi.disabled`, or a gdpi plugin older
   than this API, the agent warns once, and established connections continue until they end.

## Alternatives considered

- **The ACL plugin's `reclassify sessions`.** It matches how firewalls re-check sessions
  after a commit (PAN-OS re-matches sessions; FortiOS re-checks those a policy change
  affects). In VPP 26.10 it stopped an allowed stream at an unrelated commit (the lab
  measurement above: after the stale session was deleted, no further packet of the flow
  reached the ACL nodes). Rejected until that is understood and fixed upstream. It would also
  change every commit's behaviour, not only access control's.
- **Clearing the ACL sessions of the zone's interfaces** (`acl_clear_sessions`). Rejected:
  every device of the zone would lose its connections for one device's revocation.
- **A temporary address block (ADR-0054).** Rejected: it would also block the device's
  traffic with the appliance, and once it expired the old connection would resume through its
  ACL session.
- **A VPP patch for per-address ACL session deletion.** Rejected for now: it carries a patch
  for something our own plugin can do on traffic it already tracks.

## Consequences

- A revoked device loses its established connections within about a second. On the lab
  (`tools/lab/access-cut-check.sh`):
  - a stream's last data came before the revocation request returned;
  - a ping to the appliance went on with 0% loss;
  - a ping to the server stopped while the device was revoked and answered again on the same
    flow once it was approved;
  - a stream through an unrelated commit continued.
  The live test `TestLiveConformanceAccessControl` holds a connection across a revocation and
  approves the device again.
- The first design forgot a cut after twice the idle timeout, with no removal. The live suite
  showed the flaw: a ping from a device approved again stayed blocked, because its ICMP flow
  outlived the cut. A blocked flow that keeps sending never goes idle, so it would also have
  passed again once its cut was forgotten. Hence the explicit removal.
- Turning access control on for a zone does not end the connections its devices already have.
  They end when they close or go idle. This is a follow-up, if needed: the renderer does not
  know those devices' addresses.
- The cut works with the default gfw v1. gfw v2 (FW-08) keeps its own sessions and would need
  its own cut (`gfw_v2_session_close`) once it enforces.
- Related tasks: FW-15 (this closes its open item), DPI-02 (gdpi API 0.15.0).
