# VPP patches

Patches applied to the pinned VPP tree (`dataplane/VERSIONS`) before the build
(`dataplane/Dockerfile.build`).

| Patch | Fix | Upstream |
| --- | --- | --- |
| 0001-nat-deliver-ttl1-to-local-address | nat44-ed out2in answered TTL-1 packets for the router's own address with ICMP time-exceeded, so eBGP could not reach a NAT outside address (ADR-0048); verified on the lab 2026-12-02 | to be submitted |
| 0002-pppoe-control-plane-uplink-for-client-discovery | the pppoe plugin dropped a client's PADI broadcast from the control plane (destination not learned); a control-plane uplink setting (API `pppoe_cp_set_uplink`, version 2.1.0) sends it out the WAN port, so the appliance can dial PPPoE (ADR-0051); verified out of tree on the dev VPP 2026-12-03 | to be submitted |
| 0003-pppoe-session-details-message-id | `pppoe_session_dump` answered with the plugin-relative message ID (no `msg_id_base`), so API clients never recognised the details and every dump looked empty; the agent could not read its PPPoE session back (still on upstream master, 2026-12-04); verified out of tree on the dev VPP 2026-12-04 (`TestLivePPPoE`) | to be submitted |
| 0004-nat-hairpin-on-inside-path-only | with the nat44-ed inside feature (hairpinning, ADR-0028 addendum 2026-12-05), the inside path also translated established output-feature sessions on input, so features around NAT saw a flow two ways; it now translates hairpin connections only (TCP/UDP to a forward's external address and port, and their replies), passes the rest already in the handoff, and restores the reply's external source port (upstream defect: with a remapped port the client got the reply from the local port); verified on the dev VPP with 0 and 2 workers 2026-12-05 (`TestLiveConformanceNAT`, whole live suite) | to be submitted |
| 0005-flowprobe-poll-fast-only-while-expired-flows-pending | flowprobe's timer process chose a 100 µs sleep by comparing a per-worker vector's pointer, not its length, so after the first expired flow it woke about 10 000 times a second for good and VPP's main thread never slept (ADR-0029 addendum 2026-12-07); it now polls fast only while a worker has expired flows left; verified out of tree on the dev VPP 2026-12-07 (main thread 100% → 4%, whole live suite) | to be submitted |
| 0006-wireguard-peer-activity | the peer flag `WIREGUARD_PEER_ESTABLISHED` is set at the first handshake and never cleared (WireGuard has no disconnect; key zeroing does not clear it), so the VPN page showed clients connected for good; new message `wireguard_peers_activity_dump` (API 1.5.0) reports each peer's seconds since its last handshake and last packet; the agent counts a peer connected while its handshake is under 180 s old and falls back to the flag on a VPP without the message; binding generated from the patched .api (existing message CRCs unchanged); built in CI | to be submitted |
| 0007-pppoe-rebuild-adjacencies-of-reused-session-interface | a PPPoE redial deletes the session and adds the new one, and VPP reuses the session interface; adjacencies a route still held through it kept the old session's rewrite (session id, peer MAC), so every packet left with the old session id and the ISP dropped it. linux-cp's copy of the kernel default route via the session's host interface holds one, so on an appliance about every second redial left the WAN dead. On add, the plugin now rebuilds the interface's adjacencies for the new session. Found when the dev VPP started running linux-nl as the appliance does (2026-12-11); verified out of tree on the dev VPP (`TestLivePPPoE`: 6 of 12 runs failed without it, 12 of 12 passed with it) | to be submitted |
| 0008-ip6-nd-rd-cp-remove-only-disabled-interface-entries | disabling router discovery (`ip6_nd_address_autoconfig`) on one interface removed the SLAAC addresses and RA default routes of every interface, so with two IPv6 uplinks (ADR-0079, multi-WAN) turning one off cut the other until its router advertised again; only the disabled interface's entries are removed now. Found reading `rd_cp.c` for ADR-0079 (2026-12-16); rd_cp is in libvnet, so it cannot be tried out of tree: built in CI | to be submitted |

Rules:

- One fix per file, named `NNNN-short-description.patch` (applied in name order), created with
  `git format-patch` against the pinned `VPP_TAG`.
- Each patch header carries the upstream Gerrit change ID once one is submitted. We aim to
  upstream fixes under Apache-2.0 (CLAUDE.md) and drop a patch when the release containing it
  is pinned.
- Until then we carry the patch and rebase it on every VPP upgrade (product owner, 2026-12-02:
  no upstream submission for now). The Change-Ids in 0001 to 0008 are placeholders.
- A patch that no longer applies fails the build. Rebase it when `VPP_TAG` changes.
