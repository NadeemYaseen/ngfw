# ADR-0092: PPPoE server

- Status: accepted
- Date: 2026-12-23
- Deciders: Claude (owner direction: settle open decisions by industry practice)
- Relates to: ADR-0026 (VPP renderer), ADR-0027 (zone firewall), ADR-0050 (login table),
  ADR-0051 (PPPoE WAN client, patch 0002), ADR-0066 §2 (PPPoE server, proposed), ADR-0091
  (network user directory); tasks DP-17, DP-16, DP-21, AGT-13

## Context

ADR-0066 §2 proposed the PPPoE server: VPP's pppoe plugin carries the sessions' data,
`pppoe-server` and `pppd` run the control protocols on a control tap, and the hooks report the
sessions to the agent. It left points to a spike. The spike ran on the dev VPP on 2026-12-23,
with a Linux pppd client in a test namespace.

**What worked as proposed.**

- Discovery, PAP and IPCP ran through a control tap in the data-plane namespace.
- The session was registered in VPP (`pppoe_add_del_session`), and its IP traffic went through
  `pppoe_session0` both ways. The kernel's `ppp0` saw no data packets.
- LCP echoes still reached pppd after VPP held the session.
- pppd's ip-up hook gets the client MAC (`MACREMOTE`), user (`PEERNAME`), device and address.
  The session ID comes from `/proc/net/pppoe`, as for the WAN client.

**What the spike found.**

1. The plugin has one control plane for the whole appliance.
   - Without the uplink setting of patch 0002, it takes discovery from every interface,
     including the WAN. A host on the Internet side could dial in.
   - With the setting, as the PPPoE WAN client uses it, it takes discovery only from the WAN.
   - So the server and the WAN client cannot coexist, and a server cannot be limited to its
     LAN interfaces.
2. `pppoe-server` and the kernel PPPoE sockets take only frames addressed to the tap's own
   MAC address.
   - The plugin answers from the MAC of the port the client is on.
   - A tap that serves several ports with different MACs therefore misses the PADR and the
     session frames.
   - A tap has two MACs: the VPP side and the host side. The frames must carry the host's.
3. Traffic from a client to the appliance itself (DNS, ping) entered `linux-cp-punt-l3` on the
   session interface. That interface has no linux-cp pair, so the traffic was dropped.
   linux-cp does not follow an unnumbered interface to the pair of the interface it borrows
   from.
4. Address assignment: `pppoe-server` picks the client's address at discovery, before
   authentication. pppd's secrets file can give a user an address only when `pppoe-server`
   assigns none. Neither can give a user an address from *their profile's* pool, or a static
   address next to dynamic ones.
5. The plugin installs the client's /32 route itself, through the session interface.
6. Debian's `pppoe-server` looks for `/etc/ppp/plugins/rp-pppoe.so`, which pppd 2.5 does not
   ship; `-g pppoe.so` makes pppd load its own plugin.

## Decision

1. **VPP patch 0009, "control plane per interface".**
   - A new message `pppoe_cp_add_del_interface` (cp tap, served interface, the cp's MAC
     address) serves an interface's PPPoE frames by a control plane of its own, not by the
     default one. `pppoe_cp_interface_dump` reads the mappings back. API 2.2.0.
   - Frames such a control plane sends go only to clients learned on its own interfaces.
     The default control plane (the WAN client) cannot reach them either.
   - Unicast frames to it are readdressed to its MAC, so one tap serves ports with different
     MAC addresses.
   - Deleting an interface removes its mapping.
   - The WAN client keeps the default control plane, so both run at once.
   - Discovery on an interface no control plane serves is dropped, and counted as before.
2. **One server, one control tap** (`gc-pppoes`, fixed host MAC), mapped to each served
   interface or VLAN. `pppoe-server` runs on it in the data-plane namespace under systemd
   (`gencore-pppoe-server.service`). It uses `-k` (kernel PPPoE), `-x 1` (one session per
   client MAC) and `-g pppoe.so`. It spawns one `pppd` per session.
3. **Authentication and addresses come from the agent over RADIUS.**
   - pppd uses its `radius.so` plugin. The agent answers on 127.0.0.1 in the data-plane
     namespace, with a random shared secret per start that it renders.
   - The agent checks PAP, CHAP-MD5 and MS-CHAPv2 (RFC 2759; MS-CHAP2-Success, no MPPE)
     against the network user directory (ADR-0091). A user is admitted when they are enabled,
     not expired, allowed `pppoe`, and in one of the server's `directory_groups`.
   - It returns:
     - `Framed-IP-Address`: the user's static address, or a free address from their
       profile's pool. Allocation is sticky: a user gets the address they had while it is
       free.
     - `Session-Timeout`: the time left before the user expires.
     - `Acct-Interim-Interval`.
   - This is the standard BRAS arrangement: pppd or accel-ppp with a RADIUS server. It moves
     the address choice to after authentication, where the profile is known.
   - An external RADIUS server, later, only changes where pppd sends its requests. ADR-0091
     §5 stands: the agent does not proxy.
   - Accounting requests are acknowledged. Byte counts come from VPP, not from pppd, since
     the data bypasses pppd.
4. **The anchor interface.** The server has a name, like the IPsec remote access interface,
   and zones list it.
   - In VPP it is a loopback that holds the server's own address (/32), with a linux-cp TUN
     pair of the same name. Each pool is routed to it, so the data-plane namespace reaches
     the clients through VPP.
   - Each session is a `pppoe_session` interface, unnumbered to the anchor.
   - Each session gets an IPv4 punt redirect to the anchor's TUN, so traffic to the appliance
     itself reaches the host stack (finding 3). The spike proved this in both directions.
5. **Sessions inherit the anchor's features rather than copying them.**
   - Session interfaces are bound to the anchor's `gc:in`/`gc:out` ACLs: one ACL pair for
     the whole server, not one per subscriber.
   - They take the anchor's zone (flow records), DPI, flow export, IPS steering and gdpi
     policies, and its uRPF mode.
   - Enforcement stays correct (ADR-0027 §1): the input ACL decides both zones, by the
     ingress interface and the destination address.
6. **Profiles.** `profiles[]` give each:
   - a pool, DNS servers (default: the server's address) and download/upload rates;
   - the rate is a gdpi queue per client (DP-16), targeting the session's /32.

   A user picks a profile with `pppoe_profile`, or gets the server's `default_profile`. A
   static address is `pppoe_address`. Both are new fields of the network user (ADR-0091 §1).
7. **Revocation and disconnect.**
   - A user who is disabled, expired, deleted, re-passworded or no longer admitted loses
     their session within seconds: the agent ends their pppd, as ADR-0091 §4 does for
     IPsec.
   - Disconnect from the UI does the same.
   - A user who dials again while a session is up replaces it (one session per user).
8. **Sessions join the login table** (ADR-0050) under source `pppoe` with their directory
   groups, so user rules, flows and queues see them.
9. IPv4 only in this version: pppd runs with `noipv6`.

## Alternatives considered

- **A linux-cp pair per session.** It needs no punt redirect, but costs a tap per subscriber.
  Rejected.
- **A linux-cp patch to punt through an unnumbered interface's parent.** It is a cleaner
  upstream fix, but a punt redirect per session does the same without touching linux-cp.
- **Sessions reported as the anchor on input (patching the decap).** That would save the
  per-session features, but egress would still need them (gdpi inspects inside interfaces
  both ways). Inheriting the features keeps VPP's model.
- **Addresses from `pppoe-server`'s pool, with statics in pppd's secrets file.** This needs
  no RADIUS, but gives one pool for everyone (finding 4). MikroTik and every BRAS assign
  per profile.
- **A pppd plugin of our own for addresses.** It would link into pppd (GPL). Rejected by the
  licence policy.
- **The tap carrying the port's MAC, as for the client.** That works for one port only
  (finding 2).

## Consequences

- One more carried VPP patch (0009). It needs the dataplane CI to build packages.
- The agent gains a small RADIUS server with MS-CHAPv2. RFC 2759's test vectors cover it.
- DP-21 builds on this: accounting from VPP counters, quotas, and Session-Timeout for expiry.
- A second server, and IPv6 (IPv6CP plus prefix delegation), need further work.

## Addendum 2026-12-23: as built

Built and tested end to end on the dev VPP (`TestLivePPPoEServer`). It covers CHAP and
MS-CHAPv2 logins, internet through NAT, traffic both ways between the appliance and a
subscriber, operator disconnect, revocation of a disabled user, and refusal of a wrong password.
Three points differ from the text above:

- **The shared secret is kept, not made per start.** A new secret changes the rendered files,
  which restarts `pppoe-server` and ends every session. So the agent keeps the secret in
  `<data dir>/pppoe-server/radius.secret` (0600). Both sides use its hex text as the RADIUS
  secret, because that is what pppd's radius plugin reads from the `servers` file.
- **A profile's rate is one per-client queue over the profile's pool, not one per session
  /32.** gdpi gives each address in a per-client class its own bucket, so this has the same
  effect. The queue table no longer changes at every login, and a static address is always
  inside its profile's pool (validated). A policy queue on a narrower prefix still wins, by
  longest prefix. The queue is named `pppoe:<profile>` and follows the policy queues.
- **The pools' routes reach the namespace kernel, through the anchor's TUN.** The agent already
  mirrors routes there (DP-14), and this is how the appliance's own replies reach subscribers.
  Traffic from a subscriber to the appliance is redirected per session to the anchor's host side
  (`ip punt redirect`), as decided.

The access concentrator name defaults to the hostname. The server's `ac_name` and `service_name`
are limited to letters, digits, `.`, `_` and `-`, because they become pppoe-server arguments.
