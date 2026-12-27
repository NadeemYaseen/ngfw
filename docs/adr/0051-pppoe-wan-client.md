# ADR-0051: PPPoE WAN client

- Status: accepted
- Date: 2026-12-03
- Deciders: Claude (owner direction: "focus on building the product"; the first customer's
  WAN needs PPPoE)

## Context

Many DSL and fibre services, the first customer's among them, deliver Internet access over
PPPoE: the router discovers the ISP's access concentrator (BRAS), opens a session, logs in
with PAP or CHAP, and receives its address over IPCP. Every IP packet is then carried in the
session's encapsulation (Ethernet type 0x8864, PPP protocol 0x0021).

The appliance must do this itself, and the IP traffic of the session must stay in VPP's data
path: a kernel PPPoE interface would put every packet of the WAN through the Linux stack.

VPP has a `pppoe` plugin, written for the access-concentrator side:

- it decapsulates the IP traffic of a registered session in the data plane and encapsulates
  traffic routed to the session interface;
- it hands PPPoE control frames (discovery, and LCP, authentication and IPCP inside a session)
  to one control-plane interface, and sends the control plane's frames to MAC addresses it
  has learned from received control frames.

A client's first frame, the PADI discovery broadcast, goes to an address the plugin has not
learned, and is dropped. linux-cp could pass the discovery Ethernet type to the host instead,
but VPP gives each Ethernet type one handler and the plugin holds both PPPoE types.

## Decision

1. **Session control by `pppd`** with its PPPoE plugin, as a separate process in the
   data-plane namespace (GPL, process boundary; licence register). It is the standard PPPoE
   client of Linux routers and the safest choice for interoperability with ISP equipment:
   LCP options, PAP, CHAP, MS-CHAP, echo, renegotiation. The agent writes its options and peer
   file and runs it under systemd; the password comes from the secret store.
2. **Data path in VPP's `pppoe` plugin.** When IPCP completes, `pppd`'s ip-up hook reports the
   session (local and peer address, DNS servers, the BRAS MAC address, session ID) to the
   agent. The agent registers the session in VPP, so the plugin encapsulates and decapsulates
   its IP traffic in the data plane; adds the local address and the default route on the
   session interface; and clamps TCP MSS for its MTU (1492 by default). The session interface
   is the WAN interface for zones, NAT and routing. ip-down removes the session.
3. **A dedicated control-plane tap** (`pppoe-<wan>`) in the data-plane namespace is `pppd`'s
   interface. The plugin attaches its decoder at that interface's input, so it is used for
   PPPoE only, not as the WAN's ordinary linux-cp interface. The tap carries the WAN port's MAC
   address: the access concentrator answers the address the discovery came from, and the
   plugin sends session traffic from the port's own address.
4. **VPP patch 0002, "control-plane uplink"**: a setting (API `pppoe_cp_set_uplink`) names the
   interface where the control plane's frames go when their destination is not learned yet.
   It is the WAN port, so the PADI broadcast leaves; the access concentrator's address is then
   learned from its answer. Like patch 0001 it is carried and rebased on every VPP upgrade
   (no upstream submission for now, product owner 2026-12-02).
5. **The appliance's own traffic** (DNS, NTP, routing daemons) uses the session interface
   through a linux-cp pair of type tun (`<wan>` in the data-plane namespace), so it follows the
   same path and policy. `pppd` puts the session address on the kernel's `ppp0` as well; the
   agent removes it there, so `ppp0` carries only the PPP control protocols (LCP echo,
   renegotiation), which the kernel's PPPoE socket needs.
6. **The session ID** is read from `/proc/net/pppoe` in the data-plane namespace, matched by
   the control tap's name: `pppd` does not pass it to its hooks. The file prints it in network
   byte order.
7. **One PPPoE WAN per appliance** in this version: the plugin has a single control-plane
   interface. A second PPPoE uplink needs the plugin to carry one control plane per uplink.

## Alternatives considered

- **Kernel PPPoE** (pppd with kernel ppp0 carrying the traffic): no patch, but every WAN packet
  crosses the kernel. Rejected: the data plane is the product.
- **A PPP client in the agent (Go)**: one owner of the session state and no GPL process, but
  new code where interoperability problems with ISP equipment would surface in the field.
  pppd's long field record decides it; the agent integration (hooks) is small.
- **A Gencore PPPoE plugin**: no dependence on the access-concentrator plugin, multiple PPPoE
  uplinks. Much more C to own; justified only if the single control plane becomes a limit.
- **linux-cp passing the discovery Ethernet type**: impossible while the plugin is loaded (one
  handler per type).

## Spike result (2026-12-03, dev VPP 26.10 with patch 0002 built out of tree)

Against `pppoe-server` (rp-pppoe) with PAP: discovery, login and IPCP through the control tap;
the session registered in VPP; pings in both directions through `pppoe_session0`, counted by
VPP while the kernel's `ppp0` received no data packets; the appliance's own pings through the
tun pair counted on the session interface; LCP echo kept the session up.

## Consequences

- Verification plan (DP-13 acceptance): a login against `pppoe-server` in the dev VPP and the
  virtual lab; IP traffic of the session counted in VPP, not in the kernel; reconnect after the
  server restarts; the appliance's own DNS through the session.
- Patch 0002 changes the plugin's API (version 2.1.0); the govpp bindings are generated from
  the CI build's API files.

## Addendum 2026-12-27: no dial-on-demand

The session stays up all the time, as it does now (`persist`, `maxfail 0`). Dial-on-demand is
not built.

- **It cannot work as pppd does it.** pppd's `demand` mode brings the link up when traffic
  reaches the kernel's `ppp0`. In this design, LAN traffic goes through VPP's pppoe plugin and
  never reaches `ppp0`, so the trigger would never fire. A trigger would have to come from VPP:
  a drop counter on the default route while there is no session. That would be a new feature
  of the data plane.
- **It is not needed.** Demand dialing is for links paid by the minute. A firewall's WAN is
  always on, and VPN tunnels, the update check and the inbound services (port forwards, the
  VPN servers) need it up anyway. pfSense and OPNsense still offer the option. Enterprise
  firewalls (FortiGate, Palo Alto) treat PPPoE as an always-on link.
- **The rest of DP-13 is done:** the session on a VLAN uplink, and reconnecting after a server
  restart, passed in the lab on 2026-12-24 (`docs/lab/2026-12-24-lab-checks.md` §8a). The ISP's
  DNS servers reach the resolver (ADR-0151).
