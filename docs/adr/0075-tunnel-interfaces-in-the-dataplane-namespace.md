# ADR-0075: Tunnel interfaces get a linux-cp TUN device, so the appliance's services answer VPN clients

- Status: accepted
- Date: 2026-12-15
- Deciders: Claude (contractor team); delivery plan M1 (DP-15, prerequisite of DP-19)

## Context

The appliance's own services (DNS resolver, and through the tunnel also management) run in the
data-plane namespace on the linux-cp devices of the interfaces they serve (ADR-0026, ADR-0068).
WireGuard and IPsec interfaces had no linux-cp pair: VPP had nowhere to punt a client's packet
to the appliance's tunnel address, and the namespace had no route back into the tunnel
(measured 2026-12-08 with `TestLiveWireGuardFullTunnel`). A full-tunnel road warrior therefore
had to be given public DNS servers, and the resolver could not list a tunnel among its listen
interfaces with any effect.

A spike on the dev VPP 26.10 (2026-12-15): `lcp create wg0 host-if wg0 tun` on a VPP
WireGuard interface creates a point-to-point TUN device in the data-plane namespace, as linux-cp
already does for PPPoE sessions (ADR-0051).

## Decision

1. **Every WireGuard interface gets a linux-cp pair with a TUN host device** of the same name
   (no Ethernet header, as for PPPoE). linux-cp then:
   - mirrors the tunnel's addresses onto the device (lcp-sync), so the namespace has the
     connected route back into the tunnel;
   - punts packets addressed to the appliance on the tunnel to the device, where the services
     listen.
2. **Routes through a tunnel are mirrored into the namespace** like any route out of a paired
   interface (DP-14): the appliance's own traffic to networks behind a site peer leaves
   through the tunnel.
3. **The resolver serves a tunnel** when the tunnel is among its listen interfaces: Unbound
   listens on the tunnel address and admits the tunnel's subnet; the namespace filter admits
   DNS on the device (ADR-0068 exposure by interface name, unchanged).
4. **The VPN page** writes the appliance's tunnel address as the DNS server of a full-tunnel
   client when the resolver listens on the tunnel; otherwise the resolver's upstreams or public
   servers, as before.
5. **IPsec tunnels follow with DP-19.** Route-based IPsec interfaces are unnumbered (they borrow
   the WAN address, ADR-0042), and linux-cp would copy the borrowed address onto the TUN device
   too; that needs the IPsec live test DP-19 brings before it ships.

Who can reach what is unchanged: traffic from the tunnel to the appliance passes the tunnel
zone's ACLs as before (intra-zone for the tunnel's own address), then the namespace filter.

## Alternatives considered

- **Punt routes through a paired loopback:** the tunnel subnets routed in the namespace via a
  loopback pair, and VPP told to punt the tunnel address there. More moving parts (extra
  routes in both places, a hidden interface) for what linux-cp does natively for a TUN pair.
- **DNS forwarding in VPP (DNS plugin):** not in the allowlist, a second resolver beside
  Unbound, and nothing for the other services.
- **Leave clients on public DNS:** loses the RPZ filtering and local names for exactly the
  roaming users who need them.

## Consequences

- A full-tunnel WireGuard client resolves through the appliance (RPZ filtering included);
  `TestLiveWireGuardFullTunnel` checks the device, its address and route, and a service in the
  namespace answering the client through the tunnel.
- One more kernel device per WireGuard interface (TUN, a few KB).
- Follow-up: IPsec interfaces (DP-19).
