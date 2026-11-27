# ADR-0040: WireGuard in the data plane, and configuration secrets over the API

- Status: accepted
- Date: 2026-11-27
- Deciders: Claude (owner direction: "focus on building the product")

## Context

Remote access for staff and site-to-site links are a baseline firewall feature. The
configuration model had `vpn.wireguard` since FW-01, but nothing programmed it. VPP 26.10 ships a
WireGuard plugin (Apache-2.0, part of VPP). Its data path runs in the VPP graph, at line rate, with
the existing firewall, NAT, DPI and flow export applying to tunnel traffic.

There was also no way to set a secret (a WireGuard key, an IPsec PSK, a BGP password) except
restoring a backup, so no secret-referencing feature was usable from the UI.

Industry practice:

- **The firewall generates its own key pair**; only the public key leaves it.
- **Remote-access clients** get a generated configuration, often a QR code. Their private key is
  shown once.
- **Tunnels are interfaces** placed in zones and governed by the normal policy.
- **A pre-shared key per peer** adds post-quantum resistance (the WireGuard whitepaper,
  section 5.2).

## Decision

1. **Render `vpn.wireguard` into VPP:**
   - one WireGuard interface per entry (wgN keeps its instance number);
   - peers through the v2 API, which supports pre-shared keys;
   - a route through the tunnel for every allowed prefix except /0. A default route through a
     tunnel is an explicit static route.
   - VPP's WireGuard interface is point-to-multipoint. A route selects its peer by a next hop
     inside that peer's allowed prefixes, so the next hop is the prefix's first address. The
     connected tunnel subnet reaches no peer by itself (measured on the lab).
   - Software interfaces take the L3 MTU (default 1420); VPP refuses a hardware MTU on them.
2. **Keys are `secret://` references,** resolved by the renderer:
   - the public key is derived (X25519) and identifies the interface for drift detection;
   - PSKs are compared by fingerprint; VPP's peer dump returns them, so an agent restart does
     not touch a working tunnel.
3. **Roaming peers.** A peer without a configured endpoint matches any endpoint VPP learned from
   its handshake, so a roaming client is not drift.
4. **Tunnel source.** The tunnel's source address is `source`, or else the static address of the
   default route's interface. A DHCP WAN must set `source`.
5. **NAT.** A tunnel listening on a NAT outside address gets a nat44-ed identity mapping (UDP,
   listen port). Otherwise nat44-ed drops the handshake as untranslated (measured).
6. **Validation.** The validator registers WireGuard interfaces as L3 interfaces, so zones,
   routes and services can name them.
7. **Secrets API.**
   - `GET /api/v1/secrets` lists ids and the configuration paths that reference them, never
     values. `PUT` stores a value, write-only. `DELETE` refuses a secret still referenced.
   - `POST /api/v1/secrets/{id}/wireguard-key` generates the appliance key and returns its public
     key; `GET` on the same path returns the public key.
   - `POST /api/v1/vpn/wireguard/keypair` returns a client key pair and PSK without storing
     them.
   - Authentication material is unreachable: password-hash secrets referenced by admin users,
     TOTP seeds, and values that look like password hashes. So `config:write` cannot be turned
     into a login. Every call is audited.
8. **UI (Network › VPN).**
   - Add a tunnel: the key is generated, the tunnel is put in a zone.
   - Add a client: it proposes the next free tunnel address, the public address and the inside
     networks, and shows the client configuration once, with a `.conf` download.
   - Add a site: public key, endpoint, allowed prefixes, keepalive.

## Alternatives considered

- **Kernel WireGuard on the host (linux-cp)**: its traffic would bypass VPP's firewall, DPI and
  flow export and hairpin through the kernel. Rejected.
- **Storing client private keys** to show the configuration again later: it widens what a
  compromise exposes. Industry practice is show-once; a lost configuration means a new client.
- **Peer endpoints by host name**: needs a resolver loop and re-programming when DNS changes.
  For now endpoints are IP:port; DNS names are follow-up work (with the IPsec FQDN case).

## Consequences

- Remote access and site-to-site work on the KVM lab. A road-warrior client on the Internet side
  reached a LAN host through the tunnel, governed by a "vpn → lan" rule, with flows recorded.
- Throughput through WireGuard is unmeasured (crypto: ipsecmb chacha20-poly1305 on the lab CPU).
- Follow-up:
  - QR code for mobile clients (needs a QR library, licence check);
  - peer handshake status in the UI (`wireguard_peers_dump` flags);
  - DNS endpoints;
  - IPv6 tunnel source;
  - IPsec data path (DP-07 remainder).

## Addendum 2026-11-27: TCP MSS clamping on tunnels

WireGuard and IPsec tunnels (ADR-0042) clamp the MSS of TCP SYNs in both directions to the
tunnel MTU minus 40 (IPv4) and minus 60 (IPv6), using VPP's mss_clamp plugin (Apache-2.0, part of
VPP). Large transfers then fit the tunnel without relying on path-MTU discovery, which ICMP
filtering often breaks. This is the usual default on VPN tunnels.

- Defaults: wg 1380, ipsec 1360.
- Lab: a 20 MB HTTP download through the IPsec tunnel at about 45 MB/s (nested VMs; unverified
  on hardware).
