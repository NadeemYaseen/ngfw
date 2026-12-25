# ADR-0113: OpenVPN server

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: DP-20; follows ADR-0068/0069 (exposure, sandbox), ADR-0077 (VPN CA), ADR-0091
  (directory), ADR-0112 (RADIUS client), SEC-08

## Context

The customer asked (2026-12-09) for an OpenVPN server for Windows and Android clients
("OpenVPN Connect"), next to IPsec (ADR-0077) and WireGuard (ADR-0040).

Constraints:

- **License:** OpenVPN 2.6 is GPL-2.0, so it runs as a separate process and we never link
  it. This is the same rule as for strongSwan.
- **Data path:** VPP has no OpenVPN data path. OpenVPN's own data channel is userspace (a tun
  device), or the kernel's DCO module.
- **Policy:** traffic from VPN clients must pass the firewall policy (zones, rules, NAT, DPI,
  flow records) like any other. The data-plane namespace never routes (ADR-0068). Its
  `forward` chain drops everything, because a packet the kernel forwarded would skip VPP.
- **Clients:** OpenVPN Connect imports a single `.ovpn` profile with the CA inline. It
  supports user name and password without a client certificate when the server allows it.

## Decision

1. **Configuration: `vpn.openvpn`**, a single server:
   - `interface` (`ovpnN`), which zones and rules name;
   - `server_name`, which goes into the certificate and the profile;
   - `port` (default 1194) and `protocol` (`udp` by default, or `tcp`);
   - `pool` (IPv4, /16 to /29);
   - `dns`, and `networks` for a split tunnel (empty: all traffic);
   - who may connect: `directory_groups` (directory users with the `vpn` service, ADR-0091)
     and/or `radius` servers (PAP, ADR-0112);
   - `max_clients` (default 250).
2. **OpenVPN 2.6 (Debian package) runs in the data-plane namespace** as `openvpn-server@gencore`.
   - **Sandbox:** a drop-in adds the namespace and ADR-0069's profile. OpenVPN drops to
     `nobody` after setup (`user`, `group`, `persist-key`, `persist-tun`).
   - **Tun device:** the agent creates `ovpnN` as a persistent TUN, gives it the pool's first
     address and brings it up (`hostroute.SyncTunnels`, marked by the alias `gencore-tunnel`).
     OpenVPN attaches to it and configures nothing (`ifconfig-noexec`, `route-noexec`). So the
     device and the pool route exist before OpenVPN starts, the resolver can listen on the
     server address, and an OpenVPN restart changes nothing in the kernel.
   - **Listener:** UDP (or TCP) on every address of the namespace, as charon does. The
     exposure is declared (ADR-0068). Its packets leave through the namespace's kernel routes
     (DP-14).
3. **The data path into VPP: a TUN-mode tap, and the namespace's one forwarding exception.**
   - **The tap:** the renderer creates a VPP tap in TUN mode named after `interface`. Its host
     side is `gc-ovpnN` in the namespace, without an address. VPP gives it the pool's first
     address. The VPP interface `ovpnN` is the clients' interface in zones, ACLs, DPI, flow
     export and NAT, like a WireGuard interface.
   - **Client to VPP:** the agent adds a rule `iif ovpnN lookup 1194`; table 1194 holds
     `default dev gc-ovpnN`. A second rule, `iif ovpnN blackhole`, comes right after it, so
     traffic never falls through to the main table when the tap is missing. (A blackhole route
     in the table would do the same, but linux-nl would copy it into VPP.) Traffic from clients reaches VPP
     on `ovpnN`. Traffic to the appliance's own addresses is delivered locally first (the
     local table, priority 0), where the namespace filter admits only declared exposures.
   - **VPP to the client:** VPP routes the pool over `ovpnN`. The kernel receives the packets on
     `gc-ovpnN` and forwards them to `ovpnN` (OpenVPN's tun) by the pool route.
   - **The exception:** forwarding is enabled on those two devices only (`forwarding=1`,
     loose `rp_filter`). The filter's `forward` chain accepts exactly `ovpnN → gc-ovpnN` and
     `gc-ovpnN → ovpnN`. Everything else is still dropped.
4. **The agent decides every login** over OpenVPN's management interface. This is a Unix
   socket in `/run/gencore/openvpn`, root only, with `management-client-auth`.
   - **Credentials:** OpenVPN asks with the client's user name and password. The agent checks
     them against the directory (constant time, the secret store) or RADIUS. It answers
     `client-auth-nt` or `client-deny`. OpenVPN never holds a password or runs a script.
   - **Renegotiation:** OpenVPN gives each client a session token (`auth-gen-token 0
     external-auth`), which the client sends instead of its password at renegotiation. The
     agent is still asked: it admits a valid token only while the user is still admitted.
   - **Sessions:** the agent reads the connected clients (`status 3`) every 10 s and at each
     connect and disconnect.
     Their virtual addresses join the login table (source `openvpn`, ADR-0050).
   - **Revocation:** clients whose user is disabled, deleted, expired or no longer admitted
     are killed (`client-kill`), as IPsec does (ADR-0091).
   - **Fail closed:** without the agent, no client is admitted.
5. **Keys and the profile.**
   - **Server certificate:** the VPN CA of ADR-0077 issues it for `server_name` (its own
     secret ids). There are no client certificates (`verify-client-cert none`); the user name
     is the identity (`username-as-common-name`).
   - **tls-crypt:** a key generated by the agent and kept in the secret store. It encrypts
     and authenticates the control channel, so packets without it are dropped before any TLS
     parsing.
   - **Ciphers:** AES-256-GCM, AES-128-GCM or CHACHA20-POLY1305; TLS 1.2 at least.
   - **Profile:** `GET /api/v1/vpn/openvpn/profile` returns one `.ovpn` for all users. It
     holds the remote, the CA, the tls-crypt key and `auth-user-pass`. It carries the
     tls-crypt key, so downloading it needs config:write and is audited.

## Threat model (SEC-08)

- **Who reaches it:** anyone on the Internet, on its UDP or TCP port.
- **What it parses:** OpenVPN's packets and TLS. This is OpenVPN's code in a separate
  process, which upstream fuzzes in OSS-Fuzz (unverified). With tls-crypt, a packet without
  the key's HMAC is dropped before TLS parsing. The agent parses only the management protocol
  from a root-only local socket (`FuzzManagement`), and RADIUS replies (`FuzzRADIUSReply`).
- **What a compromise yields:**
  - after dropping to `nobody`, the process holds the server key, the tls-crypt key and the
    tun device; its capabilities are those of the drop-in;
  - it can read the passwords of connecting users as they pass to the agent, as any VPN
    server can;
  - it cannot reach the management namespace;
  - traffic it injects into the tun still meets the VPP policy.
- **Guessing passwords:** the agent limits failed logins to 5 per minute per source address
  and 10 per user name, as for the portal.
- **Bounds:** `max_clients`, `connect-freq 20 10` (new connections per 10 s) and
  `max-routes-per-client 256`. Handshakes are limited by tls-crypt.

## Alternatives considered

- **DCO (the ovpn kernel module):** a faster data channel, but in the kernel, so it skips VPP
  just as userspace OpenVPN would without the tap. It would need the same forwarding exception
  and a module we do not ship.
- **AF_PACKET on OpenVPN's tun in VPP (IP mode):** no kernel forwarding at all. But the kernel
  would also process each packet the client sends (duplicates for local addresses), and VPP
  would see the kernel's own transmits as received packets. We rejected it as fragile.
- **Writing an OpenVPN data channel in VPP:** right for throughput, but a protocol
  implementation of our own. It is a later option if OpenVPN throughput matters; WireGuard and
  IPsec in VPP are the fast paths today.
- **A script for `auth-user-pass-verify`:** passwords would pass through a file or the
  environment of a child process, and every login would start a process. The management
  interface keeps them in one local socket.

## Verification (2026-12-24)

- **Unit tests:** configuration and profile rendering, refusal of injected values,
  validation, the VPP interface and kernel rules against the fake data plane, the namespace
  filter, and the service against a scripted management peer (`TestService`, `-race`).
  `FuzzManagement` ran 4.8 million inputs without a failure.
- **Real OpenVPN** (`TestOpenVPN`, Debian's 2.6.14 server and client in containers, the
  agent's service on the management socket):
  - a wrong password is refused;
  - the right one connects with a pool address and AES-256-GCM, and pings the server through
    the tunnel;
  - a disabled user is disconnected, and their reconnect is refused.
- **Through VPP** (`TestLiveOpenVPN`, the dev VPP container): the server runs in the
  data-plane namespace on the agent's tun, behind the rendered filter, and the client runs in
  h2 (the Internet side).
  - The client signs in and reaches h1 on the LAN through VPP's TUN tap (2 ms round trip in the
    container).
  - h1 cannot open a connection to the client: there is no lan → vpn rule.
  - Removing the server removes the VPP interface, the rules and the tun.
- **The unit's sandbox:** under systemd (in a container), `gencore-openvpn.service` starts,
  drops to nobody and opens the management socket in its 0700 directory. Its systemd
  exposure is 2.5. A client connection through the sandboxed unit has not been tried yet; it
  will be with the first appliance run.
- **Not yet verified:** Windows and Android OpenVPN Connect (the acceptance criterion of DP-20)
  need the lab or the customer site; the profile uses only options OpenVPN Connect documents
  (unverified until then).

## Consequences

- OpenVPN throughput is userspace OpenVPN's (one core per process; unverified, about
  0.5–1 Gbit/s on current CPUs). The guide states that and points to WireGuard and IPsec for
  speed.
- The data-plane namespace forwards between two named devices. The filter golden test and the
  live test hold that to exactly those two.
- **Follow-ups:**
  - IPv6 inside the tunnel;
  - static addresses per user;
  - several servers (for example UDP and TCP at once).
