# ADR-0042: Site-to-site IPsec with VPP's IKEv2 plugin, route-based

- Status: accepted (supersedes the strongSwan + vpp-sswan data path of ENG-03)
- Date: 2026-11-27
- Deciders: Claude (owner direction: "focus on building the product")

## Context

Customers link branch offices and partners to firewalls from other vendors with IKEv2 IPsec.
ENG-03 planned strongSwan with VPP's `vpp-sswan` plugin, which moves strongSwan's SAs into VPP,
and wrote a swanctl renderer. Without the plugin, strongSwan installs kernel XFRM SAs, which
never see traffic that VPP forwards, so that path never carried traffic.

- `vpp-sswan` (VPP `extras/strongswan`) is tested only with strongSwan 5.9.5/5.9.6, from 2022;
  current strongSwan is 6.x. It would mean building and maintaining an old strongSwan plus the
  plugin, a GPL process, and an extra moving part between it and VPP.
- VPP ships an IKEv2 plugin (Apache-2.0, already on the plugin allowlist). It supports:
  - IKEv2 initiator and responder;
  - pre-shared key and certificate authentication;
  - AES-CBC/CTR/GCM, ChaCha20-Poly1305, SHA-1/SHA-2, MODP 2048–8192 and ECP groups;
  - dead-peer detection, NAT-T and rekeying;
  - route-based tunnels: an ipip interface protected by the negotiated SAs.
- The industry norm for site-to-site is route-based (VTI): a tunnel interface, zones and rules
  on it, and routes deciding what enters it.

## Decision

1. **Negotiate IPsec with VPP's IKEv2 plugin.** strongSwan is no longer installed. The agent's
   strongSwan renderer is not run; the code stays for reference.
2. **Route-based only.**
   - Each `vpn.ipsec` connection names a tunnel interface `ipsecN`. The renderer creates an ipip
     tunnel from the local address to the peer, unnumbered on the interface that carries the
     local address. VPP drops input on an interface without IPv4 (ip4-not-enabled; lab).
   - It adds a route to the remote network through the tunnel.
   - The tunnel is an interface for zones and rules (validator: L3 interface).
3. **IKEv2 profile per connection.**
   - The profile is named `gc-<connection>-<fingerprint of every parameter>`, so any change
     replaces the profile.
   - Parameters: PSK from the secret store, identities (IP by default, FQDN or email), one traffic
     selector per side (default everything), proposals, a lifetime of 8 h, and liveness checks
     every 10 s with 3 retries.
   - The appliance always initiates. A profile without an established IKE SA is initiated again
     at the next reconcile, after a grace period of 45 s.
4. **IKEv2 owns the tunnel's admin state.** VPP brings the tunnel up only while a child SA
   protects it. The agent never sets it, or traffic could leave as unencrypted IP-in-IP while the
   peer is down (lab: the agent's drift repair did exactly that before this rule).
5. **NAT.** Identity mappings for UDP 500 and 4500 on the tunnel source, programmed *before* any
   IKE profile. A first IKE packet sent earlier gets its source port translated by nat44-ed,
   and that session sticks (lab). ESP passes thanks to nat44 forwarding (ADR-0041).
6. **Proposals (strongSwan syntax).** Defaults: IKE `aes256gcm16-prfsha384-modp3072`, ESP
   `aes256gcm16`. Refused, with a message saying why:
   - **Elliptic-curve DH groups.** VPP 26.10 derives keys that strongSwan 6.0.1 does not; IKE_AUTH
     fails its integrity check with ECP-256 and ECP-384, while MODP groups work, including with
     AES-GCM for IKE (lab). To report upstream.
   - **PFS for child SAs.** The API has no DH group for ESP, so a peer that requires PFS fails
     at the first rekey.
7. **Status and UI.**
   - `GET /api/v1/vpn/status` returns IKE SA state per connection and WireGuard handshake state
     per peer.
   - Network › VPN lists IPsec connections with their state. "Add IPsec connection" takes name,
     peer, networks, a generated pre-shared key (stored as a secret) and the zone. It shows the
     settings the other firewall needs.

## Alternatives considered

- **strongSwan 6 + vpp-sswan, ported.** It would interoperate best and support EAP remote
  access, but it means maintaining a port of an unmaintained plugin and a GPL daemon in the data
  path. Revisit if VPP's IKEv2 proves insufficient with customers' peers (ECP, PFS).
- **strongSwan with kernel XFRM and traffic hairpinned through the kernel.** It bypasses VPP's
  firewall, NAT and flow export and is slow. Rejected.
- **Policy-based IPsec** (no tunnel interface): harder to combine with zones and NAT, and not
  what the industry recommends. Not offered.

## Consequences

- Site-to-site IPsec works on the KVM lab against strongSwan 6.0.1 (Debian 13):
  - the LAN reaches the branch network over ESP (AES-GCM-256), ICMP and TCP;
  - the tunnel stays down while the peer is down and recovers when it returns;
  - an agent restart does not disturb it.
- Limits (in the guide):
  - pre-shared keys only (certificates later);
  - one traffic selector per side;
  - peer by IP address;
  - MODP groups only; no PFS;
  - IPv4 tunnels tested.
- Follow-up:
  - report the ECP key-derivation mismatch upstream (needs a Gerrit account);
  - certificates;
  - several selectors;
  - interop tests with Fortinet and Cisco images if obtainable.
