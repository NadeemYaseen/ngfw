# ADR-0077: IKE in strongSwan, ESP in VPP; IKEv2 remote access

- Status: accepted (supersedes ADR-0042 §1, §3, §6 and its limits; route-based tunnels stay)
- Date: 2026-12-15
- Deciders: Claude (owner direction: "dont stop until you hit the end of roadmap"; settle by
  industry practice)

## Context

DP-19 asks for remote access with the VPN clients built into Windows, macOS, iOS and Android.
Those clients speak IKEv2 with:

- EAP-MSCHAPv2 (user name and password) or certificates;
- a configuration payload: an address from a pool and DNS servers.

VPP 26.10's IKEv2 plugin (ADR-0042) has neither:

- `ikev2_profile_set_auth` takes a shared key or an RSA signature only;
- the API has no configuration payload.

The plugin also has the limits that ADR-0042 lists:

- no elliptic-curve groups that interoperate;
- no PFS;
- the appliance only initiates;
- peers must be given by address.

The plugin and another IKE daemon cannot share UDP 500 and 4500 on one address. So remote access
in a second daemon means site-to-site moves there too.

How other products do it:

- TNSR (VPP) uses strongSwan.
- VyOS, OPNsense and pfSense use strongSwan.
- strongSwan is the reference open-source IKEv2 and works with the native clients.

ADR-0042 rejected strongSwan + `vpp-sswan`. That plugin is built against strongSwan's internal
headers, is tested only with 5.9, and is unmaintained. Here strongSwan stays stock (Debian's
6.0.1). The agent copies its SAs into VPP through the kernel's stable XFRM interface.

**Spike on the dev VPP (2026-12-15).** Set-up:

- charon (Debian 6.0.1) runs in the data-plane namespace, a strongSwan client in h3.
- The client signs in with EAP-MSCHAPv2 against a server certificate and is given 10.97.0.1 and
  a DNS server.
- IKE on UDP 500 and 4500 reaches charon through linux-cp with no extra punt setup: VPP hands
  the non-ESP marker to the host.
- With `policies = no`, charon installs only the SAs in the namespace's XFRM, keys and UDP
  encapsulation included.
- Copied into VPP, they protect a point-to-multipoint ipsec interface with the client's virtual
  IP as next hop. The client reaches the LAN, and VPP counts the ESP.
- After a rekey, traffic stops until the new SAs are copied. The copier therefore follows SA
  events at once, not on a timer.

## Decision

1. **strongSwan negotiates every IKEv2 SA. VPP carries every ESP packet.**
   - charon (Debian's `charon-systemd`, GPL-2.0, a separate process) runs in the data-plane
     namespace: Debian's `strongswan.service` with a drop-in that enters the namespace
     (`NetworkNamespacePath`), orders it after VPP and restarts it on failure. The agent starts it
     while IPsec is configured and stops it otherwise (`render.StrongSwan`), and declares IKE
     (UDP 500 and 4500) in the namespace filter (ADR-0068): from the peers' addresses when every
     peer is an address and remote access is off, else from anywhere.
   - Plugins are loaded from an explicit list (`load_modular = no`,
     `engines/strongswan/gencore.conf`): `kernel-libipsec` (installed by
     `libcharon-extra-plugins`), `bypass-lan` and `stroke` are not loaded. `kernel-libipsec`
     would take ESP from VPP: with it loaded, the kernel SAs carry no keys.
   - `install_routes = no` and `install_virtual_ip = no`.
   - Every child has `policies = no`: the kernel holds SAs but no policies, so it never encrypts
     or decrypts traffic itself.
   - VPP's IKEv2 plugin is no longer configured. The renderer deletes profiles left by older
     agents.
2. **The agent configures charon over VICI only.** It uses `govici` (MIT; the strongSwan
   project's Go client).
   - It loads connections, pools, the server certificate and key, and the shared secrets.
   - No swanctl files: keys never touch the disk outside the secret store.
   - It reloads everything when charon restarts.
3. **The SA copier** (`agent/internal/ipsec`) keeps VPP equal to charon's installed SAs.
   - **Triggers:**
     - XFRM netlink events (new, updated or deleted SA) in the namespace;
     - VICI events (`child-updown`, `child-rekey`, `ike-updown`);
     - a 30 s timer.
   - **Each pass:**
     - reads charon's child SAs (`list-sas`: connection, reqid, SPIs, virtual IPs);
     - reads the kernel SAs (keys, algorithms, encapsulation, replay window, ESN);
     - reads VPP's SAs in the agent's ID range;
     - then adds, protects and deletes as needed.
   - **Outbound SA:** the newest kernel SA of the reqid, as the kernel itself would pick.
   - **Inbound SAs:** every inbound SA of the reqid (VPP keeps up to four), so packets still in
     flight on the old SA are accepted during a rekey.
   - **Admin state:** the copier sets a site-to-site tunnel up only while it is protected and
     down otherwise (ADR-0042 §4 holds).
   - **Kernel algorithms mapped to VPP:**
     - AES-GCM (rfc4106; 16-octet ICV);
     - AES-CBC and AES-CTR with HMAC-SHA1/256/384/512 (truncated to the standard lengths);
     - ChaCha20-Poly1305 (rfc7539esp).
   - An SA with any other algorithm is not copied, and the connection reports why.
4. **Site-to-site** (`vpn.ipsec`) keeps ADR-0042's route-based model: the `ipsecN` interface,
   zones, routes and the NAT identity mappings. The interface is now a VPP `ipsec_itf`
   (point-to-point, `ipsec_itf_create`), protected with the copied SAs; the ipip tunnel and
   IKEv2 profile of older agents are deleted. What is gained:
   - proposals take any strongSwan algorithm VPP can carry, ECP and PFS included;
   - the appliance answers as well as initiates (`start_action = start`, `dpd_action = restart`);
   - a peer may be given by host name.
   - Certificates and several selectors come with the certificate store (SEC-08 follow-up).
5. **Remote access** (`vpn.ipsec_remote_access`):
   - **Interface:** one point-to-multipoint ipsec interface (`ipsecN`) for zones and rules. Each
     client is a protection with its virtual IP as next hop, plus a /32 route.
   - **Pool and DNS:** an IPv4 pool and up to two DNS servers in the configuration payload.
     Traffic selectors are `0.0.0.0/0` (full tunnel) or the listed networks (split tunnel).
   - **Users:** EAP-MSCHAPv2 user names with passwords in the secret store. The AGT-13 directory
     and RADIUS (`eap-radius`) come later.
   - **Server certificate:** the agent issues it from its own CA.
     - RSA 3072, for the widest client support.
     - Subject alternative name: the server name (FQDN or IP).
     - Extended key usages: serverAuth and IKE intermediate, as macOS and iOS expect.
     - The CA certificate can be downloaded, and clients install it once.
   - **Defaults that work with all four native clients:**
     - IKE proposals:
       - `aes256gcm16-prfsha384-ecp384`;
       - `aes256-sha256-modp2048`, for Windows once set as below;
       - MODP-1024 and smaller groups are refused (weak). Windows offers DH group 2 unless told
         otherwise, so a Windows client is set to AES-256/SHA-256/group 14 for IKE and
         AES-GCM-256 for ESP once, with `Set-VpnConnectionIPsecConfiguration` (the VPN page
         gives the command);
     - ESP proposals: `aes256gcm16`, `aes256-sha256`, `aes256-sha1`.
6. **Status.** `GET /api/v1/vpn/status` reads IKE SAs from VICI:
   - per connection: state, established time, remote identity;
   - per remote-access user: virtual IP and since when;
   - traffic counters from VPP's SAs come later (the status shows state and clients first).

## Alternatives considered

- **Keep VPP's IKEv2 for site-to-site and add a second daemon for remote access on another
  address.** This needs two public addresses or a port split that native clients cannot use.
  Rejected.
- **Port `vpp-sswan` to strongSwan 6.** SAs would reach VPP synchronously, with no copy window,
  but it is a C plugin built against strongSwan's internal headers on every strongSwan update.
  Revisit if the copy window shows up in the field.
- **An IKEv2 implementation in the agent.** It is security-critical protocol code with a long
  interoperability tail. Rejected.
- **strongSwan with kernel ESP.** It bypasses VPP's firewall, NAT and flow export (ADR-0042).
  Rejected.

## Consequences

- The gap between a rekey and the copy is one netlink event plus a few API calls (milliseconds
  on the dev VPP). Packets the peer sends on the new SA in that window are dropped. The live
  test rekeys under traffic.
- **Byte and packet counters:** charon's are zero, because the kernel carries no traffic. The
  agent reads them from VPP. Byte-based lifetimes are therefore not offered, only time-based
  ones.
- **Dead-peer detection:** charon cannot see ESP traffic in the kernel, so DPD probes are sent
  on every interval. This is harmless.
- **Packaging:** the OS image installs `charon-systemd`, `libcharon-extauth-plugins`
  (EAP-MSCHAPv2), `libcharon-extra-plugins` (EAP-Identity) and `strongswan-swanctl`
  (diagnostics), all GPL separate processes, already approved in 02-license-policy.
- **Existing `vpn.ipsec` configurations keep working.** ECP proposals and PFS are no longer
  refused.
- **Acceptance** for DP-19 is the four native clients on the lab. Until a Windows or Apple device
  is on the lab, the live test stands in for them: strongSwan as the client with the same
  proposals and EAP-MSCHAPv2.

## Implementation notes (2026-12-15)

- `TestLiveIPsec` (`agent/internal/ipsec`, dev VPP with strongSwan 6.0.1 in the container):
  - site-to-site with ECP-384 and PFS, pinging both ways;
  - remote access with EAP-MSCHAPv2, a pool address and DNS, behind NAT (UDP encapsulation),
    reaching a LAN host by TCP;
  - a rekey under 250 pings at 20 ms lost none;
  - a disconnected client's protection and route are removed, and removing the configuration
    clears every SA and connection.
- The remote-access pool joins the zone of its interface for the firewall's zone sets.
  Without it, the clients' packets were refused on egress.
- charon gives up on a site-to-site peer that refuses (NO_PROPOSAL_CHOSEN, AUTHENTICATION_FAILED).
  The service initiates such a connection again every 30 s.
- Status: `GET /api/v1/vpn/status` gives, per site-to-site connection, the state, the peer and
  the age, and per remote-access client the user, address, source and age, plus the problems.
  `GET /api/v1/vpn/ipsec/ca` serves the CA, and `POST /api/v1/vpn/ipsec/clients/{user}/disconnect`
  closes a user's sessions.
- The CA and server keys are `ipsec-ra-*` secrets, which the secrets API neither lists nor
  writes. User passwords are `vpn-user-<name>` secrets.

## Threat model (addendum 2026-12-15, SEC-08)

- **Who reaches it:** anyone on the Internet, on UDP 500 and 4500, when remote access is on or
  a site-to-site peer is given by name. Otherwise only the configured peers' addresses (the
  namespace filter, ADR-0068). ESP never reaches charon: VPP decrypts it, and drops packets
  without an SA.
- **What it parses:** IKEv2 messages, certificates and EAP-MSCHAPv2 from unauthenticated peers.
  This is strongSwan's code, a separate GPL process, fuzzed upstream in OSS-Fuzz (unverified).
  The agent parses only VICI messages from charon (a local socket owned by root) and kernel
  XFRM netlink, which are both trusted.
- **What a compromise yields:** charon holds the remote-access CA's server key, the site-to-site
  pre-shared keys and the users' passwords (MSCHAPv2 needs them in clear). It has CAP_NET_ADMIN
  in the data-plane namespace and runs as uid 0, so a compromise means traffic decryption for
  IPsec. It cannot reach the management network, which is another namespace.
  - Mitigation: ADR-0069's profile (addendum 2026-12-15), with only three network
    capabilities, a read-only system, no new privileges and a syscall filter. It cannot enter
    other namespaces or load modules.
  - The CA key itself stays with the agent. charon only gets the server key.
- **Guessing passwords:** charon has no lockout for EAP. The UI generates 20-character random
  passwords (about 117 bits), and each failure costs a full IKE exchange that cookies and
  block_threshold limit. A lockout comes with the AGT-13 directory.
- **Bounds:** ikesa_limit 16384, init_limit_half_open 1000, block_threshold 5 per address,
  cookies past 10 half-open, half_open_timeout 30 s; the address pool bounds the remote-access
  clients.
- **Identity:** the EAP identities of connected users join the login table (source `ipsec`)
  for user rules and flows, with control characters stripped.
