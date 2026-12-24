# Checklist for services that face network users (SEC-08)

Every service that receives traffic from users, devices or the Internet passes this checklist
before it ships, and again when what it parses or who can reach it changes. The release process
(09-release-process, step 2) checks the table below. Services still to come must pass it before
they ship: OpenVPN (DP-20).

## The checklist

1. **Threat model.** The service's ADR has a threat model section, or it has a row in
   `docs/security/threat-model-*.md`: who can reach it, what it parses, and what a compromise
   yields.
2. **Reachable only where configured.** On the data networks, the engine declares its exposure
   (`render.Exposer`, ADR-0068): interfaces, ports and, where the protocol has fixed peers, the
   peers' addresses. A service that declares nothing cannot be reached.
3. **Least privilege.** The service runs as its own user, or in the systemd profile of
   ADR-0069, with only the capabilities and paths it needs. The unit file says why for each
   one it adds.
4. **Bounded.** There is a limit on everything a peer can make it hold (table entries,
   sessions, buffered bytes) and on how fast. Going over the limit is logged, at most once a
   minute, and does not stop service for everyone else.
5. **Parsers fuzzed.** Every decoder we write for its input has a Go fuzz target, which the
   weekly `fuzz` workflow runs (SEC-03), or a libFuzzer target for C. Third-party parsers:
   say where upstream fuzzes them.
6. **Untrusted text is cleaned.** Names and strings from the wire are stripped of control
   characters before they reach logs, the UI or rule matching. Comparisons of secrets or
   authenticators are constant-time.
7. **Logged.** Accepted and refused sessions are in its log. Logins and changes to who is
   logged in are in the audit trail or the identity log, and the support bundle has the log.
8. **Tested refusals.** Tests show that a peer that is not allowed (wrong address, wrong secret,
   malformed input) is refused.

## Services today

✓ the item is met; ✗ it is not, with the plan named; – the item does not apply.

| Service | 1 Threat model | 2 Reach | 3 Privilege | 4 Bounded | 5 Fuzzed | 6 Text | 7 Logged | 8 Refusals |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Management API (agent, 443) | ✓ agent TB1 | management network only (the data networks are in another namespace); host filter with `allowed_cidrs` for the API and SSH (ADR-0070) | ✗ agent root (ADR-0069 steps A, B) | ✓ login rate limit per source, lockout, upload caps | ✓ authn, config store, backup | ✓ | ✓ audit log | ✓ authz matrix tests |
| RADIUS accounting (agent, UDP 1813) | ✓ agent TB6 | ✓ from its clients only | ✗ agent root (steps A, B) | ✓ shared secret first; 262,144 logins, refusals logged | ✓ `FuzzHandle` (signed inputs) | ✓ control characters stripped; constant-time authenticator | ✓ logins in the identity list; refusals at debug | ✓ unknown client, wrong secret, malformed |
| PPPoE server (rp-pppoe `pppoe-server`, `pppd`; DP-17) | ✓ agent TB7 | ✓ discovery only on the served interfaces (pppoe control plane per interface, patch 0009) | ✗ root: pppd needs CAP_NET_ADMIN and the ppp device; plan: the ADR-0069 profile with only those | ✓ `max_sessions` (default 1000); dead sessions end after 30 s of LCP echo | ✗ third-party parsers, not known to be fuzzed upstream (unverified); plan: a libFuzzer target for the discovery decoder (SEC-03) | – pppd passes the user name to RADIUS only | ✓ pppd log in the journal; logins and refusals in the agent log and the login table | ✓ `TestLivePPPoEServer` (wrong password, disabled user) |
| PPPoE RADIUS (agent, 127.0.0.1:18120 and 18130 in the namespace) | ✓ agent TB7 | ✓ loopback only; a per-install secret | ✗ agent root (steps A, B) | ✓ fixed-size packets (4096 bytes); one request at a time per socket | ✓ `FuzzHandle` | ✓ constant-time PAP, CHAP, MS-CHAPv2 and authenticator checks | ✓ logins and refusals (with the reason) logged | ✓ wrong password, unknown user, method not allowed (unit tests) |
| PPPoE notice page (agent, DNS 53 and HTTP 80 on the notice address; DP-21) | ✓ agent TB7 | ✓ the server's anchor only (declared exposure); notice sessions reach nothing else | ✗ agent root (steps A, B) | ✓ DNS stateless; HTTP 64 connections, 8 KB headers, 5 s header and 10 s write and idle timeouts | ✓ `FuzzDNSAnswer`; HTTP is the Go standard library | ✓ the operator's message is HTML-escaped; nothing from the wire is logged or echoed | – no logins: sessions are logged by the PPPoE RADIUS | ✓ malformed and non-A queries (`TestDNSAnswer`) |
| Captive portal (`gencore-agent portal`, HTTP 80 on the controlled zones' interface addresses; FW-15) | ✓ ADR-0112 threat model | ✓ the controlled zones' interfaces only (declared exposure) | ✓ its own unit: dynamic user, CAP_NET_BIND_SERVICE only, read-only system, syscall filter (systemd exposure 1.5); it holds no secret and asks the agent over a socket of group `gencore-portal` | ✓ 64 connections per address, 8 KB headers, 4 KB form, 5 s header and 10 s read timeouts; 5 failed logins per minute per address and 10 per user; 4096 approvals and sessions | ✓ `FuzzPortalForm`; HTTP is the Go standard library | ✓ page text HTML-escaped (html/template), strict CSP, no script; user names with control characters refused; constant-time password check | ✓ logins, failures (with the reason) and logouts in the audit trail (actor method `portal`) | ✓ wrong password, user without the portal service, rate limit, cross-site form (`TestServiceLogin`, `TestPortal`) |
| Portal sign-in socket (agent, `/run/gencore/portal/agent.sock`) | ✓ ADR-0112 | ✓ local socket, mode 0660, group `gencore-portal` | ✗ agent root (steps A, B) | ✓ 16 KB request, 20 s deadline, 64 concurrent | – JSON from the portal (Go's decoder) | ✓ as above | ✓ as above | ✓ malformed request answered `bad_request` |
| Portal RADIUS client (agent to the operator's RADIUS servers, UDP 1812) | ✓ ADR-0112 | – outbound only, to the configured servers | ✗ agent root (steps A, B) | ✓ 2 tries of 3 s per server, 2 servers | ✓ `FuzzRADIUSReply` | ✓ Response Authenticator and Message-Authenticator both required (BlastRADIUS); HMAC compared in constant time | ✓ outcome in the audit trail | ✓ wrong secret, forged Accept without Message-Authenticator (`TestAuthenticate`); FreeRADIUS 3.2 (`TestPortalRADIUS`) |
| OpenVPN server (`gencore-openvpn.service`, OpenVPN 2.6 in the data-plane namespace, UDP or TCP `vpn.openvpn.port` on every interface; DP-20) | ✓ ADR-0113 threat model | ✓ its port only (declared exposure); NAT identity mapping on outside addresses | ✓ its own unit: CAP_NET_ADMIN, CAP_NET_BIND_SERVICE, setuid/setgid only, drops to nobody after reading its keys, read-only system, `/dev/net/tun` only, syscall filter (systemd exposure 2.5) | ✓ `max_clients` (default 250), `connect-freq 20 10`, `max-routes-per-client 256`; 5 failed logins per minute per address and 10 per user (agent) | – OpenVPN's own parser, in a separate process (upstream fuzzes it in OSS-Fuzz, unverified); tls-crypt drops packets without the key before any TLS | ✓ tls-crypt key (2048-bit, generated by the agent), TLS 1.2 minimum, AEAD data ciphers only, server certificate from the VPN CA; no password or script in OpenVPN: the agent decides each login | ✓ logins, failures (with the reason) and disconnects in the audit trail (actor method `openvpn`) | ✓ wrong password, user without the vpn service, disabled user disconnected, rate limit (`TestService`); OpenVPN 2.6.14 server and client (`TestOpenVPN`) |
| OpenVPN management socket (agent to `/run/gencore/openvpn/management.sock`) | ✓ ADR-0113 | ✓ local socket in a 0700 root directory, `management-client-user root` | ✗ agent root (steps A, B) | ✓ 16 KB lines, 512 ENV lines per notification, 10 s command deadline, 32 concurrent login checks | ✓ `FuzzManagement` | ✓ deny reasons stripped of quotes and control characters | ✓ as above | ✓ malformed notifications close the connection (reconnect) |
| IPFIX collector (agent, UDP 4739) | ✓ agent TB4 | ✓ internal link from VPP only | ✗ agent root (steps A, B) | ✓ bounded decoder | ✓ ipfix | ✓ | – internal | ✓ |
| capd (packets in captures) | ✓ ADR-0060 | – no listener | ✓ full profile, no network | ✓ daily and disk limits | ✓ `FuzzFlowOf` | – | ✓ | – |
| DNS resolver (Unbound) | ✓ agent TB6 | ✓ listen interfaces; Unbound's access-control | ✓ `unbound` user, AppArmor (Debian) | ✓ Unbound's limits; no per-client rate limit: LAN only, not an open resolver | upstream (OSS-Fuzz) | – | Unbound log | ✓ access-control golden test |
| DHCP and DHCPv6 server (Kea, UDP 67 and 547) | ✓ agent TB6 | ✓ subnet interfaces | ✓ `_kea` user, AppArmor (Debian) | ✓ pools bound the leases | upstream (Kea's fuzz targets; unverified) | – | Kea log | Kea's own |
| BGP, BFD, OSPF (FRR) | ✓ agent TB6 | ✓ neighbours only (BGP, BFD); area interfaces (OSPF) | ✓ `frr` user with its capabilities (Debian) | ✓ maximum prefixes per neighbour | upstream (OSS-Fuzz; unverified) | – | FRR log | ✓ kernel test (other source refused) |
| IKEv2 (strongSwan charon, UDP 500/4500) | ✓ ADR-0077 threat model | ✓ IKE declared on the data networks; the peers' addresses only when every peer is an address and remote access is off | ✓ ADR-0069 profile (exposure 2.0): CAP_NET_ADMIN, CAP_NET_BIND_SERVICE, CAP_NET_RAW; read-only system, /run writable; syscall filter | ✓ ikesa_limit, half-open limits per address and in all, cookies; the pool bounds the clients; no EAP lockout (generated 20-character passwords; AGT-13) | upstream (OSS-Fuzz; unverified); the agent parses only VICI and XFRM from local trusted sources | ✓ EAP identities stripped of control characters | ✓ charon's journal in the support bundle; logins in the identity list (source ipsec) | ✓ TestLiveIPsec: disabled user, wrong password and unknown user refused |
| IDS (Suricata) | ✓ data-plane threat model | – no listener (inline via memif) | ✗ root (ADR-0069 next: its own profile) | ✓ Suricata's default memcaps | upstream (OSS-Fuzz) | – | EVE | – |
| SNMP (net-snmp snmpd, UDP 161) | ✓ ADR-0080 | ✓ host namespace only, behind the management filter: each community's sources, v3 users from the managers (ADR-0070); not on the data networks | ✓ drops to `Debian-snmp` after binding; its file is root:Debian-snmp 0640 | ✓ read-only, one view (no process table); the subagent caps a GetBulk at 2,000 variables; no per-source rate limit (management network only) | upstream (net-snmp in OSS-Fuzz; unverified); our AgentX decoder: ✓ `FuzzHandle` | – values come from the configuration and VPP, not the wire | ✓ refused v3 logins in snmpd's log; snmpd's journal in the support bundle | ✓ TestLiveSNMP: wrong v3 password and writes refused; source limits: filter test (TestSNMPExposure) |
| IPv6 from the ISP (VPP's router-discovery, DHCPv6 and prefix-delegation clients) | ✓ ADR-0079 | – no listener; takes router advertisements and DHCPv6 replies on the WAN link only | ✗ VPP runs as root (data-plane threat model) | ✓ one prefix group per WAN; VPP's own lease limits | ✗ VPP's parsers, not fuzzed upstream as far as we know (unverified) | – | VPP's log | – |

## When the table changes

- A new service adds its row in the commit that adds the service. Its ✗ items name the task
  that closes them.
- The release notes list any ✗ that the release ships with.
