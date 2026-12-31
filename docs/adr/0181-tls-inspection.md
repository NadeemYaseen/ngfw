# ADR-0181: TLS inspection

- Status: accepted (2026-12-29, after the data path of §3 passed live on the dev VPP)
- Date: 2026-12-29
- Deciders: Gencore (product owner), Nadeem Yaseen (contractor), Claude

## Context

The customer's list of 2026-12-09 asks for full-URL filtering and logging of HTTPS (DPI-10).

- **What the appliance sees today:** web categories and domain feeds are enforced by the TLS
  server name (SNI) and by DNS (ADR-0089, ADR-0094, ADR-0148). That is the name only: not the
  path, not what a site serves under one name, and nothing at all when a client hides the name
  (Encrypted Client Hello).
- **What decryption takes:** seeing more needs a forward proxy that ends the client's TLS with a
  certificate the client trusts. Clients must trust an appliance CA, so the owner of the
  clients has to agree to it.
- **What must not be decrypted:** banking, health and government sites, by law in many places
  and by user expectation. Apps that pin their server's key break when decrypted.
- **Product rules:**
  - The owner set TLS inspection aside until the rest was built (2026-12-29: "plan it and start
    its execution").
  - Licence policy: nothing bought, GPL only as a separate process, no Python in product paths.
  - SEC-08: a parser of untrusted input runs outside the agent, in a sandbox.

## Decision

### 1. Engine: our own proxy in Go

- **What it is:** `agent/internal/tlsproxy`, run as `gencore-agent tlsproxy` in its own
  sandboxed unit, as the captive portal is (ADR-0112).
- **Libraries:** Go's standard TLS, X.509 and HTTP/1.1 and HTTP/2 libraries (BSD-3-Clause, the
  Go toolchain). No new dependency.
- **The ClientHello is read with Go's own TLS stack.** `PeekHello` starts a server handshake
  whose `GetConfigForClient` records the hello and stops. The bytes read are replayed, so the
  connection can still be passed through untouched. There is no hand-written TLS parser.
  `FuzzPeekHello` covers the path.

### 2. Decide before decrypting, verify before re-signing

For each connection, before any decryption, the policy decides by client, server and SNI:

- **Pass through (bypass):** the bytes are spliced to the server unchanged.
  - By default for the categories that must not be decrypted: UT1's `bank` and `financial`.
    UT1 has no health or government category, so those sites go in the bypass domains, or in a
    domain feed used as a category (ADR-0148). The guide says so where the setting is.
  - For excluded domains and clients.
  - For connections with an Encrypted Client Hello: the real name is hidden, so a certificate
    for the outer name would fail.
  - For a client's site after that client refused the proxy's certificate: an app that pins its
    key, or a device without the CA. This holds for an hour, per client and name, so one device
    without the CA does not turn inspection off for everyone.
- **Block:** the handshake completes with a certificate for the name, and every request gets a
  block page that says why. The user sees a reason, not a connection error.
- **Decrypt:**
  1. The proxy connects to the server first. It verifies the server's certificate against
     Debian's CA list for the name the client asked for, with TLS 1.2 at least.
  2. Only then does it mint a stand-in certificate. The stand-in has the same names (DNS and IP)
     and is valid no longer than the server's own certificate and at most 7 days. It is signed
     by the inspection CA.
  3. A server certificate that fails verification gets the block page ("server certificate not
     valid: …"). It is never re-signed, because that would hide an attack from the user.
  - **Protocols:** HTTP/2 or HTTP/1.1, as the server negotiated. WebSocket upgrades pass
    through.
  - **Each request:** checked against the web policy (categories, domain feeds, and paths from
    the URL rules). A blocked request gets a 403 with the block page. An allowed one is
    forwarded and logged with the full URL, status and size. The request's Host decides, so
    domain fronting is judged by the name actually requested.
- **Not TLS on an inspected port:** passed through and logged. The firewall, IDS and DPI still
  see it.

### 3. Data path

- **Steering in VPP.** gdpi pins flows per connection already (multi-WAN, ADR-0073). A link of
  **tier 0** (gdpi API 0.18.0) is reached by policy routes only, never by the weighted choice:
  - the proxy's link is table `tls-inspection`, whose default route leads to the proxy's TAP;
  - the policy routes' ACL starts with an entry for the proxy's own addresses that pins
    nothing, then the inspected sources' TCP 443 to the proxy's link (no fallback when the
    profile fails closed), then the operator's policy routes;
  - only flows bound for the main table's default route are pinned, so traffic to the LANs and
    VPNs is never inspected;
  - without multi-WAN, the proxy's link is gdpi's only link; flows matching no route stay
    unpinned.
- **The TAP.** It is created like the flow-export link. The VPP side is in the main table
  (169.254.45.1/30) and the host side is `gc-tls` (169.254.45.2/30) in the data-plane
  namespace, where the proxy runs.
- **In the namespace:**
  - **Interception:** an nftables `redirect` on `gc-tls` (TCP 443) to the proxy's port.
    Conntrack keeps the original server, which the proxy reads with `SO_ORIGINAL_DST`
    (`tlsproxy.OriginalDst`). REDIRECT replaced the TPROXY of the first draft: in the spike, the
    kernel dropped TPROXY'd packets without a counter, in a fresh namespace and on the host
    alike. REDIRECT is also what Squid's intercept mode uses, and it needs no transparent
    socket and no local-delivery route.
  - **Client leg:** the proxy listens on its address on the TAP (169.254.45.2:8443), where the
    redirect delivers. An `ip rule` for that source address routes by a table whose default
    route is via 169.254.45.1 on `gc-tls`. Replies therefore go back through the TAP and VPP,
    and conntrack gives them the server's address. A rule by source needs no socket mark, so
    the proxy needs no capability (the first spike used SO_MARK, which needs CAP_NET_ADMIN).
  - **Server leg:** the proxy's own connections follow the namespace's default route, VPP's
    mirror, as the resolver's and the portal's do. They use the WAN's address through
    linux-cp. A more specific kernel route must not be added: linux-cp would mirror it into
    VPP, and gdpi pins only connections bound for the default route.
  - **Namespace filter:** dpfilter (ADR-0068) accepts TCP to the proxy's port from `gc-tls`
    only.
- **Verified live (2026-12-29, `TestLiveTLSSteer`, dev VPP 26.10).** It ran under firewall
  engines v1 and v2:
  - curl on the LAN host trusts only the inspection CA, and got the server's page;
  - the proxy recorded the full URL;
  - gfw v2 judged the client's connection by its real zones (lan to wan, allowed by rule), and
    the replies through the TAP matched that session.

  The multi-WAN live tests pass with the tier-0 change.
- **Still to check:**
  - the IDS copy of the decrypted traffic (the plain requests are in the proxy's records, not
    on the wire);
  - throughput on the lab appliance.
- **QUIC.** The inspected clients' UDP 443 is dropped by gdpi: a policy route without fallback
  to a table that never exists (`TLSDropTable`). Browsers then fall back to TCP, which is
  inspected. Otherwise HTTP/3 would bypass inspection, as other vendors also note. The profile
  can allow it (`allow_quic`), uninspected.
- **Failure.** When the proxy is not running, a profile either passes its traffic through
  uninspected (fail-open, the default) or drops it (fail-closed).

### 4. The inspection CA

- **Where it comes from:** the appliance makes one (ECDSA P-256, five years, path length 0), or
  the administrator imports an enterprise sub-CA with its key.
- **Where its key lives:** sealed in the secret store (ADR-0124; `tlsproxy.StoredCA`, made on
  first use). The agent renders it to `/etc/gencore/tlsproxy` (key 0600, as OpenVPN's keys,
  ADR-0113 §5), and systemd hands it to the proxy as a credential.
- **What clients get:** the certificate downloads from the UI and API. The guide shows how to
  install it on Windows (Group Policy), macOS and iOS (profile), Android (user CA) and Firefox.
- **What the proxy holds:** every stand-in certificate shares one key, made at the proxy's start
  and never stored. Stand-ins are cached (4,096).

### 5. The proxy's process

- `gencore-agent tlsproxy` in `gencore-tlsproxy.service`, in the data-plane namespace, started
  by the agent while inspection is on (the `tlsproxy` render engine).
- **Sandbox:** a dynamic user with no capabilities, the system call filter, 512 MB of memory.
  It holds the CA and nothing else of the appliance.
- **The agent's socket** (`/run/gencore/tlsproxy/agent.sock`, group `gencore-tlsproxy`, as the
  captive portal's, ADR-0112 §4): the proxy asks a name's web categories there (cached ten
  minutes) and sends its records in batches. If the agent is away, names have no category and
  records are dropped and counted: inspection does not stall on its log.

### 6. Privacy and notice

- **Off by default.** Turning it on asks the administrator to accept a notice: users must be
  told, and local law may require their consent.
- **Logging is separate:** decrypting does not imply keeping full URLs. Records go to
  `web_requests` (ClickHouse migration 021, retention data set "web"). The URL keeps its path
  and query only with `log_urls`; otherwise it is the scheme and host.
- **The default exceptions are listed in the profile** and can be extended, not silently
  shrunk: removing one is a visible change in the audit log.

## Alternatives considered

- **Squid with ssl-bump:**
  - GPL-2.0 as a separate process is allowed, and the engine is mature.
  - Rejected:
    - its configuration and its helper protocol become a second policy engine beside ours;
    - C++ parsing of untrusted input is a larger attack surface than Go's libraries;
    - its certificate generator (`security_file_certgen`) keeps a disk database of keys;
    - its URL logging would need translation into our records anyway.
- **mitmproxy:** Python (not allowed in product paths) and built as a developer tool.
- **Envoy:** Apache-2.0, but it cannot mint certificates per server name without an external
  service, and it adds a large C++ binary.
- **Decryption in VPP:** a TLS stack in the data plane (VPP's TLS with OpenSSL engines) is meant
  for VPP's own host stack, not for transparent interception of transit flows. It would put
  certificate minting and HTTP parsing inside the forwarding process.
- **Decrypting without verifying the server first** (mint for the SNI right away, as some
  appliances do for speed): rejected. A bad certificate would be hidden from the user.

## Consequences

- **Built (2026-12-29):** the proxy core with its tests.
  - Decrypt over HTTP/1.1 and HTTP/2 with the full URL logged, and a blocked request.
  - Bypass by name, and a block by name with the block page.
  - A server certificate not valid: block page, the server not reached.
  - A pinned client passed through after it refuses.
  - Non-TLS traffic passed through.
  - Stand-in certificates: lifetime bounded by the server's, wildcards copied, cached.
  - The CA round-trips through PEM, and a leaf is refused as a CA.
  - `FuzzPeekHello`: 505,000 executions in 30 s, no failure.
- **Built (2026-12-29):**
  - gdpi's tier-0 links (§3);
  - `security.tls_inspection` and the renderer's steering;
  - the data path, verified live (§3).
  - the namespace side: dpfilter's redirect and input entry (checked with `nft -c`), and the
    reply table and rule;
  - the proxy's process, unit and sandbox (§5), its policy from the bypass domains and
    categories, the CA in the secret store, and `web_requests`.
- **Built (2026-12-31):**
  - the API (CA download, import with its chain, renewal; the inspected-HTTPS log) and the UI
    (Policy › TLS inspection), and guide section 7.6;
  - `tools/lab/tls-inspection-check.sh` passed on the lab appliance, after an upgrade from 0.0.3
    (gdpi built locally, not yet by CI):
    - a server with an unverified certificate gets the block page, signed by the inspection CA;
    - a decrypted request arrives, and its full URL is logged with its status;
    - a bypass domain is passed through with the server's own certificate;
    - QUIC is dropped, other UDP passes;
    - the proxy runs as a dynamic user with no capabilities.
- **Follow-ups:**
  - the CI build of the gdpi change;
  - IPv6;
  - the decrypted requests to the IDS/IPS;
  - a throughput measurement.
- **Limits** (in the guide when it ships):
  - sites that ask for a client certificate cannot be decrypted (bypass them);
  - Encrypted Client Hello is passed through;
  - throughput is bounded by the proxy's CPU (to be measured, unverified until then);
  - HA nodes do not sync decrypted connections, so they reconnect after a failover.

## Addendum 2026-12-31: IPv6

IPv6 sources are inspected the way IPv4 ones are (§3), with these additions.

- **The TAP's IPv6 ends:** a fixed unique-local /126, `fd67:6374:6c73::1` (VPP, main table) and
  `::2` (the proxy, in the dataplane namespace). The hex spells "gc" "tls". It is not
  link-local, so the proxy can listen on it and the kernel can route its replies by it. A site
  that numbers its own network from exactly this /126 would clash; that is unlikely enough to
  accept and is noted in the guide.
- **Steering:** the proxy's table gets an IPv6 default route to `::2`, and gdpi's tier-0 link
  carries IPv6 (`up6`, ADR-0171). The policy routes' first entries pair each source with the
  default route of its own family. As for IPv4, only connections that follow the main table's
  IPv6 default route are pinned.
- **The namespace side:**
  - IPv4 keeps the redirect;
  - IPv6 is translated with `dnat ip6 to [fd67:6374:6c73::2]:8443`, because a redirect takes
    an address of the incoming interface and could pick the link-local one;
  - the replies get a rule `from fd67:6374:6c73::2 lookup 0x544c53`, with an IPv6 default
    route via `::1` dev gc-tls in that table. The agent's kernel rules now cover IPv6 source
    rules.
- **No router advertisements on the TAP:** VPP's neighbour discovery shows advertisements
  configured on such an interface (every 200 s). On the dev VPP none was sent in four minutes,
  and no solicitation reached it. Had one arrived, the namespace's kernel (forwarding off,
  `accept_ra` 1) would take VPP's end as a default router, and the proxy's own connections
  would loop back into VPP. The agent therefore suppresses them when it creates the TAP
  (`sw_interface_ip6nd_ra_config`; binding `ip6_nd` added to `tools/gen-binapi.sh`).
- **The proxy** listens on both addresses. A failure on the IPv6 address is logged and does not
  stop the IPv4 listener. The original destination is read with `IP6T_SO_ORIGINAL_DST`.
- **Validation:** IPv6 sources and exclusions are accepted; IPv4-mapped addresses are refused,
  since they would match no client.
- **Tests:**
  - `TestTLSSteer` covers both families;
  - `TestDPFilterTLSInspection` checks the rendered rules with `nft -c`;
  - `TestLiveTLSSteer` (v1 and v2 engines) decrypts a request over IPv4 and one over IPv6 on
    the dev VPP, and checks that the namespace has no default route through the TAP.

## Addendum 2026-12-31 (later): the proxy's IPv4 connections through the data plane

**Found on the lab appliance** (2 vCPU VM, `TLS_PERF=1` of `tools/lab/tls-inspection-check.sh`):

| Case | Bulk | New connections |
| --- | --- | --- |
| Decrypted | 29 Mbit/s | 539/s |
| Bypassed (spliced) | 26 Mbit/s | 293/s |
| Inspection off | 5,280 Mbit/s | 938/s |

- The proxy used 0.04 cores in the decrypted bulk run, so decryption was not the limit.
- **Cause:** the proxy's connections to servers left by the namespace's default route
  (§3), as the appliance's own traffic. Their replies are addressed to the appliance, so VPP
  hands them to the host, and control-plane policing (ADR-0041, 10,000 packets/s by default,
  for everything the host receives) drops them. `ip4-punt-policer drop` rose by 2,243 during
  one 12 s transfer. TCP through a dropping policer collapses far below the policer's rate.
- **Decision:** the proxy dials IPv4 servers from its TAP address, 169.254.45.2. The existing
  reply rule (`from 169.254.45.2 lookup 0x544c53`) sends these connections into VPP through
  the TAP, where they are transit traffic:
  - source NAT translates them on the way out, since it translates everything leaving its
    egress interface (the agent's `dataplane.snat_scope` warning). The replies come back
    through the TAP and are never punted;
  - this works only where source NAT translates every interface the IPv4 default route leaves
    by, otherwise 169.254.45.2 would leave unchanged and never be answered. The agent decides
    from the applied state after each reconcile (`tlsUpstreamNATed`: the main table's IPv4
    default routes and DHCP leases, against `NAT.Outputs`). The proxy asks over its socket
    (`"upstream"`, kept 10 s). Without NAT, or with the agent away, it keeps the host path;
  - **gfw v2:** the TAP is a zone of its own, `gencore/tls-inspection`, in the main table. The
    proxy's connections start sessions there. Its replies to the clients match the clients'
    sessions, since there is one context per table (ADR-0130 §1). It reaches every zone and
    itself (neighbour discovery to VPP's end); no zone reaches it. gfw judged the clients'
    connections before gdpi steered them, so the proxy's own connections are not judged again.
    gfw v1 needed nothing: the TAP has no ACL;
  - IPv6 keeps the host path: there is no NAT66 for the TAP's unique-local address. Its
    throughput stays bounded by control-plane policing (in the guide).
- **Tests:**
  - `TestTLSUpstreamNATed`: masquerade, multi-WAN with a DHCP link, no NAT;
  - `TestTLSSteerV2Zone`;
  - `TestLiveTLSSteer` (v1 and v2) connects to the server from 169.254.45.2 through VPP, as
    the agent decides.

## Addendum 2026-12-31 (later still): decrypted traffic to the IDS/IPS

The follow-up "the decrypted requests to the IDS/IPS" is decided in ADR-0182 and done. The proxy
sends Suricata a synthesized HTTP/1.1 copy of each exchange, just after it, through a kernel
VXLAN device in the data-plane namespace. A drop rule on the copy ends the real connection.
