# ADR-0112: Network access control and captive portal

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: FW-15; follows ADR-0050 (login table), ADR-0072 (MAC objects), ADR-0091
  (directory), ADR-0068/0069 (exposure and sandbox), SEC-08

## Context

The customer asked (2026-12-09) for:

- unknown devices to be kept in a restricted state until an operator approves them or their
  user logs in at a captive portal;
- the login to become the client's user (rules, flows, reports);
- approval or login to take effect within 5 seconds.

What is in place today:

- **The firewall** is VPP's ACL plugin. Each interface carries an input and an output ACL,
  compiled from the policy (ADR-0027). Its matches are positive address sets: there is no
  "source not in". MAC objects (ADR-0072) and user rules (ADR-0050) are dynamic address sets,
  recompiled when their membership changes.
- **The resolver** (Unbound) tags client networks statically (ADR-0094).
- **The PPPoE server's notice mode** (ADR-0093 §4) shows that a page served by the appliance,
  reached through DNS answers, opens the operating system's captive-portal window.

Industry practice:

- **Enforcement** is at the gateway, deny-by-default for unknown MACs: UniFi guest
  authorization, Sophos and FortiGate captive portals, pfSense/OPNsense captive portal.
- **Captive-portal detection** works by the OS's HTTP probe (Android `generate_204`, Apple
  `hotspot-detect.html`, Windows `connecttest.txt`) receiving something other than its
  expected answer.
- **RFC 8908/8910** (the captive portal API in DHCP option 114) requires an HTTPS API URI. That
  needs a publicly trusted certificate, which an appliance on a private network does not have.

## Decision

1. **Configuration: `identity.access_control`.**
   - `zones`: the zones whose clients are controlled.
   - `mode`, one of:
     - `approval`: an operator approves devices;
     - `portal`: users log in;
     - `approval_or_portal` (default): either.
   - `exempt`: address objects never restricted (MAC objects for printers and servers, host
     or network objects).
   - `portal`:
     - title and message;
     - terms the user must accept, if any;
     - session length (default 8 h);
     - who may log in: directory users (ADR-0091) whose services include `portal`, optionally
       limited to `directory_groups`, and/or up to two external RADIUS servers (PAP with
       Message-Authenticator).

     External RADIUS is a consumer option, as for PPPoE and IPsec (ADR-0091).
2. **Authorized devices are runtime state, kept by the agent** (`<data>/access/state.json`,
   written atomically).
   - **Approvals:** MAC, name, who approved and when, optional expiry. They are made in
     Clients › Network access and audited.
   - **Portal sessions:** MAC (or the address when the MAC is not known), user, start, expiry.
     They are ended by expiry, by the operator, or when the user is disabled or deleted.
   - Neither is configuration. An approval is an operational act, frequent and immediate, like
     a DHCP reservation in a controller's database rather than a commit. Central pushing a
     document must not wipe approvals. Exemptions, which are policy, are configuration.
   - A device is authorized by its MAC. Its current addresses come from the MAC tracker (VPP's
     neighbor table and Kea's leases, ADR-0072), which now also watches the authorized MACs.
     A device keeps its authorization across a lease change.
3. **Enforcement in the compiled ACLs.**
   - On the input ACL of an interface in a controlled zone, every policy rule's sources are
     narrowed to the authorized addresses: approved and logged-in devices, plus the exempt
     objects. The zone default applies to authorized sources only, and is followed by a deny
     for everyone else.
   - The preamble still admits every client to the appliance's own addresses (DHCP, DNS, the
     portal) and ICMP errors. Intra-zone traffic follows the zone's own setting.
   - **Deny by default:** a device the tracker has never seen is restricted from its first
     packet; nothing waits for discovery.
   - **Timing:** an approval, login, logout or revocation triggers a resync at once (not the
     5-second login poll), so it takes effect in about one second (the acceptance limit is
     5 s). A new address of an authorized device takes the tracker's 2-second cycle.
   - **Users:** portal logins join the login table (source `portal`, ADR-0050). User rules,
     flows, the user pages and reports then see them.
4. **The portal is a separate, unprivileged process** (SEC-08):
   - `gencore-agent portal`, run by `gencore-portal.service`;
   - in the data-plane namespace, with ADR-0069's sandbox: a dynamic user, only
     CAP_NET_BIND_SERVICE, no writable paths, a syscall filter;
   - it listens on TCP 80, exposed only on the controlled zones' interfaces (ADR-0068);
   - it holds no secrets. It asks the agent over a Unix socket
     (`/run/gencore/portal/agent.sock`, group `gencore-portal`), sending the client address and
     the form fields. The agent looks
     up the MAC and checks the password (secret store or RADIUS). It rate-limits by address
     and by user (5 failures per minute per address, 10 per user), audits logins and grants
     the session.
   - **Pages:** the login page (or "waiting for approval" in `approval` mode, with the
     device's MAC to read to the operator), the result page, and a logout page.
5. **Detection by the operating systems' probes.**
   - For the controlled zones' networks, the resolver answers the probe hostnames with the
     portal's address (the zone interface's own address), using a per-network Unbound tag:
     Android/ChromeOS, Apple, Windows, Firefox, GNOME and KDE (list in
     `render.CaptiveProbeNames`).
   - **Restricted client:** the portal answers the probe with a redirect to its login page, so
     the OS opens its captive-portal window.
   - **Authorized client:** the portal returns the answer each probe expects (204 for Android,
     Apple's "Success" page, Windows' "Microsoft Connect Test", and so on), built in. Detection
     then stays quiet. The portal never fetches from the Internet, so its sandbox needs no
     outbound access.
   - Only names that serve nothing but the probe are answered. `www.apple.com` or
     `www.google.com` would break those sites for authorized clients.
   - A user can also browse to any plain-HTTP address of the appliance. HTTPS is not
     intercepted. Option 114 is left for when the appliance has a trusted certificate (see
     Consequences).

## Threat model (SEC-08)

- **Who reaches it:** every client of a controlled zone, before any authentication, on TCP 80
  of the zone's interface addresses.
- **What it parses:** HTTP requests (Go's net/http, with limits: 8 KiB of headers, 4 KiB form,
  10 s timeouts, 64 connections per address) and the login form. The agent parses the JSON
  the portal sends over a local socket, and RADIUS replies from the configured servers, with
  the Response Authenticator and Message-Authenticator checked.
- **What a compromise yields:** the portal process holds no passwords and no keys. It can ask
  the agent to check credentials, under the same rate limits, and can read nothing on disk
  that is not world-readable. It cannot reach the management namespace.
- **Spoofing:** authorization is by MAC address, resolved to IP addresses for the ACLs. A
  device on the same segment that forges an authorized MAC and address passes, as with every
  MAC-based NAC. FW-14 raises address-conflict and spoofing alerts. 802.1X on the switch is
  the strong answer, and is outside the firewall.
- **Credentials in transit:** the login form is plain HTTP on the local segment (no trusted
  certificate). For guest Wi-Fi that is the norm; for staff, the page recommends the VPN or
  WPA2/3-Enterprise. HTTPS on a configured name is a follow-up.
- **Fuzzing:** `FuzzPortalForm` (the form decoding and the client address handling) and
  `FuzzRADIUSReply`.
- **Login CSRF:** a cross-site form posted to the portal (from another tab of an authorized
  client) is refused by its Origin header, before the agent is asked. Pages carry a strict
  Content-Security-Policy (`default-src 'none'`) and no script.
- **RADIUS answers:** a Response Authenticator and a Message-Authenticator are both required.
  An answer without the latter is ignored (BlastRADIUS, CVE-2024-3596). Requests carry one
  first.

## Verification (2026-12-24)

- **VPP 26.10 (live conformance):**
  - an unknown device in the controlled zone is denied by a rule that would allow it;
  - an approval took effect 98 ms after the resync (the limit is 5 s);
  - revoking it, or approving another device, blocks new connections again.
- **Unbound:** a client of a controlled network got the portal's address for
  `captive.apple.com` and an empty AAAA answer; a client of another network got Apple's real
  addresses; other names resolved normally in the view.
- **FreeRADIUS 3.2:** Accept and Reject both arrive with a Message-Authenticator, so the
  client's requirement holds against a current server.

## Alternatives considered

- **A new VPP node checking source MACs:** stronger against IP spoofing within the segment,
  but it duplicates the ACL plugin and needs a C plugin change. MAC spoofing defeats it
  equally.
- **Approvals as configuration (MAC objects in an "approved" group):**
  - each approval would be a commit;
  - Central pushes would overwrite local approvals (ADR-0023);
  - the apply pipeline is heavier than the few-second target.

  Exemptions stay in configuration.
- **Intercepting all HTTP of restricted clients with DNAT:** the NAT engine cannot translate
  to the appliance's own address from inside. Answering every name with the portal would need
  a per-client resolver view, rebuilt on each login. Probe names cover the operating systems'
  detection, which is what opens the portal.
- **The portal inside the agent** (as the PPPoE notice page is): it would put a parser of
  unauthenticated input in the process that holds every secret. SEC-08 asks for a separate
  process.

## Consequences

- **Follow-ups:**
  - HTTPS for the portal, and DHCP option 114 (RFC 8910), once the appliance can hold a
    publicly trusted certificate (ACME, a later task);
  - idle timeouts for portal sessions (they need per-client traffic counters);
  - vouchers and self-registration (guest Wi-Fi extras) if asked.
- PPPoE login (DP-17) stays the other authenticated path. A PPPoE session's interface is not
  in a controlled zone unless the operator puts it there.

## Addendum 2026-12-27: connections end with the access

Established connections survived a revocation, a sign-out or an expiry (lab 2026-12-24, §2).
ADR-0169 ends them: gdpi cuts the device's flows once the reconcile that restricts it
converges, and keeps its flows with the appliance's own addresses. Checked on the lab
(`tools/lab/access-cut-check.sh`) and in `TestLiveConformanceAccessControl`.
