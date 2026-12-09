# ADR-0066: PPPoE server for LAN users, and queues per client and per PPPoE user

- Status: proposed (the session hand-off in §2 is to be confirmed by a spike on the dev VPP)
- Date: 2026-12-09
- Deciders: Claude (contractor team), product owner (feature scope, 2026-12-09)

## Context

The customer asked (2026-12-08/09) for:

1. **Queues**: a bandwidth limit per client, set up in one place, as MikroTik's simple queues.
   Today it takes a bandwidth profile with "each client address" plus that profile on the
   LAN-to-Internet rule (ADR-0057). That works but is spread over two pages, and a single
   client's own limit needs a copy of the rule.
2. **PPPoE server**: "as MikroTik". LAN users either get an address by DHCP, or dial PPPoE from
   their machine. The operator creates PPPoE profiles (rate limit, address pool, DNS) and a
   user name and password per user. Each session gets its profile's queue.

The appliance dials PPPoE on its WAN (DP-13, ADR-0051) with VPP's pppoe plugin and `pppd`; it
has no access-concentrator role.

## Decision

### 1. Queues are their own policy objects, enforced by gdpi per client

- `policy.queues[]`: name, **target** (`any` = every client, address objects, users, or
  PPPoE profiles), source zones (default: all except Internet zones), download and upload
  kbit/s, and **per** `client` (each target address its own budget, the usual case) or
  `shared` (one budget for the target).
- The **most specific** queue matching a connection's initiator applies: a single address
  over a network, a network over a PPPoE profile, a profile over `any` (MikroTik checks queues
  in list order; the product orders by specificity so a new exception cannot hide behind the
  general queue). A rule's bandwidth profile (ADR-0057), when set, applies on top: both
  budgets are spent.
- Enforcement: gdpi resolves a new flow's queue from its initiator address (an LPM table the
  agent programs, plus the PPPoE session table for profile targets) into the same token
  buckets as ADR-0057, so no firewall rule changes. A flow then holds up to two classes (rule
  and queue).
- UI: **Policy › Queues**: one table with each queue, its limits and, live, the clients in it
  with their current rates (ADR-0064 §2).

### 2. PPPoE server: VPP's pppoe plugin in the data path, `pppoe-server` and `pppd` for control

- VPP's pppoe plugin does what the plugin was built for, access concentrator. A control-plane
  TAP receives discovery (PADI/PADR/PADT) and session control (LCP, PAP/CHAP, IPCP). Data
  frames of established sessions are decapsulated and routed in VPP, and the replies are
  encapsulated on the way back.
- Control plane: `pppoe-server` (rp-pppoe 4.0, Debian `pppoe`) on that TAP in the data-plane
  namespace, spawning `pppd` 2.5.2 per session. Both are GPL-2.0, run as separate processes
  and are not linked (license policy). User names and passwords come from the agent (a
  `chap-secrets` file it renders from secret-store references) or from RADIUS (ADR-0050
  sources).
- Session hand-off: pppd's `ip-up` and `ip-down` hooks report the session (ID, client MAC,
  assigned address, user name) to the agent over a unix socket. The agent adds and removes the
  VPP session (`pppoe_add_del_session`), so data bypasses the kernel, and resolves the user's
  profile into a queue. **To be proven by the spike:** the session ID and MAC reach the hook,
  and LCP echoes still reach pppd once VPP holds the session.
- Configuration `network.pppoe_server[]`: interface (one or more LAN interfaces or VLANs), the
  service name, MTU 1492, the authentication (PAP, CHAP, MS-CHAPv2), the appliance's address
  on the sessions, and the zone the sessions join. `network.pppoe_profiles[]`: name, address
  pool, DNS servers, download and upload kbit/s (a queue with the profile as target).
  `network.pppoe_users[]`: name, password (`secret://`), profile, optional static address,
  disabled.
- Sessions are addresses in the profile's pool, routed in VPP, in the server's zone. Firewall,
  NAT, DPI, flow records and Clients treat them as any LAN client, with the PPPoE user name as
  the client's user (identity, TEL-05).
- UI: **Network › PPPoE server** (servers, profiles, users, active sessions with
  disconnect), like MikroTik's PPP › Secrets/Profiles/Active.

## Order of work

1. Queues (§1), which DHCP clients need now and PPPoE builds on.
2. Spike on the dev VPP: `pppoe-server` and `pppd` on the control TAP, a client in a
   namespace dialling it, the hook hand-off, data through VPP. This settles §2.
3. PPPoE server, profiles, users, sessions, UI, guide, then the lab with real clients
   (Windows, Linux, MikroTik as client).

## Consequences

- One place for per-client limits. Rule bandwidth profiles stay for per-application limits.
- The appliance becomes an access server for small ISPs and campuses: session scale (VPP
  holds sessions in a hash, pppd is one process per session) to be measured. A few thousand
  sessions are expected to be fine; beyond that, accel-ppp built from source would replace
  pppd (also GPL as a separate process).
- IPv6 over PPPoE (IPV6CP, DHCPv6-PD) is out of the first version.

## Alternatives considered

- **Queues as copies of firewall rules** (a rule per limited client): the copies drift when
  the general rule changes, and rule order becomes the operator's problem.
- **Kernel PPPoE (`pppoe-server -k`)**: data would go through the Linux kernel, outside VPP's
  firewall, DPI and NAT, and at a fraction of the speed.
- **accel-ppp from the start**: not in Debian (we would build and patch it), and its value
  (thousands of sessions, IPoE) is not needed for the first customer.
