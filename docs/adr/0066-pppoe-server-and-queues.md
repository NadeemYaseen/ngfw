# ADR-0066: PPPoE server for LAN users, and queues per client and per PPPoE user

- Status: §1 accepted and implemented (2026-12-09, DP-16); §2 proposed (the session hand-off is
  to be confirmed by a spike on the dev VPP)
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

#### §1 as implemented (2026-12-09)

Details settled while building DP-16 (§1 was still proposed, so it is amended here rather than
superseded):

- **Zones are explicit.** `addresses: ["any"]` needs `zones` (the zones' address sets: subnets
  and routes, ADR-0027 §2); zone `any` is refused. A default of "every zone but the Internet"
  would depend on which zone holds the default route, which changes with the routing. A zone
  that holds the default route gets a warning: its queue would cover every Internet host that
  connects in.
- **`per`: `client` (default), `user`, `shared`.** `user` (one budget per logged-in user over
  all their devices) reuses ADR-0057's per-user budgets.
- **Specificity.** The agent expands targets to IPv4 prefixes; gdpi looks the initiator up
  longest prefix first. Two queues that name exactly the same prefix are refused at commit
  (`dataplane.queue_overlap`), because neither would be more specific. A logged-in user's host
  prefix overrides an address object's identical host prefix, since the user is the more
  specific identity; between two users' queues, the earlier queue wins.
- **Classes.** Each enabled queue is one gdpi class after the rules' classes (1,024 in all). The
  table holds at most 65,536 prefixes; 20,000 program and read back in 0.14 s on the dev VPP.
  gdpi refuses to delete a class a queue still points at, so the agent replaces the table
  before deleting classes. A gdpi without queue messages (before API 0.9.0) is detected on read
  back, and queues are then left out with a warning.
- **Per packet.** A flow looks its queue up again when the table changes. The rule's budget is
  taken first, then the queue's; a packet either budget refuses is dropped. A packet the rule
  passes and the queue drops has used rule tokens; at the rates involved the difference is
  within the 5% tolerance.
- **PPPoE profile targets** come with the PPPoE server (§2, DP-17).
- Measured on the dev VPP, 2 workers, 20 ms RTT (TestLiveQueues): every-client queue 98% of
  the limit both ways; single-client exception 98%; a rule limit under the queue 98%.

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

## Addendum 2026-12-27: queues checked on the lab

`tools/lab/queues-check.sh` (lab doc 2026-12-27) gave every lan client an 8 Mbit/s queue and one
client a 16 Mbit/s exception, with no rule change.

- With 20 ms of delay, the clients reached 94% to 97% of their limits in both directions, alone
  and both at once, in two runs, and never exceeded them.
- The exception took the more specific queue (§1).
- The lab appliance has 2 workers, NAT and virtio.

## Addendum 2026-12-28: IPv6 clients and devices by MAC address

ADR-0170 extends §1:

- The queue table holds IPv6 prefixes and device MAC addresses as well as IPv4 prefixes.
- Each entry carries a rank: user 3, device 2, address 1.
- A flow's queue is the higher-ranked of two entries: its MAC address's entry, if gdpi saw the
  device on-link, and its address's longest prefix. At equal rank the MAC address wins.
- A queue by device (FW-13) therefore limits the device's IPv4 and IPv6 connections together,
  whatever addresses it uses.
- `gdpi_queue_table_set` and `gdpi_queue_details` changed in place (gdpi API 0.16.0).
