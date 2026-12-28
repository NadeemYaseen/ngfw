# ADR-0073: Multi-WAN: links pinned per connection in gdpi, health checks in the agent

- Status: accepted
- Date: 2026-12-11
- Deciders: Claude (contractor team); delivery plan M1 (DP-18, with the ECMP and policy-routing
  parts of DP-06; customer list 2026-12-09)

## Context

The customer wants several Internet links: load balancing by weight, failover, policy routing
(by source, user or device), source NAT per link, and link status on the dashboard. DP-18 asks
for failover within 3 s of loss, weights within 5% over 1000 connections, and connections that
stay on their link.

The renderer already adds routes as multipath, so two default routes of equal preference give
ECMP today. A spike on the dev VPP 26.10 (2026-12-11; three hosts: a LAN client and two ISPs,
nat44-ed output feature on both WANs) measured:

1. **Weights work.** Default route with weights 3 and 1: 295 and 105 of 400 new flows (VPP
   hashes the 5-tuple).
2. **NAT picks the wrong address by default.** With the WAN addresses added as interface
   addresses (`nat44 add interface address`), all 400 flows got link 1's address, including
   the 105 that left by link 2. nat44-ed prefers the egress interface's address only for pool
   addresses bound to the inside VRF (`nat_ed_alloc_addr_and_port`: `a->fib_index ==
   rx_fib_index && a->sw_if_index == tx_sw_if_index`). Interface addresses are added "VRF
   independent". Added as plain pool addresses with `tenant-vrf 0`, they bind to the interface
   that holds them. Then 238 packets left by link 1 and 62 by link 2, each with its own link's
   address, with no exceptions.
3. **A change in the link set moves existing connections.** Link 2 failed:
   - its 105 flows moved to link 1, still carrying link 2's address. They are broken until
     their NAT sessions are removed.

   Link 2 came back:
   - 113 of the 400 flows opened during the outage hashed to link 2 and left by it with link 1's
     address, so they broke.

   nat44-ed in output-feature mode has no per-session egress, and FIB hashing has no memory of
   connections. Commercial SD-WAN keeps a connection on the route and source NAT it started with
   (for example FortiGate's default for SNAT sessions after a route change). Failover may end
   connections on the failed link; recovery must not end connections at all.

## Decision

### 1. Links pinned per connection in gdpi

gdpi already keeps every flow (ADR-0034) and runs on the ip4-unicast arc after the input ACL
and before `ip4-lookup`. It gets a **WAN link table** (up to 8 links) and pins each flow:

- **Which flows are pinned.** On a flow's first packet, gdpi looks the destination up in the
  main FIB. When the match is the default route (the flow goes to the Internet), the flow is
  pinned.
- **Which link it gets:**
  1. the first policy route (§3) the flow matches, whose link is up;
  2. otherwise one of the healthy links of the lowest tier, chosen by a hash of the 5-tuple
     weighted by the links' weights. That is deterministic per connection and needs no
     state between threads.
- **How it is pinned.** Every packet of the pinned flow from its initiator gets
  `sw_if_index[VLIB_TX]` set to the link's FIB table, so `ip4-lookup` routes it in that
  table. Each link has its own table holding a default route via its gateway, with the next
  hop resolved in the main table. Nothing else in the forwarding path changes, and output
  features (ACL, NAT, gdpi output, gshape) run as before.
- **Inbound connections reply by the link they came in on.** A flow that arrived on a link's
  interface (a port forward on link 2) is pinned in the other direction: packets from the
  responder go back out that link. Without this, replies to port forwards on a second link
  leave by the first link with the wrong address. gdpi does not run on NAT outside
  interfaces (ADR-0032), so it first sees such a flow at the output of the inside interface.
  The buffer there still names the interface the packet arrived on, and that interface
  decides. Outbound flows are decided at an input only, because pinning acts at an input.
- **Failover.** When the agent marks a link down, gdpi moves the flows pinned to it to a
  healthy link on their next packet. The agent deletes the NAT sessions holding the failed
  link's address, so those flows get the new link's address. UDP and ICMP flows continue; TCP
  connections end, because the server sees a new address. **Recovery moves nothing:** flows
  keep their link, and only new flows use the recovered one.
- **Without gdpi** (DPI turned off, ADR-0038), links fall back to FIB routes:
  - weights become ECMP path weights and tiers become route preferences;
  - the agent removes a failed link's path;
  - the changes in point 3 of the spike then apply, and the commit warns about it.

### 2. Health checks in the agent

- **Probes.** The agent probes each link with ICMP echo to 1–4 targets (default: the link's
  gateway and 1.1.1.1). It sends them from the data-plane namespace, bound to the link's
  linux-cp interface, with the link's address as source. A per-link routing table and a
  source rule in the namespace keep the probes on their link, through the `hostroute` package
  (DP-14).
- **Down and up.**
  - The link goes **down** when a whole round of probes is lost `down_after` times in a row
    (default 4 rounds of 500 ms, so failover is about 2 s after the loss starts), or when loss
    or latency over the last 20 rounds exceeds its limits (defaults 40% and 800 ms).
  - It comes back **up** after `up_after` good rounds (default 10, 5 s), so a flapping link
    does not flap the traffic.
- **The appliance's own traffic** (DNS resolver, updates, rule feeds) routes in the namespace
  by the best healthy link.
- **Events.** A link going down or up is an event (`wan.link_down` / `wan.link_up`), with
  notifications (ADR-0063) and an audit-independent log line.

### 3. Policy routes

Policy routes are the policy document's `wan_rules`, an ordered list like `nat_rules`: they
match the same address objects and services as firewall rules, and the links are in the
appliance configuration. Each rule has:

- the match: source and destination address objects (including MAC objects, ADR-0072, and
  users through their logins, ADR-0050) and services;
- its link, by name;
- `fallback`: `other_links` (default) or `none`, which drops the flow while the link is down,
  for traffic that must not leave by another ISP.

They compile to a gdpi route ACL in the same way as QoS classes (ADR-0057). gdpi names each
entry's link by the link's table, so routes survive link changes, and the agent reads them
back (`gdpi_wan_route_get`) like every other data-plane object. A rule naming a link that is
not configured is a commit warning, and its traffic is balanced as if the rule's link were
down. Applications are not
a match: gdpi knows a flow's application only after its first packets, when the flow is
already pinned and NAT'd. Routing by application is a later stage (DPI-09 learns applications'
addresses).

### 4. Source NAT per link

- In multi-WAN mode, each link's address is added to the NAT pool with `tenant-vrf 0` (spike
  point 2). When a DHCP or PPPoE link changes address, the agent replaces it.
- Masquerade rules on a zone with several links work unchanged.
- Port forwards may name a link (default: every link of the zone). Replies take the link of
  the connection (§1).

### 5. Model, API and UI

- **Model.** `network.multi_wan.links` in the appliance configuration: name, interface,
  gateway (empty: learned from DHCP or PPPoE), weight 1–100, tier 1–4, monitor targets and
  thresholds. Policy routes are the policy document's `wan_rules` (§3).

  A link's interface must hold the default route's zone (the Internet zone).
- **API.** `GET /api/v1/network/wan-links` returns for each link: state, loss, latency and
  jitter, time of the last change, throughput, and flows pinned.
- **UI.** Network › Multi-WAN: links, rules and live state. The dashboard shows a link card.
  The client page shows the link of each connection.
- **IPv6** is not pinned (gdpi is IPv4 only, ADR-0057 §6). IPv6 default routes follow the tiers
  by route preference, and a failed link's route is removed. NPTv6 and per-link IPv6 prefixes
  are later work.

### 6. Delivery in steps, each tested

1. gdpi link table, pinning and reply symmetry, binary API, counters. Live test with three
   hosts: weights, policy route, failover, recovery that keeps flows, port forward on link 2.
2. Agent model, validation, per-link tables, NAT pool, gdpi programming, FIB fallback without
   gdpi.
3. Health monitor, the namespace routes for probes and own traffic, events.
4. API, UI, dashboard, guide.
5. Lab acceptance: two WANs, failover within 3 s, weights within 5% over 1000 connections,
   sticky connections through a link's recovery.

## Consequences

- Connections stay on their link through recovery, with the right NAT address, and replies to
  port forwards return by the link they arrived on. Plain ECMP cannot do either (spike).
- gdpi becomes part of forwarding for Internet-bound IPv4 flows: a gdpi defect can misroute.
  The live test covers the paths, and DPI off falls back to FIB routes.
- Probes need ICMP sockets in the data-plane namespace. ADR-0069 step A must keep
  `CAP_NET_RAW` for the agent, or use unprivileged ICMP sockets
  (`net.ipv4.ping_group_range`).
- Up to 8 links. Per-link tables take a reserved table-id range (0x47570000 + link index),
  which VRF validation refuses for user VRFs.
- The agent flushes a link table before deleting it. VPP's table delete only drops the API's
  lock on the table. Routes still in it outlive the table and hide the routes of the next
  table that gets the same FIB index (found by the step 1 live test).
- A link table's default route names its gateway without an interface, so it resolves in
  the main table. A next hop attached to an interface that belongs to another table stays
  unresolved, and the link drops everything.

## Alternatives considered

- **FIB ECMP and ABF only, no C:** measured in the spike. It breaks connections on recovery and
  sends replies to port forwards out of the wrong link. It is kept as the fallback without gdpi.
- **A carried patch to nat44-ed** to route existing sessions by their outside address: it
  touches the NAT fast path we do not own, needs a second lookup per packet, and does not
  cover reply symmetry for non-NAT flows.
- **Linux-style marks and policy routing (MikroTik PCC, pf route-to):** VPP has no connection
  marks outside plugins. gdpi's flow table is that mark.

## Addendum 2026-12-11: step 2 (agent model and renderer)

Implementing step 2 settled these details. Where they differ from the text above, they replace
it.

- **Unknown links.** A policy route naming a link that is not configured is refused at commit
  (`pol.wan_rule_link`), like any unknown reference, not a warning.
- **Deleting a link table.** The renderer deletes a link table's routes before the table (its
  diff order), and gdpi's lock keeps the table until gdpi lets the link go. `ip_table_flush` is
  no shortcut, and the agent does not use it: it removes API routes only, and it sets every
  interface of the table administratively down.
- **Table ids** are `0x47570000` plus 16 bits of a hash of the link's name (probing on a
  collision), not its position. A link keeps its table, and so its pinned connections, when
  other links are added, removed or reordered.
- **Masquerade.** Stage-1 NAT has one source NAT rule, which masquerades by one interface of its
  egress zone. With links in that zone, it translates by each link's own address. These
  addresses become pool addresses bound to the main table, read from the configuration or from
  the DHCP lease. Port forwards on a zone with a DHCP link stay refused (they need a static
  address, as before).
- **Zones.** The links' default routes put the Internet (`0.0.0.0/0`) in the links' zone for
  the firewall's zone sets, as a static default route did. Links in two zones are an ambiguous
  zone, refused at commit.
- **Gateways and health.** A link's gateway is the configured one, else the DHCP lease's router,
  else the PPPoE peer. A PPPoE link's table routes through the session: a recursive route via
  the peer would resolve through the main table's default route. A link without an address or
  a gateway is down. Until the monitor (step 3) reports health, the renderer takes it from a
  `WANHealth` hook. A link that goes down loses its path in the main table, and gdpi moves its
  connections.
- **Without gdpi** (VPP's gdpi missing or older, or DPI off), the renderer drops the link tables
  and gdpi state, and keeps only the weighted main-table paths and NAT by link. It logs a
  warning once.
- **The namespace's kernel** holds one default route per metric (tier). Within a tier it keeps
  the heaviest link's route: the kernel refuses two routes of the same prefix and metric. A
  DHCP lease's own default route stays behind at metric 100.

## Addendum 2026-12-11: step 3 (health monitor)

- **Probes keep to their link through the kernel.** Each link with an address and a gateway
  gets two things in the data-plane namespace, mirrored by the agent with its routing protocol
  (247):
  - a kernel table, with the default route via the link's gateway;
  - a source rule `from <link address> lookup <table>` (priority 1000).

  The kernel table has the **id of the link's VPP table**. linux-nl copies every kernel route
  into the VPP table of the same id, creating the table if needed (checked on the dev VPP). So
  a separate id would add a stray VPP table per link. With the same id, the copy lands in the
  link's own table, below the agent's route: lcp-rt has the lower priority. Down links keep
  their table and rule, so their probes see them recover. The rule has a second use: the
  appliance's replies from a link's address (management, VPN on link 2) leave by that link.
- **The prober** is a raw ICMP socket opened in the namespace (the agent runs as root). It is
  bound to the link's interface and address and filtered to echo replies. Each link has its own
  identifier.
- **Judging** follows §2, with these details:
  - a round is lost when no target answers;
  - loss is counted per probe over the last 20 rounds, and needs a full window, so a link
    whose second target stops answering goes down after 10 s at the defaults (50% > 40%);
  - recovery counts rounds whose best round trip is within the latency limit;
  - each change of state starts a new window.

  A link starts **up**: the appliance does not hold traffic back at start-up until each link
  has proven itself. A link without an address or gateway is not probed, and the renderer
  keeps it down.
- **A change** triggers the following, in order:
  1. the event `wan.link_down` or `wan.link_up` on the event bus, carrying the link's status;
  2. a re-render: gdpi's link and the main-table path follow;
  3. on a failure, the removal of the dynamic NAT sessions that hold the link's address.

  The order matters: sessions removed before gdpi moved the flows would be recreated on the
  failed link. Links are reported with the "network" notifications. `GET
  /api/v1/network/wan-links` shows each link as applied, with its health.
- **Dev VPP:** the container now creates the `dataplane` namespace before VPP starts, as the
  appliance does (OS-01). Before this, linux-nl listened in the container's own namespace,
  and no kernel route reached the dev VPP. Running linux-nl exposed a VPP pppoe defect that
  matters for PPPoE links: a redial kept the old session's rewrite on adjacencies a route held
  (VPP patch 0007, `dataplane/patches/README.md`).

## Addendum 2026-12-27: step 5 (lab acceptance)

The acceptance of §6 step 5 passed on the KVM lab (`tools/lab/multiwan-check.sh`; lab doc
2026-12-27), in four runs. The second WAN was a VLAN on the same virtual link.

- **Weights:** a link of weight 3 took 73.3% to 76.3% of 1000 connections (75% +- 5).
- **Failover:** a running UDP flow moved to the other link 2.2 s to 2.5 s after its link was cut
  (within 3 s). New connections took only the healthy link.
- **Stickiness:** TCP connections on the other link ran through the failure and the recovery
  without a break or an address change, and the moved UDP flow did not move back.
- **Recovery:** new connections used both links again.

Not exercised: the failure of the weight-1 link (each run cut the link the UDP flow happened to
use, which was the weight-3 link), a DHCP or PPPoE link, and policy routes over real links.

## Addendum 2026-12-28: IPv6

IPv6 is now pinned, with NPTv6 on the links whose prefix the LANs are not numbered from, when
`network.multi_wan.ipv6_prefix` is set (ADR-0171). Without it, IPv6 behaves as §5 says.
