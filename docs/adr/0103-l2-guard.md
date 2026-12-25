# ADR-0103: L2 guard: ARP-spoofing, address-conflict and loop alerts from data-plane state

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)

## Context

FW-14 (customer list 2026-12-09) asks for alerts on:

- ARP spoofing, with impersonation of the gateway as critical;
- IP-address conflicts, checked against DHCP leases and history;
- loops, seen as broadcast storms and MAC flapping on bridges.

Acceptance: arpspoof and a bridged loop in the lab raise alerts within 5 s.

How others do it:

- Switches do dynamic ARP inspection, checked against the DHCP-snooping table, and storm control
  per port.
- arpwatch and XArp watch IP-to-MAC pairs for "flip flop" and "changed ethernet address".
- Firewalls (FortiGate, Palo Alto) log ARP conflicts and gratuitous ARP claiming their own
  addresses.

The appliance is the LAN's gateway. It sees:

- the ARP/ND traffic addressed to it, through VPP's neighbour table;
- the ARP packets that claim one of its addresses;
- every frame on its bridges.

What VPP 26.06 offers, verified on the dev data plane:

- **The neighbour table** (`ip_neighbor_dump`). A forged ARP reply rewrites the entry of the
  address it names, so a poisoning attempt changes the MAC the appliance holds for a client.
- **`/err/arp-reply/l3_src_address_is_local`** counts ARP packets whose sender address is one
  of the appliance's own: gratuitous requests, replies and requests alike. That is gateway
  impersonation on the LAN.
- **`/err/l2-learn/L2 mac moves`** counts MACs learned on a bridge port other than the one they
  were on. A loop makes it climb fast.
- **Per-port broadcast counters** (`/if/rx-broadcast`) are filled only where "detailed
  interface stats" are enabled (`collect_detailed_interface_stats`). This adds the
  `stats-collect-rx/tx` features on the port.
  - Enabling is **not idempotent**: a second enable adds the features again and counts every
    packet twice (measured: 619k counted for 226k received).
- **The error counters are symlinks** into the node error vector. GoVPP 0.13's cached stats
  directory (`StatsConnection.GetErrorStats`) never refreshes symlinked entries:
  - `UpdateDir` compares the directory type (symlink) with the data type and skips them;
  - so every error counter stayed at its first reading for the agent's lifetime;
  - this includes the `gencore_vpp_errors_total` metrics.

## Decision

1. **A new agent component, `l2guard`**, polls every 2 s:
   - the dynamic neighbour entries;
   - the two error counters;
   - the broadcast counters of the LAN-side data ports.

   It raises seven kinds of alert:

   | Kind | Severity | When |
   | --- | --- | --- |
   | `mac_changed` | warning | an address answers from another MAC |
   | `flip_flop` | critical | an address returns to the MAC it had less than 10 min ago: two hosts answer for it |
   | `gateway_changed` | critical | the next hop of a static route or Internet link, or an address listed as protected, changed MAC |
   | `lease_conflict` | warning | the table's MAC for an address differs from the MAC its active DHCP lease names |
   | `own_address` | critical | any ARP packet claims one of the appliance's addresses |
   | `broadcast_storm` | critical | a port receives more broadcast per second than `storm_pps` (default 2000) |
   | `mac_flapping` | critical | bridge MAC moves per second exceed `mac_moves` (default 20) |

2. **Alert repetition and rate measurement:**
   - each kind and object is held down for 5 min, so an ongoing spoof or storm is repeated
     every 5 min, not every poll;
   - rates are measured over at least 1 s;
   - a reset counter (VPP restart) is a new baseline, not an alert.
3. **Where alerts go:**
   - the ClickHouse table `l2_events` (migration 009, kept 180 days, like IDS alerts);
   - the event stream (`security.l2`);
   - syslog (kind `l2`);
   - mail: a new notification event `l2`, critical alerts only;
   - `GET /api/v1/analytics/l2-events` and a card on the Threats page.
4. **Detailed interface stats** are turned on for the data ports that are not directly in a
   source-NAT outside zone, the ISP side.
   - The agent reads the port's feature list before enabling, so it enables exactly once.
   - It checks again every 30 s and after a reconnect, which covers re-created ports and VPP
     restarts.
5. **Error counters are read by a fresh `DumpStats`** through the raw stats adapter, for the
   guard and for the Prometheus snapshot alike. This is our workaround for the GoVPP caching
   defect; no GoVPP patch is carried.
6. **Configuration:** `security.l2_guard`:
   - `disabled`;
   - `storm_pps`;
   - `mac_moves`;
   - `protected`, a list of addresses.

   It is on by default and only raises alerts. It is edited in **Policy › Profiles**.
7. **Blocking a spoofing MAC** (the "optional block" in FW-14) is not part of this decision. An
   automatic L2 block reacting to a forged frame can be turned against the victim, because the
   attacker chooses the MAC. Blocking stays manual, through the existing MAC objects and rules
   (FW-13), until a design with a confirmation step is decided.

## Alternatives considered

- **Sniffing ARP on the host** (arpwatch-style, through a span to Linux):
  - needs a copy of every ARP frame out of the data plane;
  - is GPL software in the arpwatch case;
  - rejected while VPP's own state answers the same questions.
- **A VPP plugin that inspects every ARP frame:** more precise, because it sees the claims made
  to other hosts when they are broadcast. It is more data-plane code, so it is kept for later if
  the lab shows misses.
- **Storm detection from total packet rates:** cannot tell a busy link from a storm. Rejected.
- **Fixing GoVPP upstream:** patches are carried, not submitted (project rule). The fresh dump
  avoids carrying a patch at all.

## Consequences

- Verified live, by `TestLiveL2Guard` against the dev VPP with 2 workers. Each alert came at the
  first poll after the frames, about 1 s and well within 5 s:
  - a forged ARP reply (`mac_changed`);
  - the victim's own ARP putting it back (`flip_flop`);
  - a gratuitous ARP for the appliance's address (`own_address`);
  - a broadcast flood (`broadcast_storm`, about 200k pps);
  - one MAC alternating between two bridge ports (`mac_flapping`).
- `l2_events` is a new table on appliances and in Central (the ingest allow-list); migration 009
  creates it.
- Detailed interface stats add a feature node on the LAN ports' receive and transmit paths. Its
  cost is **not measured** yet (PERF-04). Until it is, the throughput impact is unverified.
  `l2_guard.disabled` stops the guard from enabling the stats on ports it has not reached yet.
  Turning them off on ports already enabled is not implemented.
- `gencore_vpp_errors_total` now reports current values; before this change it was frozen at the
  agent's first scrape.
- Limits:
  - the guard sees only what reaches the appliance. A spoofer that sends unicast replies to one
    victim, and never to the appliance, is invisible unless the victim's ARP entry for the
    appliance changes the traffic the appliance sees;
  - IPv6 ND has no own-address counter in VPP, so only ND-table MAC changes are covered for
    IPv6.
