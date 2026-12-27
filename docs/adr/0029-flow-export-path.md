# ADR-0029: Flow export from VPP to the agent collector

- Status: accepted
- Date: 2026-11-25
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

The IPFIX design (`docs/plan/06-ipfix-design.md` §3) chose to export VPP flowprobe records over a
link into the `dataplane` netns, where the agent's collector (TEL-03) listens. The design
proposed a loopback paired by linux-cp, and flowprobe on receive and transmit of every zone
interface, with the agent removing duplicates. Building it against VPP 26.10, with the
firewall (ADR-0027) and NAT (ADR-0028) in place, showed that several of those assumptions
did not hold:

- **Loopback paired by linux-cp.** linux-cp mirrors the VPP address onto the tap, so collector
  and exporter share one address. VPP drops its own export as "spoofed local-address". Punting
  the UDP port did not help.
- **One flowprobe variant per interface.** Adding IPv6 after IPv4 on the same interface is
  refused with "entry already exists".
- **NAT changes what each observation point sees.**
  - On the NAT outside interface: transmit records have the translated source, and receive
    records have the public destination.
  - On the inside interface: both directions carry the inside addresses.
- **Templates arrive late.** VPP sends templates on its timer (20 s), so the first data after a
  start arrives before any template and cannot be decoded.

## Decision

1. **Export link: a dedicated VPP TAP** (`gc:export`, tap id 4090).
   - VPP's end is 169.254.255.1/30, in the reserved table `0xfffffff0`. Export can therefore
     never leave by a customer interface.
   - The host end is `gc-ipfix`, 169.254.255.2/30, in the `dataplane` netns.
   - The exporter sends from .1 to .2:4739 with path MTU 1450 and a 20 s template interval.
   - The agent binds its collector inside that netns: it switches into the namespace on a
     locked OS thread just long enough to bind, and the socket keeps the namespace.
2. **Observation points.** flowprobe runs on receive and transmit of every data-plane
   interface except NAT outside interfaces. Two consequences:
   - Every forwarded packet is recorded with inside addresses: uploads at the inside receive
     point, downloads at the inside transmit point after reverse NAT.
   - A packet between two observed interfaces is recorded twice. The collector drops the
     transmit record when its ingress interface is observed. The renderer publishes the
     observed set (`Renderer.Observed`).
3. **Packets that arrive before their template are held, then decoded again.**
   - The collector keeps up to 64 such packets for up to 60 s, and only packets in which nothing
     at all could be decoded, so no record is counted twice.
   - When a template arrives, it decodes them again.
4. **IPv4 flows only in stage 1.** One flowprobe variant per interface means IPv6 needs the
   `l2` variant, with L3 and L4 record fields. That is a follow-up with its own measurement.
5. **Timers come from `agent.json`** (`dataplane.flows.active/passive`; default 60 s / 300 s,
   the Virtual tier from design 06 §6). flowprobe refuses a timer change while any interface has
   the feature, so the reconciler removes all features, sets the timers and adds them back.
6. **Flow rows use logical names.** VPP interface indexes are resolved to logical names from the
   renderer's read-back. "No interface" (a receive record has no egress yet) becomes empty.

## Alternatives considered

- **A loopback paired by linux-cp (design 06 option A as written).** Measured not to work:
  exporter and collector end up sharing one address.
- **Receive only on every interface.** Downloads through NAT would carry the public
  destination, and per-client analytics would lose the inside host.
- **Shortening the template interval** instead of holding packets. That only narrows the loss
  window and costs template traffic all the time.

## Consequences

- The design 06 §3 table describes the loopback option. This ADR records the change, and design
  06 links to it.
- Rows are written about one template interval after a fresh start. After that, the delay is the
  passive timer plus the batch flush.
- IPv6 flow visibility is open. The appliance validator does not warn about it yet.

## Addendum (2026-11-25, first run against real ClickHouse)

Checking the analytics pages against Demo A traffic found three gaps. They are addressed as
follows; Decisions 1–6 are unchanged.

- **§7. The collector sets `direction` by initiator.**
  - flowprobe's flowDirection only says where a record was observed (ingress or egress), and
    design 06 had mapped it to `fwd`/`rev`. Correlation then took a published server's reply as
    the session's initiator.
  - The collector now processes each message's flow records in flow-start order. The tuple of
    a connection seen first is `fwd`, and its reverse is `rev`. The entry lives for the context
    TTL and is capped like the context table.
  - Gencore session context (FW-08) will replace this rule when it exists.
- **§8. Flow rows carry zones.** `in_zone`/`out_zone` come from the renderer's last applied
  interface-to-zone map, unless session context provides them. Correlation takes each session
  zone from whichever direction has it, because an ingress-only record has no egress zone.
- **§9. "Client" means initiator.** Client analytics follow the correlation engine: the client is
  the side that opened the connection. The Internet host of a port-forwarded connection is
  therefore a client in the top-clients list, and the LAN server is its destination.

## Addendum 2026-12-07: flowprobe kept VPP's main thread busy (patch 0005)

The release tests of 0.0.2 found VPP's main thread 93% busy on the lab appliance, once gsteer no
longer polled there (ADR-0035 addendum of the same day).

- **Cause:** a defect in flowprobe's timer process (VPP 26.10). It picks a 100 µs sleep when
  `expired_passive_per_worker[i] > 0`, which tests the vector's pointer, not its length. A
  worker's vector stays allocated after its first expired flow, so from then on the process woke
  about 10 000 times a second and the main thread never slept. It also let the last worker
  decide for all.
- **Decision:** we carry `dataplane/patches/0005-flowprobe-poll-fast-only-while-expired-flows-pending.patch`.
  The process sleeps 100 µs while any worker has expired flows left to walk, and 100 ms
  otherwise. Every appliance exports flows, so every appliance had this.
- **Measured** on the dev VPP with flow export on and flows expired: the main thread was 100%
  busy with the stock plugin and 4% with the patched one, at 1 worker. With 2 workers the stock
  plugin showed it only when the last worker had expired flows, as on the lab appliance.

## Addendum 2026-12-27: IPv6 flows (patch 0015)

§4 is replaced. Every observed interface now records IPv4 and IPv6 flows, with flowprobe's
`ip4` and `ip6` variants together.

- **Why not the `l2` variant:** it sits on `device-input` and `interface-output`, ahead of
  ethernet-input and after every IP feature. Its records would show the outside addresses of
  NAT'd traffic and count frames the firewall drops. The `ip4` records sit where §1 to §3
  measured them: inside addresses, each direction once. The two families' records must mean
  the same thing.
- **Patch 0015** lifts flowprobe's one-variant-per-interface rule, which was bookkeeping
  only: the ip4 and ip6 nodes are on different arcs. `l2` is still refused next to them.
  The patch also fixes a stock bug: the ip4 and ip6 variants shared one template slot, so with
  both in use, one family's records went out under the other's template.
- **Agent:** an interface counts as observed when both variants are on. One variant alone is
  completed, or removed when the interface is no longer observed. The collector already decoded
  IPv6 flow records, and `gencore.flows` stores both families.
- **Verified** out of tree on the dev VPP (flowprobe built from v26.10 with 0005 and 0015):
  `TestLiveFlowRecordsBothFamilies` sends a TCP connection of each family through the firewall.
  The records decode under two templates, with the right addresses and ports, and the IPv6
  record is 20 bytes per packet longer.
