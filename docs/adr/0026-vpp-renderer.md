# ADR-0026: VPP renderer: desired-state reconciliation over the binary API

- Status: accepted
- Date: 2026-11-25
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

The agent turns the appliance configuration into engine files for FRR, Kea, Unbound and
strongSwan (ADR-0011). Nothing programs VPP yet, so an appliance cannot forward a packet. AGT-03
is the first stage of that path. Later the firewall and NAT compilers (FW-02, FW-03) build on
it.

VPP state is not a file. It lives in the running process and is lost when VPP restarts. Other
writers touch it too: linux-nl mirrors routes that FRR installs in the `dataplane` namespace, and
DHCP clients add addresses. The renderer has to make VPP match the configuration, find out
whether it still does, and repeat that after every VPP restart. It must not touch state it does
not own.

## Decision

1. **A desired-state model, compiled then reconciled.** The renderer runs in three stages.
   - **Compile:** the appliance configuration and the device port map become a VPP model. The
     model holds interfaces (physical, VLAN sub-interface), MTU, MAC, admin state, VRF tables,
     interface addresses, static routes and linux-cp pairs. Compile is pure Go, and its
     problems use the configuration's JSON Pointers.
   - **Read back:** a dump of VPP is turned into the same model, limited to the objects the
     agent owns (§3).
   - **Diff and apply:** the difference becomes an ordered list of operations. Creates run in
     dependency order: tables, then interfaces and sub-interfaces, then attributes, then
     addresses, then linux-cp pairs, then routes. Deletes run in the reverse order.

   Every stage before apply is unit-tested against a fake data plane. Only a thin adapter talks
   to VPP.
2. **Interfaces are bound through a device-local port map.** Logical names such as `eth1` are
   part of the configuration. Which NIC each name means is hardware, so it sits in `agent.json`
   (`dataplane.ports`), not in the portable document that Central pushes. A port is one of:
   - a DPDK or native device that startup.conf already created and named after the logical name
     (`dev <pci> { name eth1 }`);
   - an `af_packet` host interface that the renderer creates (`host: ens5`), for VMs and the
     virtual lab.

   An interface with no port is a problem at dry run. The management interface is never put in
   VPP.
3. **Ownership.** Every interface the renderer creates or binds carries the VPP tag
   `gc:<logical name>`. Readback looks only at tagged interfaces and at tables in the
   configuration's VRF range. Addresses on owned interfaces belong to the renderer, unless the
   interface uses a DHCP client.

   Routes belong to the renderer only when they come from the API route source. Routes added by
   linux-nl (FRR) or by the DHCP client are left alone. Untagged objects, such as an operator's
   test interface added from the CLI, are never removed.
4. **Fit with the configuration store.**
   - The VPP stage is a `configstore.Applier`, chained before the file engines, because FRR,
     Kea and Unbound bind to the linux-cp interfaces it creates.
   - Dry run compiles and checks the result without touching VPP.
   - Apply reconciles. If it fails, the store re-applies the previous document (existing
     behaviour), and the reconcile toward that document undoes what had been done.
   - A commit while VPP is down fails with `dataplane.unavailable`, so the operator is not told
     that a config is running when it is not.
5. **Re-sync and drift.**
   - On every VPP (re)connect, a `vppconn` hook reconciles the running configuration. A VPP
     restart therefore heals itself.
   - A readback every 60 s compares VPP with the model. A difference is logged and published as
     an event, counted in `gencore_vpp_drift_repairs_total`, and repaired.
   - The last readback and drift result appear in the health checks.
6. **Bindings generated for the exact VPP build.** govpp's bundled binapi targets an upstream
   release. We generate `agent/internal/vppapi` from the `.api.json` files of the VPP packages
   that `dataplane.yml` builds, using the govpp generator pinned in `dataplane/VERSIONS`, and
   commit the output. The connection checks message CRCs, so a mismatch shows up at connect
   time, not as corrupted state. Regenerating is part of the DP-10 upgrade procedure.

## Alternatives considered

- **Pushing VPP CLI (`vppctl exec`) scripts.** This is simple, but it gives no structured
  errors and no readback, and CLI syntax changes between releases without notice. The binary
  API is versioned and CRC-checked.
- **Keeping only a record of what was last applied, with no readback.** It cannot see changes
  made behind the agent's back, and after a VPP restart it believes state exists that is gone.
  Readback costs one dump per object type.
- **Letting linux-nl drive everything from Linux** (configure the taps with iproute2 and let
  VPP follow). linux-nl does not create interfaces, sub-interfaces or tables, and it does not
  handle the firewall and NAT objects that come next. The binary API remains the control path,
  and linux-nl carries only dynamic routes.

## Consequences

- AGT-03 now covers physical interfaces, VLAN sub-interfaces, VRFs, addresses, static routes
  and linux-cp pairs. Bonds and bridges use the same model in a second slice (DP-05).
- FW-02 (ACL) and FW-03 (NAT) are added as further object kinds in the same model and
  reconciler.
- The VPP package build has to keep publishing its `.api.json` files, which the
  `vpp-dev`/`vpp` packages contain. Generated bindings are committed and checked in CI.
- A lab run against real VPP is required before AGT-03 is done. The unit tests use a fake data
  plane.

## Addendum (2026-11-25, first run against VPP 26.10)

Running against the real VPP build made these details explicit. Only the operation order
amends a decision (Decision 1).

- **Route ownership** uses a FIB source that the agent registers, `gencore-static`, at
  priority 15. That is above linux-cp's `lcp-rt` (16.2), so static routes win over dynamic ones,
  as administrative distance 1 would. A floating static route that should lose to BGP or OSPF
  is not possible yet. If it is needed, it moves to FRR staticd.
- **Tables are owned by name** (`gc:table-<id>`). Tables that linux-nl creates are left alone.
- **Readback repeats after apply.** linux-nl opens its netlink socket when the first linux-cp
  pair is created, and the link state it replays can overwrite an MTU set moments earlier.
  Every reconcile therefore reads VPP back and repeats the plan, with up to three short pauses
  (50 ms, 250 ms, 1 s), until VPP matches. Otherwise the commit fails.
- **Operation order puts linux-cp pairs before addresses**, which amends Decision 1. linux-cp
  copies to the host only the addresses added after a pair exists. VPP also
  refuses admin-up on a sub-interface whose parent is down, so a VLAN is up only when its
  parent is.
- **The appliance image must**:
  - create the `dataplane` network namespace before VPP starts;
  - load `tap_plugin.so`, which linux-cp needs in 26.10;
  - tolerate the vpp package's sysctl postinst in unprivileged image builds.

## Addendum (2026-12-04, routes for the appliance's own traffic, DP-14)

**Problem.** The renderer programs static routes, and the PPPoE default route (ADR-0051), into
VPP only. Services that run in the `dataplane` namespace (the DNS resolver's upstream queries,
NTP, RADIUS and syslog to servers behind a router) use that namespace's kernel routing table,
which linux-cp fills with connected prefixes only. They therefore reach nothing beyond a
connected subnet, on any WAN. VPP's DHCP client route has the same gap. Found on the dev VPP
while building DP-13.

**Decision.** The agent mirrors the routes it owns into the namespace's main kernel table:

1. **What:** every route of VPP table 0 that the renderer owns (static routes, the PPPoE
   default route), and the default route of a DHCP client lease, after each reconcile and
   resync. Routes of other tables are not mirrored: no local service runs in a VRF. Each path
   becomes one kernel route: `via <next hop> dev <interface> onlink` when both are given (the
   interface name is the linux-cp host name, the logical name), `dev <interface>` for an
   interface route, `via <next hop>` for a next hop alone, and a blackhole for a blackhole.
   The kernel metric is the route's preference, so a lower one wins as in VPP and the routes
   win over FRR's (metric 20).
2. **Ownership:** the routes carry their own routing protocol number, **247**, registered as
   `gencore` in `/etc/iproute2/rt_protos.d/gencore.conf`. The agent adds and deletes only routes
   with that protocol in the main table. Kernel and FRR routes are left alone.
3. **linux-cp copies them back into VPP** (it skips only `proto kernel` routes), under its
   `lcp-rt` source. Those copies lose to the agent's own routes (FIB source priority 15 against
   16.2) and carry the same paths, so forwarding is unchanged. Tagging the routes `proto kernel`
   would avoid the copy but make them indistinguishable from the kernel's connected routes, so
   ownership could not be kept. Deletes remove the kernel route first, adds come after VPP's.
4. **Failure is not a commit failure.** A kernel route can fail while its interface's host side
   is still being created, or when a next hop alone is not reachable yet. The mirror logs it,
   keeps it in the renderer's status, and retries on every resync; VPP's forwarding does not
   depend on it.
5. **Implementation:** `vishvananda/netlink` (Apache-2.0, registered) in the namespace through a
   handle, without switching the agent's threads.

**Alternatives considered.** Running the appliance's services on VPP's host stack (a different
socket API for third-party engines; not viable). A single default route only (local services
also need the routes to internal networks behind other routers). Programming routes in the
kernel and letting linux-cp put them in VPP (loses route ownership and the FIB source priority
of the agent's routes, see the 2026-11-25 addendum).
