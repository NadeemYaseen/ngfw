# ADR-0143: The agent removes what linux-cp leaves of withdrawn kernel routes

- Status: accepted
- Date: 2026-12-25
- Deciders: Gencore (product owner), Claude

## Context

The agent mirrors VPP routes into the data-plane namespace's kernel tables, for the
appliance's own traffic (DP-14, `hostroute`, protocol 247). linux-cp copies every kernel route
back into VPP under its own FIB sources, `lcp-rt` and `lcp-rt-dynamic`. That copy normally sits
behind the agent's own route.

The live tests on CI found a defect (2026-12-25): a withdrawn kernel route stays in VPP as a
drop.

- **Cause.** linux-cp adds an attached route (`dev X`, no gateway) with the `attached` entry
  flag. When a FIB source's first add carries a flag, VPP 26.10 starts that source on the entry
  with a special drop path, and the route's own path goes after it
  (`fib_entry_src_api_add`). When the kernel route is deleted, linux-cp removes the route's
  path; the special drop path remains, and so does linux-cp's source.
- **Effect.** Once the agent's own route is gone too, the prefix is a black hole under
  `lcp-rt-dynamic`. Seen with the PPPoE server's pool: after the server was removed,
  100.64.0.0/24 dropped the next use of its addresses. TestLiveCGNAT failed that way after
  TestLivePPPoEServer.
- **In production:** disabling the PPPoE server, changing a pool, or removing a multi-WAN link
  would leave such a black hole.

## Decision

1. **The renderer cleans up at the end of each reconcile.** For every kernel route it withdrew
   in that reconcile, it reads linux-cp's copy in VPP (`ip_route_v2_dump` per linux-cp source,
   which describes routes whose best source is linux-cp's). It waits, at most 2 s, while the
   copy still has a live path, because linux-cp handles kernel messages later, in a process of
   its own. Then it takes linux-cp's source off the copies with nothing but the special drop
   path left (`ip_route_add_del_v2` with that source and no paths).
2. **What counts as live:** a path with a next hop, or with an interface that still exists in
   VPP.
3. **Prefixes left alone:**
   - a copy with an explicit drop path, because the kernel still has a blackhole, unreachable
     or prohibit route for it (an aggregate from FRR, for example);
   - a copy that still has a live path (the kernel routes it another way);
   - prefixes the agent did not withdraw.
4. **Fixing linux-cp itself is a later step.** linux-cp could stop adding attached routes with
   the entry flag (VPP derives it from the path), or delete the source once only the drop path
   is left. That would be a carried VPP patch, which needs a dataplane CI build to test. The
   agent-side cleanup works with every VPP build, so it comes first.

## Alternatives considered

- **Mirror the routes with protocol `kernel`, which linux-cp ignores.** Rejected: `hostroute`
  tells its routes from the system's by protocol 247, and kernel-protocol routes are the
  kernel's own.
- **Turn on the ACL plugin's `reclassify sessions`.** Tried while chasing the related PPPoE
  failure, and rejected: it re-checks established connections against changed ACLs, which
  breaks the documented contract that an established connection survives a policy change
  (`TestLiveConformanceStateful`).
- **Wait before the agent changes interfaces.** Rejected: the copy cannot be judged while the
  agent's own route is the best source, and the drop path is left whatever the timing.

## Consequences

- No black hole is left when the PPPoE server, a pool or a WAN link is removed.
  TestLivePPPoEServer and then TestLiveCGNAT pass on the dataplane CI packages, where CGNAT
  failed before.
- A reconcile that withdrew routes reads linux-cp's routes once more (one source dump, an
  interface dump and a route dump per table). It waits up to 2 s only while linux-cp has not
  yet handled a withdrawal.
- Unit test `TestSettleKernelRoutes`; the live tests cover the PPPoE pool.
- **Follow-up:** the linux-cp patch described in decision 4, and dropping this cleanup once it
  ships.
