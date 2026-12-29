# ADR-0130: gfw v2: zone-pair sessions on VPP's SFDP, shadow mode first

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (product owner, via the industry-practice rule), Claude (contractor)

## Context

ADR-0003 planned two stages for the firewall. Stage 1 (ADR-0027) compiles the zone policy
onto VPP's ACL plugin. It works, but it has the costs ADR-0027 records:

- **Sessions are per interface**, so every allowed connection holds two ACL sessions.
- **The destination zone is guessed** from address sets built out of the routing table. A
  route change re-guesses every set.
- **Some features have no place to live:** per-session logging and rule identity (FW-05,
  FW-09), session limits and SYN-flood protection (FW-06), ALGs, and HA session sync
  (AGT-11).

Stage 2 is a Gencore engine on VPP's Session-based Fast Data Path (SFDP). It is part of VPP
26.10 (`src/vnet/sfdp`, Apache-2.0) and was read at that tag. SFDP provides:

- **One session table** of 5-tuple sessions, each owned by a worker, with handoff to the
  owning thread.
- **Tenants.** A packet's tenant comes from an input service: `sfdp_services`'
  interface-input maps an interface to a tenant, and several interfaces may share one.
- **Per-tenant service chains** for each direction: bitmaps of graph nodes the packet visits
  in order. A service may change the chain of its session: drop it, or skip itself from then
  on.
- **Per-tenant timeouts** (embryonic, established, TCP established, security) driven by
  timer wheels, plus a TCP state tracker (`sfdp-tcp-check`).
- **Session dump and kill APIs.**

What SFDP lacks:

- Its NAT service does source NAT to a pool only: no port forwards, static mappings, ALGs or
  port blocks. Our NAT is nat44-ed (ADR-0027, ADR-0065), with all of those.
- Its sample ACL service matches every packet until a permit+reflect, and keeps no rule
  identity.
- It is new and its API may change.

Industry practice is a session-first firewall: Palo Alto, Fortinet, Juniper SRX, Linux
conntrack plus nftables. The policy is looked up once, on the first packet of a connection.
The verdict and the rule are kept in the session, and later packets match the session only.
Vendors replacing an engine run the new one beside the old and compare before they cut over.

## Decision

1. **Zones are SFDP tenants; routing tables are SFDP contexts. gfw builds them.**
   - **A tenant per zone and IP version:** tenant id = 1 + 2 × zone + is_ip6. SFDP has one
     service chain per tenant, but the feature arc to resume differs per IP version, so each
     version's chain ends in its own terminal (§3).
   - **The tenant's context is its routing table**, the same for every zone of a VRF. SFDP's
     session key is the 5-tuple plus the context. On the dev VPP (2026-12-24), a context per
     zone gave each direction of one TCP connection its own embryonic session; replies
     arriving through the other zone did not match. One context per table gave a single
     session in the creator's tenant (the source zone), established with its TCP timeout.
     So the session belongs to the source zone, and its reverse chain handles the replies. A
     zone with interfaces in two tables is refused (problem `dataplane.v2_zone_tables`).
   - **gfw's own input node, `gfw-input-ip4/6`**, on `ip4-unicast` and `ip6-unicast` before
     the ACL plugin and nat44-ed, maps an interface to its zone's tenant and hands the packet
     to `sfdp-lookup`. sfdp_services' interface input does the same, but its plugin exports
     no symbols, so gfw cannot drive it. Unzoned interfaces do not get the feature.
   - **gfw creates the tenants, sets their chains and timeouts, and binds the interfaces.**
     The agent talks to gfw's API only (`gfw_v2_*` in gfw.api 0.2.0), which keeps SFDP's young
     API out of the agent. The chain is `sfdp-l4-lifecycle`, `sfdp-tcp-check`, `gfw-policy`,
     `gfw-continue-ip4|6`. The two SFDP services are looked up by name, since they live in
     another plugin.
   - Timeouts are set per tenant from ADR-0065's `session_timeouts`:
     - TCP established → `tcp-established`;
     - UDP and ICMP → `established`, which is the longer of the two;
     - TCP closing → `security`;
     - embryonic stays at SFDP's 5 s.
2. **A Gencore policy service, `gfw-policy`, in the gfw plugin.** It runs on a session's
   first packet, after `sfdp-tcp-check`:
   - **Source zone:** the session's tenant.
   - **Destination zone:** the egress interface from a FIB lookup in the packet's table,
     mapped to its zone. For the appliance's own addresses (a receive DPO), it is the zone of
     the interface that owns the address, as stage 1 places those addresses in their
     interfaces' zones (ADR-0027 §2). Such connections are counted as "to the appliance".
   - **Rule match:** the zone pair's ACL with the ACL plugin's exported matcher, as gdpi does
     (ADR-0034), one lookup context per pair. The agent compiles each pair's ACL
     (`gc:v2:<src>><dst>`) with the stage-1 compiler, so verdicts compare one to one:
     - first the source zone's protection entries, then the preamble (infrastructure
       traffic);
     - then the enabled rules from the one zone to the other, in policy order, with users and
       network access control applied as stage 1 does;
     - allows are plain permits: the connection is judged once, and `sfdp-tcp-check` refuses
       a TCP session that does not start with a SYN.
   - **No match:** the pair's default action. Inside a zone it is the intra-zone action,
     allow when unset; across zones it is `inter_zone_action`. `reject` counts as deny; v2
     sends no reset yet.
   - **The verdict is kept for the session's life**, in gfw's per-session record indexed by
     SFDP's session index: rule, zone pair, verdict and time.
     - **Allow:** `gfw-policy` takes itself off both directions' chains, so later packets
       never reach it.
     - **Deny, in enforce mode:** both chains become `sfdp-drop`, and the session timer drops
       to the embryonic timeout, so a revoked established session frees its slot within
       seconds.
     - **Every deny** goes into a per-worker ring of the latest 64. `show gfw v2 denied` and
       `gfw_v2_denied_dump` list them.
   - **Policy changes are judged again (rematch, as PAN-OS does after a commit).** A pair,
     zone or mode change puts `gfw-policy` back on every live session's chains. One walk of
     the session table, under the barrier, serves a burst of changes: a process node runs it
     50 ms after the last change. The agent re-sends a pair whose ACL content changed, so an
     edited rule is judged again too. Measured on the dev VPP: revoking an allow stopped an
     established TCP connection mid-stream (3 of 8 lines arrived).
3. **Modes.**
   - **Configuration:** `security.firewall_engine`, appliance config rather than policy. The
     engine is a data-plane choice per appliance, and policy is shared by Central.
     - `v1` is the default.
     - `v2-shadow` also runs gfw v2.
     - Enforcing v2 is not offered in the configuration until the FW-10 cut-over. gfw's API
       and CLI already have the enforce mode, measured on the dev VPP (§2).
   - **Shadow:** stage 1 keeps enforcing. SFDP's chain ends in `gfw-continue-ip4|6`, a
     terminal service that resumes the feature arc after `gfw-input`.
     - The arc position is the buffer's `current_config_index`, which SFDP leaves alone.
     - Feature next-indices belong to the arc node, so the continue nodes are siblings of
       `gfw-input-ip4|6` and share their next-node tables.
     - The ACL plugin, nat44-ed, gdpi and gsteer then run as before. Measured on the dev VPP:
       with a stage-1 ACL denying a port, that port stayed blocked behind `gfw-continue`.
     - `gfw-policy` judges each session without dropping. It counts verdicts and records the
       sessions it would have denied. Where those differ from stage 1, that is the comparison
       evidence for FW-10.
     - **Cost:** one SFDP lookup per packet, and a handoff when the session's owner differs
       from the receiving worker (unverified until measured on hardware, PERF).
   - **Enforce (FW-10):** `gfw-policy` drops denied sessions, and stage 1's ACLs are no longer
     attached. NAT stays nat44-ed after `gfw-continue`. Moving NAT into the session (one
     table, HA export) is FW-09/FW-11's decision; it needs DNAT, static mappings and ALGs,
     which SFDP's NAT does not have.
   - **Without v2:** a VPP whose gfw has no v2 messages leaves the setting unapplied, with a
     warning; v1 enforces alone.
4. **Visibility.** FW-08 delivers counters (`gfw_v2_get`), the denied ring and their origins:
   the rule id of the matching entry, or `default` / `intra:<zone>`. Listing every live session
   with its rule (FW-05's connections from SFDP's session dump plus gfw's record) comes with
   the cut-over.
5. **Out of FW-08:**
   - ALGs, per-session logging records, session limits and HA export (FW-09, FW-06,
     AGT-11);
   - the cut-over and removal of stage 1 (FW-10);
   - the check of the header embedded in ICMP errors (the preamble still lets errors pass).
   IPv6 is in scope: SFDP supports it for lookup and sessions, and gfw builds IPv6 tenants.
   It is not yet measured live.
6. **SFDP is used through its API and service registration only. VPP is not patched.** The
   VPP version stays pinned (`dataplane/VERSIONS`). The live test `TestLiveGfwV2` on the dev
   VPP covers the service chain and its verdicts, and guards upgrades. The dev VPP and the
   appliance load `sfdp_services_plugin.so` (`plugins.allowlist`).

## Alternatives considered

- **Extend stage 1 (ACL plugin) further:** rejected. Rule identity per session, limits and
  session sync need a session table we own.
- **Our own session table in gfw, without SFDP:** rejected. It means redoing what SFDP
  already has upstream (Apache-2.0): handoff, timers, TCP tracking, dump and kill. We would
  also carry that code alone.
- **SFDP's sample ACL service as is:** rejected. It matches per packet until a reflect and
  keeps no rule. We need one lookup per session and the rule in the session.
- **Cut straight to `v2` without a shadow mode:** rejected. The customer runs the appliance
  in production, and vendors compare a new engine against the old one before switching.
- **Move NAT into SFDP in FW-08:** rejected for now. SFDP's NAT has no DNAT or static
  mappings; it would block FW-08 on NAT work that belongs to FW-09/FW-11.

## Consequences

- FW-08 delivers:
  - gfw's input, policy and continue nodes, its per-session records, and the tenants, chains
    and timeouts it builds;
  - gfw.api 0.2.0;
  - the agent's per-zone-pair compile, ops and read-back;
  - the engine setting, the counters and the denied list;
  - unit and live tests.
- FW-10 cuts over after shadow mode has run on the lab and at the site without unexplained
  differences.
- Shadow mode costs a session lookup per packet. Its throughput cost is measured with PERF
  tasks on hardware (unverified until then).
- SFDP's API is young. A VPP upgrade must pass the live tests before it ships.

## Addendum 2026-12-25: SFDP sizing and appliances without SFDP

- **Memory.** SFDP allocates its tables when gfw creates its first tenant. Measured on the dev
  VPP:
  - the default 2^19 sessions took about 180 MB of the main heap;
  - 2^18 sessions took about 92 MB.
  - The appliance's main heap is 1 GB, so the installer and the hwprofile template set
    `sfdp { sessions-log2 18 }`: 262,144 sessions.
  - gfw's own record adds 32 bytes per session (about 80 since it keeps the 5-tuple for the session list).
  - Larger tables, tied to RAM and heap size in the hardware profile, come with the FW-10
    cut-over and PERF measurements.
- **Appliances without SFDP.** The installer now loads `sfdp_services_plugin.so` next to gfw.
  - An appliance installed earlier (the customer's 0.0.2) does not load it until its
    startup.conf is generated again.
  - `gfw_v2_get` reports `sfdp_ready`. When it is false, the agent treats v2 as absent:
    v2-shadow is not applied, a warning is logged, and v1 enforces alone. A missing plugin
    therefore never fails the reconcile.

## Addendum 2026-12-25: SFDP's slow paths

The conformance suite (FW-07), run with gfw v2 in shadow mode, failed three ways: ICMP errors were
lost, ICMPv6 neighbour discovery was lost (so IPv6 broke), and shadow mode changed verdicts.

**Cause.** Every SFDP tenant sends its slow-path packets to `error-drop` by default:

- ICMP errors;
- protocols other than TCP, UDP and ping, which include ICMPv6 neighbour discovery and MLD;
- fragments it would reassemble;
- packets that find the session table full.

SFDP's own ICMP-error node is no alternative: it drops an error whose inner packet has no session,
such as an error about the appliance's own traffic (path-MTU discovery).

**Decision.** gfw sets every slow path of its tenants to its own node, `gfw-sp-ip4/6`:

- the node counts the packet by class (`unjudged_*` in `gfw_v2_get`, `unjudged` in the API);
- it then resumes the feature arc;
- stage 1 decides these packets exactly as it does without v2. This holds in both modes, so v2
  fails safe.
- A full table shows in Policy › Defaults as a warning.

**For FW-10.** Before stage 1 can be removed, each class needs a v2 verdict:

- ICMP errors: judged by the inner packet's session;
- fragments: reassembled;
- other protocols: judged statelessly by the pair's rules;
- a full table: dropped or admitted, by a fail-closed setting.

**Tests.**

- `make conformance-v2`, a CI step in live.yml, runs the whole FW-07 suite with v2 in shadow mode.
  It requires identical verdicts, and that v2 judged the traffic.
- It passes on the dev VPP, IPv6 included.

## Addendum 2026-12-25: port forwards are judged as the connection they become

**Found on the lab** (shadow mode, `docs/lab/2026-12-25-lab-checks.md`): a port forward with no
rule allowing it, which stage 1 refuses, was "allowed by a rule" in v2.

**Cause.** gfw-input runs before nat44-ed, so gfw sees a forwarded connection with its public
destination. That address is the appliance's own (a receive DPO), in the zone of the interface
that owns it, and the pair's preamble admits anything to the appliance. Stage 1 decides a
forward after the translation (the inside interface's output ACL) or, for hairpin connections,
with entries ahead of the preamble (ADR-0028 addendum 2026-12-05).

**Decision.** Each zone pair whose destination zone owns a forward's public address gets the
forward's entries ahead of the preamble, built as stage 1's hairpin entries are: the rules from
the source zone to the zone of the internal address, matched on the public address and port,
then that pair's default. Allows are plain permits. Test `TestGfwV2PortForwards`.

The judgement stays on the pre-NAT tuple, so the session's record names the public address. Moving
NAT into the session (FW-09/FW-11) would judge the translated tuple instead.

## Addendum 2026-12-27: one session id for flows, sessions and captures

**Problem.** gdpi exported its own session id (thread index << 56, then a counter; ADR-0032),
while the session table and the session API (FW-05) use the SFDP session id. The correlator
(TEL-06) could not key a flow record by the firewall's session.

**Decision.**

- gfw exports `gfw_v2_buffer_session_id()`. It reads the SFDP flow index that SFDP's lookup left
  in `b->flow_id`, which survives gdpi's handoff to its own thread. The index is trusted only when
  gfw's record of that session index is the session now there (same `session_id`), was judged,
  and matches the packet's family, protocol and server port. The server port is the one NAT
  leaves alone. The session id is read before and after these checks, so a session that is freed
  or reused on its owning thread meanwhile gives 0.
- gdpi resolves the function by name at init (`vlib_get_plugin_symbol`). It takes the firewall's
  id when it creates a flow, so flow records, DHCP and DNS records and captures carry it.
- SFDP ids are always even: SFDP's counter steps by 2 and the low bit is its direction. gdpi's
  own ids, for flows no gfw v2 session covers (engine v1, interfaces outside zones), are now odd,
  so the two id spaces never collide.
- `show gdpi` counts the flows keyed by the firewall's session.

Test `TestLiveSessionIDs`: in shadow mode a flow's gdpi id equals its gfw v2 session id; with
engine v1 the id is odd.

**Found by the first CI live run with the change (same day).** The test failed: gdpi used its
own id, and `show gdpi` said "gfw plugin not loaded". VPP builds plugins with hidden
visibility, so `dlsym` cannot see a function another plugin did not export. The function is now
`__clib_export`. The plugin build (`Dockerfile.plugins`) checks with `nm -D` that every symbol
resolved this way is exported, so a hidden one fails the build instead of degrading silently.
The test passes on a dev VPP with the rebuilt plugins.

## Addendum 2026-12-29: the TCP check only on TCP sessions

Decision §1's chain changes. A tenant's chain is now `sfdp-l4-lifecycle`, `gfw-policy`,
`gfw-continue-ip4|6`, without `sfdp-tcp-check`.

- **The defect:** `sfdp-tcp-check` parses every packet it sees as TCP. On a UDP session it read
  payload bytes as TCP flags (byte 5 of the payload is where the flags would be) and set the
  session's timer from them. A "FIN" or "RST" there set a 0 s timeout and ended the session at
  once; other values gave the embryonic or the TCP timeout.
  - So whether a UDP session kept its zone's UDP timeout depended on its payload.
  - A UDP flow that sends often hid it: each packet started its timer again.
  - A quiet one lost its session, and its next packet was judged as a new connection. The
    reply direction was then out of state.
  - Found by the session-sync scale test (AGT-11), where one-datagram flows vanished within
    a second. `TestLiveGfwV2UDPTimeout` now checks it.
- **The fix follows SFDP's own design.** `sfdp-l4-lifecycle` adds the TCP check to a session
  when it sees the session is TCP, on the first packet and on both directions' chains. The
  chain's base therefore leaves it out. TCP sessions are tracked as before: the conformance
  suite's TCP cases pass on v2 and v2-shadow.
