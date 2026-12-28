# ADR-0140: CGNAT with deterministic port blocks on VPP det44 (FW-11)

- Status: accepted
- Date: 2026-12-25
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

FW-11 asks for carrier-grade NAT:

- port-block allocation per subscriber;
- per-subscriber session and port limits;
- block allocation logging (RFC 8158);
- the RFC 6598 shared space (100.64.0.0/10) as the usual subscriber range;
- a sizing guide.

ADR-0028 put all NAT on nat44-ed. This ADR chooses the mechanism CGNAT runs on.

### Industry practice

- **RFC 6888** (CGN requirements) asks for:
  - endpoint-independent mapping and paired pooling (REQ-1, REQ-2): one subscriber keeps one
    public address;
  - limits per subscriber on ports and sessions (REQ-3, REQ-4);
  - logging that lets an operator name the subscriber behind a public address and port at a
    given time.
- **Two ways to make that log affordable:**
  - **Port-block allocation (PBA).** A subscriber gets blocks of ports on demand and one record
    per block (RFC 8158 natEvent 16 and 17, "port block allocation" and "de-allocation", with
    portRangeStart and portRangeEnd).
  - **Deterministic NAT (RFC 7422).** The subscriber → (address, port range) map is computed
    from the configuration. No per-connection or per-block record exists. The CGN "MUST
    generate a record any time such variables are changed" (§3), and logs only blocks it assigns
    dynamically (§2 step 4).
- **What vendors do.** Juniper MX/SRX ("deterministic NAPT"), Cisco ASR/CGv6 (deterministic
  mode), A10 Thunder CGN ("Fixed-NAT") and F5 BIG-IP CGNAT offer both. Deterministic mapping is
  chosen where log volume and lookup cost matter most (abuse desks, lawful requests). The
  answer is a calculation rather than a search over months of records. PBA is chosen where
  the pool is too small for fixed shares.

### Measured on our VPP 26.10

Measured on the dev VPP, with the API files of the 26.10 packages and the v26.10 sources of
`src/plugins/nat` (read):

- **nat44-ed has no port blocks and no per-subscriber limit.**
  - Its API (nat44_ed 5.5.0) has no port-allocation algorithm, block size or per-user quota
    message. Ports are taken one at a time per session from the whole range.
  - The only limit is `nat44_set_session_limit`, per thread and VRF (ADR-0028 addendum
    2026-12-25 §4).
  - nat44-ei's `nat44_ei_set_addr_and_port_alloc_alg` (port-range, MAP-E PSID) sets one range
    for all users, not a block per user. nat44-ei is also endpoint-independent and cannot run
    beside nat44-ed on our interfaces.
  - PBA on nat44-ed would be a large carried patch to `nat_ed_alloc_addr_and_port`, its session
    tables and its IPFIX logger. Every session would still be logged (natEvent 4 and 5) unless
    that logging were patched out as well.
- **det44 is deterministic NAT, RFC 7422** (`det44_plugin.so`, in the vpp-plugin-core package
  we already ship).
  - `det44_add_del_map` maps an inside prefix /i onto an outside prefix /o. The sharing ratio
    is 2^(o−i) subscribers per address, and each gets (65535 − 1023) / ratio ports from 1024
    (`det44.c`, `snat_det_forward`).
  - *Measured:* 100.64.0.0/24 onto 203.0.113.0/28 gives ratio 16 and 4032 ports.
    - `det44 forward 100.64.0.10` = 203.0.113.0:41344–45375;
    - `det44 forward 100.64.0.11` = 203.0.113.0:45376–49407;
    - sessions of the two stayed inside their own blocks;
    - `det44 reverse 203.0.113.0:5100` = 100.64.0.1.
  - A /18 onto a /22 (16,384 subscribers): the 10,000th subscriber, 100.64.39.16, maps to
    198.51.98.113:1024–5055, the same as our computation.
  - **The session limit is fixed at 1000 per subscriber** (`DET44_SES_PER_USER`, compile time).
    The table is preallocated per subscriber. *Measured:* 1100 UDP flows from one subscriber
    left exactly 1000 sessions. Beyond that det44 answers ICMP host unreachable and calls
    `nat_ipfix_logging_max_entries_per_user`, an RFC 8158 "quota exceeded" event (natEvent 13,
    natQuotaExceededEvent 3) that our collector already decodes (TEL-12).
  - **Memory:** about 23 KB of the main heap per subscriber. *Measured:* a /18 took 375 MB.
    On a VPP with a 512 MB heap it crashed VPP, out of memory.
  - **det44 uses fixed inside and outside interface roles** (in2out on the inside interface's
    input, out2in on the outside interface's input), not nat44-ed's output feature. A CGNAT
    deployment has those roles anyway: subscriber side and uplink.
- **But det44 as shipped works only on interfaces that carry nothing else** (*measured*,
  packet traces):
  - in2out drops TCP/UDP from any source without a mapping ("no translation");
  - in2out translates a subscriber's traffic to the router's own address, and ip4-local then
    drops it as spoofed;
  - out2in drops every TCP/UDP packet not addressed to a det44 address, so BGP, IKE,
    WireGuard and management to the WAN address die;
  - both nodes answer TTL-1 packets for the router with time-exceeded (the problem of patch
    0001);
  - translated packets jump to ip4-lookup and skip the rest of the feature arc (flowprobe,
    gdpi, gsteer, gfw v2's after-NAT node).

## Decision

1. **CGNAT runs on det44, deterministic per RFC 7422.** It has no dynamic blocks:
   - The block size follows from the two prefixes. A subscriber's block is a fixed share of
     one pool address, so paired pooling and endpoint-independent mapping hold by construction.
   - The mapping is the log: zero records per connection and zero per block.
   - We do not build port-block allocation on nat44-ed. VPP has none, and it would be a large
     patch that still needs logging for every block.
2. **VPP patch 0010 (`det44-pass-untranslated-traffic`)** makes det44 safe on shared
   interfaces:
   - in2out passes untranslated, to the next feature:
     - sources without a mapping;
     - packets without a session that are for a local address or do not leave by the det44
       outside interface (the FIB lookup is done only for packets without a session);
   - out2in passes packets not addressed to a det44 address;
   - the TTL-1 check applies to translated packets only;
   - both nodes continue on the feature arc;
   - det44-in2out runs after gfw-input-ip4, gdpi, flowprobe and gsteer, and det44-out2in runs
     before gfw-input-ip4-nat, gdpi, flowprobe and gsteer. Firewall, DPI, flow export and IPS
     therefore see the subscriber's own address in both directions, as with nat44-ed's output
     feature.
   - *Verified out of tree on the dev VPP:* traces, feature order and `TestLiveCGNAT`. It is
     built in CI with the other patches.
3. **Model.** NAT rule type `cgnat`:
   - `match.from_zone` is the subscriber zone and `match.to_zone` the outside zone;
   - `match.src` is the subscribers and `translate.pool` the pool, each a prefix object of one
     IPv4 prefix;
   - `cgnat.ports_per_subscriber` is optional. It is a check value: it must equal the block size
     the prefixes give, and the validator names the pool size that would give it;
   - `cgnat.session_limit` is 1 to 1000, default 1000.

   **Refused** by the policy validator:
   - a pool larger than the subscriber prefix;
   - more than 1024 subscribers per address (fewer than 63 ports each);
   - more than 16,384 subscribers in all;
   - overlapping subscriber prefixes or pools;
   - match.dst, a service, or any other translate field.

   **Refused** by the compiler:
   - an outside zone with more than one interface (det44 publishes the pool's FIB entries on
     one outside interface);
   - different outside interfaces for different rules;
   - an interface that is both a CGNAT interface and a nat44-ed interface (they would
     translate twice);
   - an interface in both roles;
   - a pool holding an appliance address or lying in another zone;
   - interfaces outside the default VRF.
4. **Limits.**
   - **Ports per subscriber:** the block, enforced by det44 (it searches free ports only in the
     subscriber's block).
   - **Sessions:** det44's own 1000. A lower `session_limit` becomes the subscriber zone's
     per-source limit in gfw v2 (`max_sessions_per_source`, ADR-0134), the lower of the two when
     the zone has its own. As with flood protection, gfw v2 then runs in at least shadow mode,
     and the limit is enforced in both modes. *Measured:* with 100, 300 UDP flows from one
     subscriber left 100 det44 sessions. The limit covers every source in the zone, which in a
     subscriber zone means the subscribers.
5. **Integration.**
   - The pools join the appliance's own addresses, as nat44-ed pools do, so stage 1's preamble
     admits the replies.
   - With gfw v2, the det44 outside interface is judged after NAT (`after_nat`, ADR-0139) and
     the inside interfaces before.
   - CGNAT inside interfaces get no nat44-ed hairpin feature. A subscriber reaching a port
     forward by its public address is not supported on them.
   - Session timeouts follow `defaults.session_timeouts` (`det44_set_timeouts`).
   - The agent owns det44's interfaces and mappings, reads them back (`det44_interface_dump`,
     `det44_map_dump`) and treats det44 as enabled once it holds an object. Like nat44-ed, det44
     is never disabled.
6. **Logging (RFC 7422 §3).** Every mapping added or removed in VPP writes an audit entry,
   `nat.cgnat_mapping_added` or `nat.cgnat_mapping_removed`. The audit log is hash-chained and
   forwarded to syslog. The entry holds:
   - the inside prefix and mask;
   - the outside prefix and mask;
   - the sharing ratio (D);
   - ports per subscriber (M);
   - the first port (A, 1024);
   - the reserved ports (R, none).

   The configuration history keeps the rule itself. `GET /api/v1/nat/cgnat` returns the
   mappings with their live session counts, and supports three queries:
   - `?subscriber=` gives the subscriber's address, block and live sessions;
   - `?address=&port=` names the subscriber behind a public address and port;
   - `?blocks=true` lists the whole table.

   Lookups are audited. det44's quota-exceeded events reach the NAT log over the existing
   IPFIX export when NAT logging is on.

## Alternatives considered

- **Port-block allocation on nat44-ed** (a carried patch). PBA's advantage is better use of a
  small pool. Its costs:
  - a large patch in nat44-ed's allocator, session tables and logger, rebased on every VPP
    upgrade;
  - one record per block, millions a day at ISP scale, where deterministic NAT needs none;
  - an RFC 8158 block template that VPP's logger lacks.

  It is rejected for now and can be added later as a second `cgnat` mode, should a customer's
  pool be too small for fixed shares.
- **nat44-ei with the port-range algorithm.** One range for everyone, not per subscriber. It is
  endpoint-independent, but it conflicts with nat44-ed on the same data plane. Rejected.
- **det44 unpatched, on dedicated interfaces only.** The appliance would lose BGP, IKE and
  management on its uplink, and DHCP and DNS on its subscriber side. The features after det44
  would never see translated packets. Rejected.
- **Making DET44_SES_PER_USER configurable** (a patch and an API message). Sessions above 1000
  per subscriber are rarely wanted, and RFC 6888 asks for a limit, which 1000 is. Lower limits
  come from gfw v2. Deferred.

## Consequences

- **Sizing guide** (admin guide 7.x):
  - **Heap:** about 23 KB per subscriber. 16,384 subscribers take about 375 MB of the 2 GB main
    heap. The compiler warns above 4,096 subscribers (`dataplane.cgnat_memory`).
  - **Address count:** subscribers divided by the ratio. 10,000 subscribers at 4032 ports need a
    /18 onto a /22 (1024 addresses).
  - **Lookup cost per packet:** det44 scans a subscriber's 1000 session slots linearly.
    Performance on hardware is unmeasured (PERF tasks).
- **One log record per block becomes one record per mapping change.** That is RFC 7422's
  requirement for deterministic NAT, and FW-11's acceptance is read that way.
- **Open:**
  - the patch in the CI build;
  - a lab run with 10,000 simulated subscribers (traffic generator);
  - NAT log search (TEL-12) that answers deterministic mappings from the mapping history, not
    only from session records;
  - IPv6 subscribers (NAT64 or DS-Lite AFTR) are out of scope.

## Addendum 2026-12-25: the session limit moved to det44

§4's lower `session_limit` in gfw v2 is superseded by
[ADR-0144](0144-cgnat-session-limit-in-det44.md). gfw counted its own sessions, which end
early for one-way flows while det44 keeps theirs, so subscribers exceeded the limit. det44 now
holds the limit on each mapping (VPP patch 0012).

## Addendum 2026-12-28: the NAT log answers from the mapping history

§6 left lookups for a past time to the reader: "only right if the mapping was the same then".
The NAT log search (`GET /api/v1/analytics/nat-log`) now answers them. Given a public address
and port, it takes det44's mappings of today and walks the audit log back to the start of the
searched time:

- a `nat.cgnat_mapping_added` entry ends a mapping's span (it was not in force before);
- a `nat.cgnat_mapping_removed` entry starts one (it was in force before).

Each mapping in force during the search answers the reverse lookup. The page gets a `cgnat`
part listing the subscriber, the address and port block, the mapping, its rule (if still
configured) and the part of the searched time it covers. `complete` is false when the audit log
no longer reaches back to the searched time, because a change before what it holds is unknown.

The answer needs only the audit log, so it also works without ClickHouse. `audit.Log.Walk`
reads the files once, newest first. Tests: the replay (`TestCGNATMappingsDuring`: a
replacement, a removal, a log beginning inside the window) and the UI card.
