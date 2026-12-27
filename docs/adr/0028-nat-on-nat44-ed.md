# ADR-0028: Compiling NAT rules onto VPP nat44-ed (FW-03, stage 1)

- Status: accepted
- Date: 2026-11-25
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

ADR-0003 stage 1 maps the policy's NAT rules (FW-01) onto VPP's `nat44-ed` plugin. The zone
firewall from ADR-0027 runs on the same interfaces, so the order of NAT and ACL nodes decides
what the policy sees. We measured it on our VPP 26.10 build (`tools/vpp-dev`), with the ADR-0027
ACLs in place, using two-zone hosts where the "internet" host has no route to the LAN:

- **Feature order.** With NAT as an output feature on the WAN interface, the feature arcs run:
  - input: `acl-plugin-in` → `nat-pre-out2in`;
  - output: `nat-pre-in2out-output` → `acl-plugin-out`.

  So the WAN input ACL sees packets before translation, and the WAN output ACL sees them
  after.
- **Masquerade works.** The LAN input ACL enforces the policy on the real addresses. The WAN
  output ACL sees the appliance's own source address and passes it through the preamble.
  Replies are matched by NAT and by the LAN-side ACL session.
- **Port forwards** to an interface address and port pass the WAN input ACL through the "own
  address" preamble. They are translated, and then checked by the LAN output ACL on the
  translated, internal address and port. A forward to a port the policy allows worked. A
  forward to a port no rule allows was blocked. Direct access to the private address was
  blocked.

## Decision

1. **The policy matches traffic after destination NAT.** For a port forward, firewall rules
   name the internal server and port, as most operators expect. The input check of forwarded
   traffic is the preamble, and the output point enforces the policy. This is documented in
   the rule editor help (UI-04).
2. **Source NAT** (`snat`) becomes `nat44-ed` with the output feature on the egress interfaces
   (the interfaces of `match.to_zone`), using either:
   - **masquerade:** `translate.interface`, as an interface address;
   - **a pool:** `translate.pool` or `translate.address` as IPv4 address ranges.

   nat44-ed translates everything leaving those interfaces, whatever its source zone. A
   `match.from_zone` or `match.src` narrower than "any" is therefore reported as a warning
   (`dataplane.snat_scope`): access is still decided by the firewall policy. Stage 1 supports
   one source NAT rule. Several rules with different pools per egress interface need pool
   selection that we have not measured yet.
3. **Destination NAT** (`dnat`) becomes static mappings with tags (`gc:nat:<rule>:<n>`), with
   the output feature on the interfaces of `match.from_zone`.
   - The external address is `match.dst`, which the policy validator requires. In stage 1 it
     must be a single IPv4 address of one of the `from_zone` interfaces.
   - Each service port becomes one `out2in-only` mapping: TCP, UDP or SCTP, at most 64 ports
     per rule. With `out2in-only`, the mapping only admits incoming connections, and several
     public ports may forward to the same internal address and port. Without it, nat44-ed
     refuses a second mapping to the same internal address and port (measured).
     `translate.port` remaps a single port.
4. **Refused in stage 1:** `static` (1:1) and `nat64` rules, IPv6 addresses, NAT on interfaces
   outside the default VRF, and DHCP-addressed external interfaces for port forwards. They are
   commit errors, not silently skipped.
5. **Ownership.** The agent owns all of nat44-ed's interface, output-feature and pool
   configuration, because none of it carries a tag. Static mappings are owned by tag. The
   plugin is enabled the first time NAT is configured and is not disabled again, because
   disabling it drops every session.
6. **Reconciliation order.** NAT objects are removed early, before interfaces and addresses go.
   They are added after addresses: output features, then interface addresses, then pools, then
   static mappings.

## Alternatives considered

- **The nat44-ed `in`/`out` interface features** instead of the output feature. They need a
  fixed inside/outside role per interface, which zones do not give: an interface is "inside"
  for one rule and "outside" for another. The output feature only needs the egress interface.
- **Matching rules before DNAT (on the public address).** That would need the input ACL to run
  after the out2in node, which is the opposite of the measured arc order, or duplicated rules.
  It is deferred to gfw v2, where one session table carries both.

## Consequences

- Hairpin NAT (a LAN host reaching a port forward by the public address) is not supported yet:
  out2in only runs on the outside interface.
- NAT sessions come on top of the two ACL sessions per connection. This counts towards the
  DP-03 session budget.
- FW-07 conformance tests cover the RFC 4787/5382 behaviours of nat44-ed (endpoint-dependent
  mapping) once the suite exists.

## Addendum 2026-12-05: hairpinning measured, design constraints (FW-03)

Measured on VPP 26.10 (`tools/vpp-dev`, conformance NAT setup: masquerade on eth2, forward
10.0.2.1:8080 → 10.0.1.2:5002):

- **Why it fails today.** A LAN packet to the forward's public address is for an interface
  address, so it is delivered locally (the netns answers "refused"). nat44-ed only translates
  on output-feature interfaces, and the output arc is never reached.
- **nat44-ed `in` feature on the LAN interface translates hairpin connections**, with
  destination and source NAT in one session. But it is not usable as it is:
  - It also translates the packets of *established* masquerade sessions on LAN input (the
    session lookup matches them). The first packet passes gdpi untranslated and the following
    ones translated, which breaks DPI, application control and IPS steering. It also sends
    every later packet through the output feature's slow path.
  - When the forward remaps the port (8080 → 5002), the reply's source port is not restored
    (the hairpin o2i flow lacks the source-port rewrite in `nat44_ed_in2out.c`). The client
    then gets 10.0.2.1:5002 instead of :8080. This is an upstream defect.
- **The firewall preamble admits any packet to or from the appliance's own addresses**
  (ADR-0027 §4). A translation that does destination and source NAT in one step is therefore
  never checked against the policy: a LAN host would reach a forwarded server that the policy
  forbids it.

Constraints for the implementation, which is deferred behind the customer's requirements
(DP-08):

1. Translate only hairpin connections on the inside path. Other sessions stay on the output
   feature, so gdpi and the ACLs see every packet of a flow the same way. This is a carried
   nat44-ed patch, including the source-port fix.
2. The policy decides hairpin access as "client zone → server zone" on the translated (internal)
   destination, like any port forward (§1). The compiler emits those checks into the input ACL
   ahead of the own-address preamble, for each forward's public address and port.
3. Until then, the supported way is split DNS: internal clients resolve the server's name to
   its internal address. The FW-07 known-gap entry stays.

## Addendum 2026-12-05 (later): hairpinning implemented

The constraints above are met as follows:

1. **VPP patch 0004** (`dataplane/patches/`) changes how the nat44-ed inside path, the `in`
   feature, behaves.
   - It translates hairpin connections only: TCP or UDP to a static mapping's external address
     and port (identity mappings excluded), and the replies of hairpin sessions, which are
     addressed to a NAT address.
   - Everything else passes untouched. With workers this happens already in the in2out
     handoff, so other LAN traffic is not handed off.
   - The reply's source port is restored to the external port.
   - Gencore uses no classic inside/outside NAT, so nothing else depends on the old behaviour.
2. **The compiler gives the inside feature to every routed, zoned interface of the default VRF
   that is not a NAT outside interface,** when a real port forward exists. The server's
   replies need it on the server's interface too.
3. **The policy decides hairpin connections in the client's input ACL, ahead of the
   preamble.**
   - For each forward, the enabled rules are walked in order for "client zone → zone of the
     internal address (longest prefix match), destination internal address, internal port".
   - A matching rule's sources and action are emitted on the public address and external
     port.
   - The intra-zone action closes the walk when the zones are the same, otherwise
     `defaults.inter_zone_action`.
   - Entries keep the rule's ID as their origin, so hits, deny logging and bandwidth classes
     attribute them.
   - Rules with applications cannot be decided before classification. For hairpin
     connections, a deny with applications blocks them and an allow with applications grants
     nothing. The warning `dataplane.hairpin_apps` names the rule.
4. **Limit.** Both legs of a hairpin connection are translated at input, so gdpi sees its two
   directions as different 5-tuples. Application recognition, IPS steering and download
   limits are partial for hairpin connections, while firewall and NAT are exact. Split DNS
   stays the recommendation where that matters (guide 7.4). The FW-08 session engine removes
   this.

Verified on the dev VPP with 0 and 2 workers: the FW-07 hairpin case (to its own forwarded
port, remapped 8080 → 5002), hairpin denied when the client zone is not allowed, and
masquerade traffic untranslated on LAN input (packet trace). The whole live suite passes.

## Addendum 2026-12-25: 1:1 NAT, extra public addresses, several source NAT rules, session limit; NAT64 measured (FW-03)

Built on VPP 26.10 and verified on the dev VPP (`TestLiveNATStatic`, `TestLiveNATSeveral`; the
FW-07 suite and `TestLiveNAT`/`TestLiveFirewall` unchanged).

1. **Extra public addresses** are addresses no interface holds, such as a block the ISP routes
   to the appliance or further addresses of the WAN subnet.
   - nat44-ed adds a /32 receive entry for every pool address and static mapping external
     address on each output-feature interface (`nat44_ed_add_fib_entry_reg`). VPP therefore
     answers ARP for them without proxy ARP. *Measured:* h2 resolved 10.0.2.50 and reached the
     1:1 host behind it.
   - The addresses NAT translates to join the appliance's own addresses in the compiler: pools,
     1:1 public addresses and port-forward public addresses. The preamble admits traffic to them
     on input and from them on output, as it does for interface addresses (ADR-0027 §4). The
     policy still decides on the translated address (§1).

     Before this, a pool of addresses no interface held depended on the policy happening to
     allow the WAN's traffic to them.
   - A public address no interface holds must not be an appliance address, and must lie in the
     zone it is published in (that zone's subnet, or no other zone's set). Port forwards (§3) now
     accept such addresses too.
2. **1:1 NAT** (`static`) becomes an address-only static mapping without `out2in-only`: every
   protocol and port of the public address belongs to the inside host, both ways, and the host's
   own connections leave with the public address and their own ports (*measured*).
   - The rule names either:
     - the inside host (`match.src`), with the public side `match.to_zone` and the public
       address in `translate.address`; or
     - the public address (`match.dst`), with the public side `match.from_zone` and the inside
       host in `translate.address`.
   - Refused:
     - an interface address as the public address;
     - both forms at once, or a service;
     - one address mapped twice;
     - an inside host mapped twice;
     - a public address that is also a pool address or a port forward's.
   - Hairpinning does not cover 1:1 mappings. Patch 0004 treats only port mappings and pool
     addresses as hairpin, so an inside host reaching a 1:1 address is delivered to the
     appliance and dropped. Split DNS is the way, as before.
3. **Several source NAT rules: one per egress interface.**
   - A later rule whose egress interfaces an earlier one already translates is refused.
   - With one rule, nothing changes.
   - With several, nat44-ed must choose the address by the egress interface. It does that only
     for pool addresses that an output-feature interface holds, which it binds to that
     interface (`nat_ed_alloc_addr_and_port`, ADR-0073 spike). Interface addresses
     (`nat44_add_del_interface_addr`) and addresses no interface holds are chosen by a hash of
     the source, whichever rule they come from. So:
     - a masquerade becomes the interface's static IPv4 addresses as pool addresses (a
       multi-WAN link's come from lowerWAN, as in ADR-0073 §4);
     - a pool may hold only addresses of its egress interfaces;
     - every egress interface needs one of its rule's addresses;
     - masquerade by a DHCP or PPPoE address, or by an HA virtual address, is refused when
       there are several rules.
   - *Measured* with two links (eth2 masquerade, eth3 by its address), four LAN sources: every
     connection left with its own link's address. With the old placement (interface address
     plus pool), all connections through eth2 left with eth3's address and got no answer.
   - Selection by source (different pools for different LAN subnets on one egress interface) is
     not possible with the output feature: nat44-ed has no per-source pool.
4. **Session limit.** `policy.defaults.nat_session_limit` (1000 to 262144, per data-plane
   thread; default the table size, `natSessions`) is set with `nat44_set_session_limit` for the
   default VRF.
   - It applies to new sessions and does not clear the table.
   - VPP cannot read it back, so the agent sets it once per connection, as it does the
     timeouts.
   - *Measured:* with 1000, 1200 new UDP flows left at most 1000 sessions, and VPP counted
     "maximum sessions exceeded" drops.
   - Per-subscriber and per-source limits are FW-11 and FW-06 (FW-08).
5. **NAT64 measured: not usable on a shared interface without a VPP patch.** `nat64_plugin.so`
   is in the allowlist, and the dev VPP now loads it.
   - The outside feature (`nat64-out2in`) drops every IPv4 packet without a NAT64 translation
     ("no translation"), except DHCP replies. *Measured:* a ping to the appliance's own WAN
     address stopped once the interface was a NAT64 outside interface. So a WAN carrying NAT44,
     VPN or management traffic cannot be one.
   - The inside feature (`nat64-in2out`) translates every IPv6 packet not addressed to the
     interface itself, not only the NAT64 prefix (`nat64_in2out.c`, read). It runs **before**
     `acl-plugin-in-ip6-fa` on `ip6-unicast` (*measured*, `show interface features`) and sends
     translated packets straight to `ip4-lookup`. The IPv6 input ACL would never see them.
   - NAT64 therefore stays refused (`dataplane.unsupported`). It needs a carried patch:
     - in2out translates only the configured NAT64 prefix and runs after the input ACL;
     - out2in passes, by `vnet_feature_next`, packets not addressed to a NAT64 pool address;

     plus the `nat64` binding (`tools/gen-binapi.sh`) and the compiler: the prefix in the
     outside zone's IPv6 set, and the pool among the appliance's addresses.

## Addendum 2026-12-26: NAT64 built (FW-03)

The design in the addendum of 2026-12-25 (§5) is built, with two additions found on the dev VPP.

1. **VPP patch 0014** (`nat64-translate-only-prefix-and-pool`) makes nat64 share its interfaces:
   - `nat64-in2out` and its handoff translate only destinations in the tenant's NAT64 prefix
     (the one `nat64_extract_ip4` uses). They run after `acl-plugin-in-ip6-fa`, so the IPv6
     input ACL judges the connection first.
   - `nat64-out2in` and its handoff translate only packets addressed to a pool address. They run
     before `acl-plugin-in-ip4-fa`, whose sessions know nothing of NAT64's.
   - Everything else goes on along the feature arc (`vnet_feature_next`), not straight to
     `ip6-lookup`, and the handoffs keep it on its own thread.
2. **The policy model:** a `nat64` rule names the client zone (`match.from_zone`), the outside
   zone (`match.to_zone`), the IPv4 pool (`translate.pool`) and, optionally, the prefix
   (`match.dst`, one IPv6 prefix object of length 32, 40, 48, 56, 64 or 96, RFC 6052). Without
   one it is the well-known `64:ff9b::/96`, nat64's default.
   - The compiler puts the prefix in the outside zone's IPv6 address set, so the rules decide
     NAT64 connections as IPv6 connections from the client zone to that zone. A rule that
     allows `lan → wan` allows them; a deny for a port denies them.
   - **Refused:** more than one NAT64 rule (nat64 holds one prefix per table), `match.src` and
     `match.service` (select with firewall rules instead), `translate.interface`, a pool address
     the appliance or another NAT already holds, interfaces outside the default VRF or on CGNAT,
     and firewall engine v2 (see Consequences).
   - **`translate.interface` is refused** because NAT64 and source NAT on one address would hand
     out the same ports from two allocators. Jool and other NAT64 implementations ask for a pool
     of their own for the same reason.
3. **Source NAT on the same outside interface** (measured on the dev VPP): nat44-ed's output
   feature translated NAT64's IPv4 packets a second time, to the masquerade address. Its out2in
   then took the replies and sent them straight to `ip4-lookup`, so nat64 never saw them.
   - The patch orders `nat64-out2in` before nat44-ed's out2in nodes.
   - The compiler adds an address-only identity mapping of each pool address to nat44-ed when
     an outside interface also does source NAT. nat44-ed then leaves those packets alone, as it
     does for the VPN listeners.
4. **DNS64** (`network.dns.resolver.dns64`, opt-in): Unbound's `dns64` module synthesizes AAAA
   records in the rule's prefix (RFC 6147). It is opt-in because dual-stack clients would then
   also reach IPv4-only names through NAT64. Validation refuses it without an enabled NAT64
   rule.
5. **The installer loads `nat64_plugin.so`**, together with det44, vrrp and lldp, which it had
   left out (see the release notes). `tools/install/plugins_test.go` checks the installer's
   plugin list against the VPP bindings the agent imports.

### Consequences

- **Tested:**
  - unit tests of the compiler (rule, refusals, the zone set, the identity mappings) and of the
    reconcile;
  - `TestLiveNAT64` on the dev VPP with the patched plugin, main thread and 2 workers. It covers
    NAT64 through the pool beside masquerade on the same interface, a policy deny of one port,
    the interface's own address and plain IPv6 still reachable, a network-specific prefix, and
    clean removal.
  - With the stock plugin the same test fails on NAT64, masquerade, the own address and plain
    IPv6, which is the shared-interface problem the patch fixes.
  - The CI build of patch 0014 and a lab run with real clients are left.
- **Engine v2 is refused for now.** SFDP's input node takes packets off the feature arc, so where
  nat64 sits relative to gfw v2 needs its own design.
- **Not covered:** static BIB entries (inbound NAT64 port forwards), several prefixes and
  tenants, NAT64 for the appliance's own traffic, and 464XLAT's CLAT side.
- nat64's tables keep their default sizes; DP-03 sizes them per hardware.

## Addendum 2026-12-27: NAT64 checked with real hosts

The NAT64 of the 2026-12-25 addendum passed on the lab appliance (`tools/lab/nat64-check.sh`,
lab doc 2026-12-27), with VPP from the CI build that carries patch 0014.

- An IPv6 client reached an IPv4 server through 64:ff9b::/96 by TCP and UDP, from the pool
  address.
- The policy's deny held for NAT64 traffic.
- Masquerade, plain IPv6 and the appliance's own addresses kept working on the same wan.
