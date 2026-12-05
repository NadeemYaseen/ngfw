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
