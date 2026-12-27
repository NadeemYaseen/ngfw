# ADR-0139: Cut-over to gfw v2 (engine v2)

- Status: accepted
- Date: 2026-12-25
- Deciders: Gencore (product owner, via the industry-practice rule), Claude (contractor)
- Relates to: ADR-0027 (stage 1), ADR-0130 (gfw v2 on SFDP), ADR-0134 (flood), ADR-0138 (ALGs)

## Context

gfw v2 has run in shadow mode since FW-08. The conformance suite passes in that mode, and so
does the lab's comparison of 26 traffic cases. FW-10 is the cut-over: v2 decides alone. Doing
that safely needs four answers.

1. **NAT replies.** gfw judged before nat44-ed. A reply to a masqueraded connection arrives on
   the WAN addressed to the public address, so it never found the session the LAN side opened.
   Every reply packet opened a session of its own, judged "to the appliance" and dropped at once
   by SFDP's TCP check. The lab counted 6,127 judgements for 24 connections. 1:1 mappings were
   also judged on the public address, which the preamble admits.
2. **What SFDP keeps no session for.** In shadow mode these were left to stage 1: protocols
   other than TCP, UDP and ping, fragments, ICMP errors, and a full table.
3. **TCP out of state.** Stage 1 opens TCP state only on an initial SYN (FW-07). v2's pair
   entries are plain permits, and SFDP's TCP check only removes a session that does not start
   with a SYN; it lets the packet go on.
4. **What becomes of stage 1, and of the running configurations.**

## Decision

1. **Engine `v2`** (`security.firewall_engine`): gfw v2 in enforce mode, next to `v1` and
   `v2-shadow`.
   - The default stays `v1`, and nothing is migrated automatically. Industry practice is a staged
     cut-over (observe, compare, switch), and the setting is the switch.
   - The migration path: run `v2-shadow`, check under Policy › Defaults that v2 would deny
     nothing that should pass, then select `v2`.
   - A VPP without v2 lowers `v2` to v1, with its full stage-1 ACLs and a warning. The appliance
     never runs without a firewall.

2. **Judged after NAT on NAT outside interfaces.**
   - A second input node, `gfw-input-ip4-nat`, runs after nat44-ed's out2in nodes. It is a
     sibling of `gfw-input-ip4`, so the feature arc continues the same way.
   - The agent binds the NAT outside interfaces with `after_nat` (gfw.api 0.4.0): interfaces with
     the output feature that are not also inside.
   - A reply there carries the inside addresses, so it finds the session of the connection it
     belongs to: one session per connection. A port forward or 1:1 mapping is judged as the
     connection it becomes, which is how the policy names it (the internal server).
   - Inside interfaces keep gfw before NAT, so a rule still sees the original source.
   - The forward entries of ADR-0130's 2026-12-25 addendum stay for hairpinning, where the
     public address is seen from the inside.
   - This applies in shadow mode too.

3. **Stage 1 under v2.**
   - The zoned interfaces lose their stage-1 ACLs. v2's pairs hold the same protection, preamble,
     rules, access control and defaults (ADR-0130 §2), so keeping both would only judge twice,
     and stage 1 would drop the data connections the ALGs allow.
   - Stage 1 keeps only what is per interface where v2 is per zone: the DHCP relay guard
     (ADR-0133), ahead of a permit for the rest.
   - Interfaces without a zone keep their full ACLs. v2 denies traffic toward them (no
     destination zone), as stage 1's inter-zone default does.

4. **Enforcing, without a session.**
   - **Other protocols and fragments** are judged one packet at a time: the arrival zone's pair
     toward the destination zone, or the arrival zone itself when the FIB names none (link-local
     multicast). This is what stage 1 did with them: the ACL plugin keeps no state for other
     protocols, and it matches non-first fragments on addresses.
   - **ICMP errors** pass, as stage 1's preamble lets them (ADR-0027 addendum 2026-12-03).
   - **A full session table** refuses new connections (fail closed), counted as `table_full`.
   - Counters: `stateless.judged` and `stateless.denied`.

5. **Out of state.**
   - A TCP connection whose first packet is not an initial SYN gets verdict 6, "deny (state)",
     origin `state`, unless it is addressed to the appliance. Those packets are replies the
     NAT translates, or packets the appliance's own TCP stack answers, as the preamble lets them
     in stage 1.
   - After a policy change the connection is running, so the check does not apply again.
   - Counter: `deny_state`.

## Consequences

- Measured on the dev VPP:
  - `make conformance-v2-enforce` passes every conformance suite with v2 alone: stateful,
    NAT, IPv6, users and schedules, and access control. The stray-ACK case is refused as out of
    state.
  - `make conformance-v2` (shadow) and the gfw, flood, ALG, NAT and relay live tests still pass.
  - With v2 enforcing, the ALGs take effect.
- Still to measure:
  - the drop in judgements for NAT replies on the lab appliance (counters, CPU);
  - performance parity: v1 against v2 on the lab, the same iperf3 runs as FW-08.
- Fragments go through SFDP's slow path one by one. SFDP's own shallow reassembly
  (`sfdp-lookup-ip4-sp-sv-reass`) would let them use their connection's verdict. That is left
  for later, because v1 behaves the same way.
- Not covered: traffic between an unzoned interface and a zoned one is denied under v2. The
  appliance validator should warn about it.

## Addendum 2026-12-25: stage-1 ACLs that gdpi uses, and the lab results

- **Defect found on the lab.** Decision §3 removed the zoned interfaces' stage-1 ACLs. gdpi,
  however, matches new flows against those ACLs in lookup contexts of its own, to find the rule
  a flow belongs to: IPS profiles (ADR-0038), QoS classes and capture (ADR-0057, ADR-0060), and
  deny logging (ADR-0056). The ACL plugin refuses to delete an ACL a lookup context uses. So
  switching any configuration with an IPS profile from v1 to v2 failed and rolled back.
- **Now:** an interface's full stage-1 ACL that one of those points uses stays in VPP,
  **unbound**. It no longer filters anything; it only names rules for gdpi. The DHCP relay guard
  that stage 1 keeps (§3) is bound under a tag of its own, `gc:guard:<interface>`, so it never
  takes the place of the ACL gdpi reads. Per-rule hit counters of stage 1 (FW-05) stay at zero
  under v2.
- **Lab, 2026-12-25** (`docs/lab/2026-12-25-lab-checks.md`, FW-10 section; virtual lab, not
  hardware):
  - the FW-08 traffic cases give v1's results;
  - the release feature checks pass with v2 (inline IPS, alert blocking, capture, QoS,
    shaping, deny logging, hairpin);
  - NAT replies: about one judgement per connection (was about 200);
  - throughput and total per-packet work are at parity with v1, but gfw and SFDP's nodes cost
    about 30 % more clocks per packet than the ACL plugin's. Most of it is `sfdp-lookup`,
    `sfdp-tcp-check` and `sfdp-handoff`, which moves a third to a half of the packets to the
    session's worker before NAT hands them off again. This is PERF-06 work on hardware.

## Addendum 2026-12-27: no stage-1 ACL under v2

Stage 1 kept only the DHCP relay guard on the zoned interfaces (§3). ADR-0166 removed the guard,
because VPP patch 0016 relays only on the relay interfaces. Under engine v2 the zoned interfaces
therefore have no stage-1 ACL bound. The full ACLs that gdpi's lookup contexts use still stay,
unbound (addendum 2026-12-25).
