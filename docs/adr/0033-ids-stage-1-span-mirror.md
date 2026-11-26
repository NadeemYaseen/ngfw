# ADR-0033: IDS stage 1: SPAN mirror to Suricata over af-packet

- Status: accepted (stage 1; inline IPS remains ADR-0004 with gsteer and memif, IDS-02/03)
- Date: 2026-11-26
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

ADR-0004 puts Suricata inline behind a Gencore steering plugin (gsteer, IDS-02), with DPDK
memif queue pairs and fail-open/closed. That is a large piece of C, and it decides throughput.
Demo B needs the product to show intrusion detection on real traffic sooner. The agent already
consumes EVE (IDS-05), and the UI already has a Threats page on `ids_alerts`.

VPP 26.10 has SPAN in vnet: `sw_interface_span_enable_disable` copies an interface's receive
and/or transmit packets to another interface. TAP interfaces can place their host end in a
network namespace. Suricata 8.0.8 captures with af-packet.

## Decision

1. **Mirror.**
   - The renderer creates one TAP tagged `gc:ids`, whose host end is `gc-ids` in the
     `dataplane` netns. It has no address and no table.
   - It enables SPAN (receive and transmit) from each inspected interface into the TAP.
   - Ops: `add-ids`, `add-mirror`, `del-mirror`, `del-ids`, in that order.
   - Readback is the tagged TAP plus the SPAN dump.
2. **What is inspected.**
   - Enabled allow rules whose `ips_profile` is a profile with `mode: ids` select their `from`
     and `to` zones. The interfaces of those zones are mirrored; `any` means all.
   - NAT outside interfaces are left out, as for flowprobe and gdpi. Suricata then sees each
     connection once, with inside addresses: receive on the inside interface is pre-NAT, and
     transmit is after out2in.
   - The compiler warns that stage 1 mirrors whole zones, not one rule's traffic, and that it
     detects but does not drop.
   - `mode: ips` stays refused until gsteer exists.
3. **Engine.**
   - Suricata 8.0.8 is built from the OISF release tarball as `gencore-suricata`. The
     signature was checked against the OISF release key, and the tarball's SHA-256 is pinned in
     `dataplane/VERSIONS`. The package ships the GPL text and the exact source reference.
   - Suricata runs as a separate process in the `dataplane` netns, with af-packet on `gc-ids`.
     EVE goes as `unix_stream` to the agent's consumer, which writes `ids_alerts` and the
     DNS/TLS/HTTP event tables (IDS-05).
   - In stage 1 the demo script starts Suricata. The agent supervising Suricata and rendering
     its configuration is IDS-03.
4. **Rules** in the demo are Gencore-written signatures in the local SID range (9000000+).
   Managed rulesets are IDS-06 and IDS-07.

## Alternatives considered

- **Wait for gsteer and memif.** It is the right end state, but no detection would be shown
  until then.
- **Suricata on a linux-cp host interface** (it sees the punted copy). linux-cp only carries
  traffic to and from the host, not forwarded traffic.
- **The VPP snort plugin's DAQ.** Excluded: libdaq is GPL and linked statically (licence
  register).

## Consequences

- Demo A `ids` sends attacks from the LAN client: the sqlmap user agent, a path traversal, and
  TLS to a blocklisted SNI. Suricata on the mirror raises three alerts, which reach ClickHouse
  `ids_alerts` with client, server and app protocol. The traffic itself passes.
- **Measured limit: GSO super-frames.** A veth or virtio sender hands VPP TCP super-frames
  larger than the MTU, for example a 1,578-byte TLS ClientHello with a post-quantum key share.
  SPAN copies them, but the 1500-byte TAP cannot carry them, and Suricata missed the SNI. The
  demo hosts therefore disable segmentation offload. DPDK ports deliver wire-sized frames, so
  appliances are not affected. A GSO-capable IDS TAP is a follow-up for virtual appliances.
- **Costs:** the mirror copies every inspected packet once into a kernel TAP, so throughput is
  bounded by the TAP and one af-packet capture. That is fine for a demo and small sites, and
  not the performance path. Inline IPS throughput is PERF-04 with gsteer and memif.
- **Duplicates:** a connection between two inspected inside zones is mirrored at both
  interfaces. The fix is a single inspection point per connection: gsteer, or a dedupe mark as
  in gdpi.

## Addendum 2026-11-26: agent-managed Suricata on the lab appliance

- **What changed.** The agent now renders Suricata's configuration and runs its unit
  (`render.Suricata`, `gencore-suricata.service`). Decision 3's "in stage 1 the demo script
  starts Suricata" still holds for Demo A.
- **Verified on the KVM appliance** (DPDK, two workers, `renderers.enabled`):
  - a commit with an ids-mode profile renders and validates the configuration (`suricata -T`),
    creates the mirror and starts the unit;
  - the smoke test's sqlmap and path-traversal requests reach the agent as alerts (EVE).
- **Found and fixed:**
  - **Validation needed an existing log directory.** `suricata -T` refuses a missing
    `default-log-dir`, and the unit creates that directory only at first start. Validation now
    passes a staged log directory (`-l`).
  - **A missing unit failed the commit.** With renderers on, every disabled engine is stopped,
    and `systemctl stop` of a unit that is not installed (FRR on the lab) fails. Exit status 5
    ("not loaded") now counts as stopped.
  - **A VPP restart left Suricata blind.** The agent recreates the TAP after the restart.
    Suricata's af-packet logged "interface is back up", but it stayed bound to the deleted
    interface: its counters froze while the new TAP sent 5.2 M packets. The VPP renderer now
    calls a hook whenever it (re)creates the TAP, and the agent then runs
    `systemctl try-restart gencore-suricata`. After that change, a VPP restart heals itself.
- **Agent restart: measured, accepted.** Suricata's `unix_stream` EVE output reconnects on its
  own. The event it was writing when it found the socket gone is lost: 5 alerts were detected
  and 4 delivered. Not fixed in stage 1. Options are a file spool, or Suricata's redis or
  file output with a tailer.
- **Reload.** USR2 reloads rules and thresholds. Whether it also applies a changed HOME_NET
  or EVE section has not been verified; a restart certainly does. Open item for IDS-03.

## Addendum 2026-11-26 (evening): reload applies HOME_NET

- **Measured on the KVM appliance (Suricata 8.0.8).**
  - Two local rules were loaded: one `$HOME_NET any -> any any`, one `any any -> any any` as
    a control. A request from the LAN client (10.1.0.10) alerted on both.
  - HOME_NET was then changed in `suricata.yaml` from the LAN subnet to `192.0.2.0/24`, and
    `systemctl reload gencore-suricata` (USR2) was run. After that the `$HOME_NET` rule no
    longer alerted, and the control rule still did.
- **Conclusion.** The rule reload re-reads the address variables from the YAML, so a policy
  change that changes HOME_NET takes effect without a restart. A change to the capture or EVE
  sections was not tested; the agent restarts Suricata when the mirror TAP is recreated, and
  stage 1 renders no other change there.
