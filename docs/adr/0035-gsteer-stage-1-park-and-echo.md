# ADR-0035: Inline IPS stage 1: gsteer parks packets and releases them when Suricata echoes them

- Status: accepted (stage 1 of IDS-02; see the addendum of 2026-11-26 on industry practice)
- Date: 2026-11-26
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

ADR-0004 puts Suricata inline behind a Gencore VPP plugin, gsteer. gsteer sends each inspected
packet to Suricata and forwards it only when Suricata returns it (`copy-mode: ips`). Its target
transport is memif with Suricata as a DPDK application (IDS-03). Stage 1 IDS (ADR-0033) copies
interfaces into a TAP with SPAN and runs Suricata with af-packet. Suricata cannot drop
anything on that path.

Facts that shape stage 1:

- **A packet that leaves VPP loses its graph context.** That context is the receive interface,
  the feature arc position, NAT and ACL state in the buffer, and the adjacency. Restoring it
  from a returned copy would need all of it to be recorded and replayed.
- **Suricata does not change the packets it passes**, except with rules that use `replace`.
  af-packet `copy-mode: ips` between two interfaces sends what it receives on one out of the
  other.
- **VPP 26.10 has the pieces.** `vnet_hw_interface_rx_redirect_to_node` sends an interface's
  receive path to a node. `vlib_buffer_copy` copies a buffer. bihash adds with `is_add = 2`
  ("do not overwrite", -2 if present) under a per-bucket writer lock, so several threads can
  write the table.
- The Suricata build is af-packet only today. A DPDK build is open (IDS-01).

## Decision

1. **Park and echo.** On an inline (IPS) interface, gsteer:
   - copies the packet and sends the copy to Suricata;
   - parks the original buffer, which keeps its whole graph context.

   When the copy comes back, gsteer releases the original into the feature arc where it
   stopped. If the copy does not come back within the verdict timeout (default 200 ms),
   Suricata dropped it, and gsteer drops the original.
2. **Matching a copy to its original.**
   - The key is 64 bits: a CRC32C of the first 64 bytes of the IP packet (IP header, L4
     header with ports, sequence numbers and the L4 checksum, which covers the payload),
     with the IP total length and the IP checksum.
   - The originals sit in one table shared by all workers (bihash_8_8, key to buffer index),
     so the copy may come back on any thread.
   - The thread that releases an original or times it out claims it first: an atomic
     compare-and-swap on a per-buffer tag that the parking thread set. The tag holds the
     thread and a sequence number, so the buffer cannot be acted on twice, even after it is
     reused.
   - A packet whose key is already parked (an identical retransmission still in flight)
     passes uninspected and is counted. Suricata already has those bytes.
3. **Transport: a pair of TAPs** in the `dataplane` netns, tagged `gc:ips:tx` and `gc:ips:rx`
   (host ends `gc-ips0` and `gc-ips1`).
   - VPP sends copies, with an Ethernet header, on `gc:ips:tx`.
   - Suricata runs af-packet with `copy-mode: ips` from `gc-ips0` to `gc-ips1` and back.
   - The receive path of `gc:ips:rx` is redirected to `gsteer-return`.
   - Moving to memif changes only this item (IDS-03).
4. **Modes per interface.**
   - `inline` parks (IPS).
   - `copy` only sends the copy (IDS). The returned copy finds no parked original and is
     freed.
   - gsteer runs on both arcs, like gdpi (ADR-0032), so Suricata sees both directions with
     inside addresses:
     - `gsteer-ip4-input` on ip4-unicast, after the ACL and gdpi;
     - `gsteer-ip4-output` on ip4-output, after the output ACL and gdpi, before
       interface-output.
   - A buffer flag (`VNET_BUFFER_F_AVAIL8`) marks a packet as handled. The egress point skips
     it, and a released original that re-enters the node passes straight on.
5. **Health and failure.**
   - The main thread sends a heartbeat packet through Suricata every 100 ms. Suricata is
     healthy if any packet came back in the last 300 ms.
   - **Healthy:** a timeout is a drop verdict.
   - **Unhealthy, fail-open (default):** packets pass without parking, and timed-out
     originals are released. Traffic continues within about 300 ms of Suricata dying
     (IDS-02 acceptance: 100 ms is the target for the memif path; see Consequences).
   - **Unhealthy, fail-closed:** packets and timed-out originals are dropped.
   - At most 32k packets are parked in all (and the timeout ring of a thread has 256k
     entries). Past that, a packet passes uninspected
     (fail-open) or is dropped (fail-closed), and is counted.
   - A GSO super-frame cannot be carried by the TAP (ADR-0033). It passes uninspected and is
     counted.
6. **The renderer uses gsteer when VPP has the plugin.**
   - It replaces the SPAN mirror. Zones of ids-mode profiles get `copy`, zones of ips-mode
     profiles get `inline`, and NAT outside interfaces are skipped, as in ADR-0033.
   - Without the plugin, ids mode keeps SPAN (ADR-0033), and an ips-mode profile fails the
     commit.
   - Suricata gets the two TAPs in `copy-mode: ips`. Suricata refuses to mix IPS and IDS
     af-packet interfaces (measured: "using both IPS and TAP/IDS mode is not allowed"), so with
     gsteer every inspected zone goes through it.
   - When VPP recreates the capture TAPs, Suricata must restart: a reload leaves af-packet on
     the deleted interfaces.
     - In a commit the engine pipeline does it, restarting instead of reloading, so that one
       owner acts on the unit.
     - Outside a commit (VPP restart) the renderer's hook does it.
   - An ips-mode profile's `drop_on_severity` is not applied in stage 1: rules drop only if
     their action is `drop`. The compiler warns.

## Measured (KVM lab, DPDK virtio, 2 workers, Suricata 8.0.8, 2026-11-26)

- **Verdicts.** gsteer was set inline on the LAN interface by hand (TAP pair, a separate
  Suricata in `copy-mode: ips` with one `drop` and one `alert` rule).
  - A normal HTTP request passes, and the alert-rule request passes with an alert.
  - The drop-rule request gets no answer: Suricata logs `[Drop]`, and gsteer counts the
    originals it dropped.
  - Ping RTT through the appliance is 0.61 ms.
- **Throughput.** iperf3 runs at 1.73 Gbit/s with every packet inspected: 1.54 M copies, no
  overflow, 317 timeouts under saturation.
  - Without the mirror and gdpi the same path does 9.2 Gbit/s. With the SPAN mirror and gdpi
    it does 5.8 Gbit/s.
  - A first build reported 3.6 Gbit/s, but most of those packets had passed uninspected. The
    ring was 16k entries, and an original waiting out a drop held its head for the whole
    timeout. The ring is now sized for packets per second × timeout, and a global count of
    parked originals bounds the parking.
- **Failure.**
  - With Suricata killed, Suricata is reported down within 300 ms. Fail-open passes traffic
    uninspected; fail-closed drops it.
  - Suricata is healthy again within 2 s of a restart, and drop rules apply again.

- **Agent-managed, KVM lab smoke test.**
  - The lab policy uses an ips-mode profile with a `drop` rule, and the agent programs gsteer
    inline on the LAN interface.
  - A normal request passes, the drop-rule request is blocked, and the demo alerts still reach
    the agent.
  - iperf3 runs at 2.1 Gbit/s with gdpi on.
  - After a VPP-only restart, the agent recreates the TAPs and restarts Suricata, and the
    smoke test passes again.

- **Demo A** (af_packet in a container, agent-managed VPP, Suricata started by the demo):
  - with gsteer the template's profile is inline;
  - the three alert-rule attacks pass and alert;
  - the drop-rule request gets no answer, and a normal request right after it gets 200.

## Alternatives considered

- **Send the original and rebuild its context from a record kept per packet.** The context is
  more than the receive interface: arc position, buffer opaque data, NAT and ACL session hints.
  Replaying it ties gsteer to the internals of other plugins.
- **Verdicts instead of echoes, like VPP's snort plugin.** It shares buffer memory and gets
  verdict descriptors back. Suricata has no capture module for that protocol; ADR-0004 lists
  writing one as a phase 4 option. Park and echo works with stock Suricata.
- **Owner-thread handoff, as in gdpi (DPI-07).** A per-thread table would need the returned
  copy handed off to the parking thread. The shared table with claims avoids a handoff and its
  congestion drops on the return path.
- **Linux bridge or NFQUEUE between two VPP TAPs.** It adds a kernel forwarding hop and still
  loses the graph context.

## Consequences

- Suricata can drop traffic: `drop` rules block the packet and, with Suricata's flow drop, the
  rest of the flow.
- **Latency and throughput.**
  - Each inspected packet waits for one round trip: TAP, af-packet, Suricata and back.
  - Throughput is bounded by the TAP pair and one af-packet capture. That is a stage-1 and
    small-site path. PERF-04 measures memif.
- **Buffers.** Parked originals hold buffers for one round trip. Drops hold them for the
  timeout. The per-thread cap bounds that.
- **An overloaded IPS drops.** If the TAP queue overflows, the copy is lost, the original
  times out, and it is dropped while Suricata is healthy. That is inline-IPS behaviour, and it
  is counted (`timeouts`).
- **Fail-open takes up to the health window** (300 ms) plus the timeout, slower than IDS-02's
  100 ms target. IDS-03 (memif) tightens both.
- The SPAN path of ADR-0033 remains only for appliances whose VPP has no gsteer.
- Follow-ups:
  - `drop_on_severity` through the ruleset manager (IDS-07);
  - IPv6;
  - several TAP queues for several Suricata workers;
  - per-flow bypass after N bytes or for trusted applications (IDS-04).

## Addendum 2026-11-26: memif transport (IDS-03 first step)

- **What changed.** The agent option `dataplane.ips.transport: memif` replaces the TAP pair with
  two VPP memif interfaces (ids 0 and 1, VPP the server, on `/run/vpp/gsteer.sock`, tagged as
  the TAPs were). gsteer itself is unchanged: it redirects the receive path of memif1 as it did
  for the TAP.
  - Suricata, now built with DPDK (Debian's 24.11 packages, BSD-3-Clause), captures with
    `--dpdk` on `net_memif0`/`net_memif1` in copy-mode ips. The agent renders a `dpdk:` section
    and writes the capture flag to `capture.env` for the unit. The transport is TAP by default.
  - Switching transport replaces the pair: the interfaces are unsteered first, then the pair is
    deleted and recreated, and Suricata is restarted.
- **Found on the way.**
  - DPDK's memif PMD defaults to the abstract socket namespace; VPP listens on a path, so the
    vdev needs `socket-abstract=no`.
  - DPDK loads its drivers at runtime: the memif PMD and the ring mempool driver are not link
    dependencies, and without the latter packet pools fail with EINVAL. The package depends on
    both explicitly.
  - The DPDK runmode needs pinned packet threads, one CPU each (two in all), and fails to start
    otherwise. `dataplane.ips.worker_cpus` must name at least two CPUs. Suricata threads that
    share a CPU with a VPP worker are disastrous: 0.14 Gbit/s on the lab.
  - No hugepages are needed (`no-huge`, 512 MB): memif regions are memfd.
- **Measured (KVM lab, 4 vCPUs: VPP main on 0, workers on 1 and 2; Suricata on 0 and 3).**
  - Full smoke test passes over memif: the drop rule is enforced, and alerts reach the agent.
  - iperf3 runs at 2.96 Gbit/s fully inspected with gdpi, against 1.84 Gbit/s on the TAP pair
    on the same VM.
  - It heals after a VPP-only restart (2.61 Gbit/s afterwards).
  - Demo A container (af_packet): 2.83 Gbit/s inline against 3.55 Gbit/s without inspection.
- **Still open (IDS-03).** Several queues per memif for more Suricata workers, mempool sizing,
  memif as the default once the hardware profile reserves Suricata's CPUs (IDS-01), and
  reloads without packet loss.

## Addendum 2026-11-26: faster fail-open

- The heartbeat is now every 25 ms and the health window 100 ms (were 100 ms and 300 ms).
- Measured on the lab (TAP transport, 10 ms ping stream, Suricata killed with SIGKILL):
  - 300 of 300 pings were answered;
  - six packets in flight were held until their 200 ms verdict timeout and then released
    (`released_unhealthy`), so the worst added latency was 200 ms;
  - later packets bypassed inspection (`bypass_unhealthy`) within the 100 ms window. That
    meets IDS-02's 100 ms target for new traffic.
- Under iperf3 load nothing was falsely judged down: `bypass_unhealthy` and
  `released_unhealthy` stayed 0, because real echoes keep the health fresh.

## Addendum 2026-11-26: review against industry practice (accepted)

The product owner asked that the open review points follow industry practice. Findings and
changes:

- **Park and echo.** Accepted. Inline means the traffic waits for the engine's verdict, as in
  Cisco's and Fortinet's inline IPS. The verdict protocol of ADR-0004 (phase 4) stays an
  option.
- **Inspection scope: per rule.**
  - Vendors attach IPS profiles to rules; Palo Alto: a profile "is active only when you attach
    it to a security policy rule".
  - Implemented in ADR-0038. Zone-level inspection remains only as the fallback without gdpi.
- **Engine down versus busy: two settings.**
  - Cisco's FTD has separate "Snort Fail Open: Busy" and "Down" settings. A Cisco example
    configuration has down on and busy off. That is unverified as the factory default.
  - Fortinet's IPS `fail-open` is disabled by default: traffic is blocked when the IPS fails,
    or its buffer is full in newer documentation.
  - Gencore follows the split:
    - `security.ips_fail_closed`: engine down; default fail-open, as in Cisco's example;
    - `security.ips_fail_open_busy`: overloaded, meaning parking full or no buffer; default
      drop, as in both vendors.
  - Before this change, overload followed the down setting.
  - A copy lost in the TAP queue cannot be told from a Suricata drop and is dropped. That is
    consistent with busy = drop.
- **Bypasses are counted and exposed**, as vendors do:
  - GSO frames;
  - parking full;
  - identical retransmissions;
  - traffic while Suricata is down;
  - unselected flows (ADR-0038).

  The counters are in `show gsteer`, the API and `gencore_inspection_packets_total`.
- **Transport.** The performance path is shared memory (memif, IDS-03). It becomes the default
  once the hardware profiles reserve Suricata's CPUs (IDS-01). Until then TAP stays the default
  on virtual and small appliances.

Sources:

- [Cisco: Snort Fail Open vs. Hardware Bypass](https://docs.manage.security.cisco.com/cdfmc/c_failsafe_and_snort_fail_open_vs_hardware_bypass.html)
- [Cisco: Snort restart traffic behavior](https://docs.manage.security.cisco.com/cdfmc/c_snort_restart_traffic_behavior.html)
- [Cisco: configuring FTD interfaces](https://www.cisco.com/c/en/us/support/docs/security/firepower-ngfw/200924-configuring-firepower-threat-defense-int.html)
- [Fortinet: config ips global (FortiOS 6.2.7)](https://docs.fortinet.com/document/fortigate/6.2.7/cli-reference/384620)
- [Fortinet: config ips global (FortiOS 7.0.1)](https://docs.fortinet.com/document/fortigate/7.0.1/cli-reference/411620)
- [Palo Alto Networks: Security Profile: Vulnerability Protection](https://docs.paloaltonetworks.com/network-security/security-policy/administration/security-profiles/security-profile-vulnerability-protection)

## Addendum 2026-12-07: the main thread does not poll for timeouts

The PERF-05 soak (read-only check on 2026-12-07) found `vpp_main` at 100% of CPU 0 for the whole
run. `gsteer-timer` was a polling input node on every thread, the main thread included, so the
main thread never slept. CPU 0 is the housekeeping CPU that the agent, Suricata and the OS share
(OS-11); a busy-polling VPP main thread takes it from them.

- **With workers, `gsteer-timer` runs in interrupt mode on the main thread.** The heartbeat
  process (every 25 ms, on the main thread) raises the interrupt. If the node stops at its batch
  limit with more entries due, it raises the interrupt again itself. The workers poll as before.
- **Without workers, nothing changes:** the main thread receives packets and polls anyway.
- **The cost:** with workers, the main thread parks only the traffic it forwards itself (the
  appliance's own traffic). Its timeouts can now fire up to 25 ms late, inside a 200 ms timeout.
- **Measured (dev VPP, 2 workers, a tc redirect standing in for Suricata):**
  - Without the change, `vpp_main` used 100% of a CPU; with it, 4%.
  - Pings the main thread sends are released by their echo. Without an echo they are dropped
    on timeout, and the timeout ring empties.
  - Without workers, the behaviour is unchanged.
  - The whole live suite passes.

## Addendum 2026-12-28: rule reloads lose no inline packets (IDS-03)

`tools/lab/ids-reload-check.sh` (docs/lab/2026-12-27-lab-checks.md, IDS-03 section) sends a UDP
stream through the Prevent profile on node A, which has 53,291 rules. It compares a baseline
with a run of three back-to-back `ruleset-reload-rules`, the command the agent sends after a
ruleset change. Each reload took 22–26 s over tap and 33–36 s over memif with one Suricata
worker.

Through all reloads, at 20 and 200 Mbit/s and over both transports:

- gsteer released every original by its echo and dropped none;
- Suricata counted no capture drops;
- the rule count stayed the same.

Suricata builds the new detection engine beside the old one and swaps it, and the packet
threads keep running. The receiver's loss at 200 Mbit/s was the server VM's own socket
(`RcvbufErrors`): on the lab, node A's reloads take CPU from the host that the server VM shares.
Less that, the appliance's loss with reloads was 0.0004–0.0383%, against 0–0.0249% without.
Each pair is within 0.04 points of its baseline, and no packet was lost inside the IPS path.

Not measured: reloads at the throughput limit of a thread (PERF-04, hardware), where the
engine build's CPU could slow the packet threads if they share cores. Suricata's management
threads should then have cores of their own (`dataplane.ips.management_cpu`).
