# ADR-0099: Several Suricata threads over one memif

- Status: accepted
- Date: 2026-12-24
- Deciders: Claude (contractor workspace), per the product owner's standing instruction to settle
  design questions by industry practice

## Context

With the memif transport (ADR-0035 addendum, IDS-03 first step), gsteer sends copies to
Suricata on one memif and takes the echoes from a second one. Suricata's DPDK capture runs one
packet thread on each, in copy-mode ips.

Inline inspection throughput is therefore one Suricata thread. On the lab that was 2.96
Gbit/s with gdpi; ET Open at line rate needs several threads. IDS-03 asks for N threads on N
memif queues.

Three facts, established on the dev VPP with the packaged Suricata 8.0.8 and DPDK 24.11:

1. **Queues.** A VPP memif server takes the number of rings the client (DPDK's net_memif)
   asks for. Suricata's `threads: 2` gave two rings each way. VPP needs no queue setting.
2. **No receive interrupts.** In IPS mode Suricata requires the same thread count on both
   interfaces of a pair. The return interface never receives anything from VPP, yet its
   threads busy-poll a CPU each. Suricata 8's `interrupt-mode` would let them sleep, but
   DPDK's memif PMD refuses it ("failed to enable interrupt mode: Operation not supported").
   With a pair, N threads of inspection would cost 2N CPUs.
3. **One interface works.** Suricata accepts `copy-iface` naming the interface itself: it
   sends what it passes back on the port it came from. gsteer only has to allow the same
   interface for sending and for echoes.

Suricata's stream engine needs both directions of a flow in one thread. On a NIC that is
symmetric RSS. Here VPP chooses the queue: a memif transmit queue belongs to a VPP thread.
gdpi hands every packet of a tracked flow to the worker that owns the flow (ADR-0032
addendum), and gsteer runs after gdpi on that worker. So both directions of a flow leave on
one queue and reach one Suricata thread, without any hashing in gsteer.

## Decision

1. **One memif** (id 0, tagged `gc:ips:tx`). gsteer sends copies on it and takes echoes from
   its receive path (`gsteer_transport_set` with tx = rx, now allowed). Suricata's DPDK
   capture has the one interface `net_memif0`, in `copy-mode: ips` with
   `copy-iface: net_memif0`.
2. **One Suricata thread and memif queue per CPU in `dataplane.ips.worker_cpus`.** The
   default is the last two CPUs.
   - Each thread is pinned (`mode: exclusive`), and one CPU is valid.
   - At most 64; the management CPU must not be one of them.
   - The match is as many threads as VPP has workers. VPP shares queues when it has more
     workers, and leaves queues idle when it has fewer.
3. **Without DPI (`security.dpi.disabled`), one thread.** No worker owns a flow then: each
   direction is handled where it arrived, and could reach two Suricata threads.
4. **Updates.** The agent recognises the memif pair of earlier versions as a transport to
   replace. It deletes the pair and creates the one memif; Suricata restarts with the new
   configuration as on any transport change. The TAP transport is unchanged.

## Alternatives considered

- **Keep the pair, N threads each.** Rejected: N busy-polling CPUs that carry nothing (fact
  2).
- **Pair with fewer threads on the return interface.** Suricata refuses unequal counts in IPS
  mode.
- **Symmetric hashing in gsteer to pick the queue.** This is not needed: the owner worker
  already gives one queue per flow, and a hash would add a handoff for no gain.
- **Several TAP queues with af-packet fanout.** That is the small-site path. It is bounded by
  kernel copies (1.84 Gbit/s for one queue on the lab against 2.96 for memif) and stays as
  it is.

## Consequences

- N packet threads cost N CPUs, not 2N.
- Flows that gdpi does not track reach Suricata from the worker that received them, so their
  directions may reach different threads. That covers other protocols (GRE, ESP) and flows
  beyond a full flow table (counted as `not tracked (table full)`). Suricata then inspects
  each direction without the other, as it would on an asymmetric NIC queue. For TCP and UDP
  this needs a full gdpi table, which is counted and alarmed.
- Tests:
  - `TestLiveIPSSuricata` runs the real packaged Suricata against the dev VPP with the
    rendered configuration (`tools/vpp-dev/suricata-image.sh`, `GENCORE_SURICATA_IMAGE`).
    It checks:
    - two queues connected;
    - a drop rule enforced and logged over IPv4 and IPv6;
    - connections on both queues;
    - fail-closed while Suricata is stopped, and reconnection after a restart.
  - `TestLiveIPSMemifUpgrade` checks that the old pair is replaced.
  - CI's live job does not build Suricata, so `TestLiveIPSSuricata` skips there.
- Open (IDS-03):
  - throughput per thread count on the lab (PERF-04);
  - memif as the default once the hardware profiles reserve Suricata's CPUs (IDS-01);
  - reloads without loss.
