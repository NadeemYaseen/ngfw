# ADR-0053: Software edition: NUMA-local data plane and isolated worker CPUs

- Status: accepted
- Date: 2026-12-04
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice

## Context

OS-11 asks the software edition to apply the OS-02 boot tuning: isolated worker cores and
NUMA-local hugepages. Up to 0.0.1 the installer ran VPP's main thread on CPU 0 and its workers
on CPUs 1..N, without regard to NUMA or SMT, and reserved hugepages with `vm.nr_hugepages`,
which the kernel spreads evenly over the NUMA nodes. On a two-socket server with the data
ports on node 1, the workers then poll across the interconnect and half the buffers are remote.
On servers that number SMT siblings next to each other, CPU 1 is CPU 0's sibling. The workers
poll, so each takes its CPU completely, but the kernel still schedules other threads, timer
ticks, RCU callbacks and IRQs onto those CPUs. Every such event is a latency spike in the
forwarding path.

Standard practice for DPDK and VPP appliances is the same everywhere: pin the poll threads to
cores on the NIC's NUMA node, isolate those cores at boot (`isolcpus`, `nohz_full`, `rcu_nocbs`,
IRQ affinity to the remaining cores), and reserve hugepages on that node. Sources include the DPDK
performance tuning guides, the FD.io VPP documentation, and the tuned `cpu-partitioning`
profile.

`pkg/hwprofile` (DP-02) already has a tier planner for the GencoreOS image, which also gives
Suricata dedicated cores. It does not fit the software edition yet:

- it treats the CPU package as the NUMA node;
- it ignores which ports the installer binds;
- its tier split would change the worker counts measured since 0.0.1 on the customer's server.

## Decision

1. **Layout function:** `hwprofile.EditionLayout(inventory, data ports, count, workers)`,
   exposed to the installer as `gencore-agent hwlayout` (the agent is the bundle's only Go
   binary). It places threads as follows:
   - **main thread:** VPP's main thread shares a housekeeping CPU, which is CPU 0 or, when the
     ports are on another node, the first CPU of the ports' node. VPP allocates its main heap
     on the main thread's node.
   - **workers:** the workers are taken from the ports' node, one physical core each before any
     SMT sibling. They never use the core of CPU 0 or of the main thread. The default count is
     unchanged (2, 3 or 4 by CPU count).
   - **operator override:** an operator's `VPP_WORKERS` is used as given. It is checked
     strictly and warns about CPUs on a remote node.
   - **NUMA detection:** CPU NUMA nodes come from sysfs (`cpuN/nodeK`), not the package ID.
2. **Isolation:** isolate the worker CPUs whenever at least two CPUs remain for everything else.
   The poll threads take those CPUs anyway; isolation only keeps the kernel's own work off them.
   - The kernel arguments are `isolcpus=managed_irq,domain,<workers> nohz_full=<workers>
     rcu_nocbs=<workers> irqaffinity=<the rest>`.
   - They go in a GRUB drop-in of their own, `/etc/default/grub.d/90-gencore-isolation.cfg`,
     which is rewritten when the layout changes and removed with `CPU_ISOLATION=off`. The
     operator's `/etc/default/grub` is not edited for this.
   - The isolation applies from the next boot. The installer says so and writes Debian's
     `/run/reboot-required`.
3. **Hugepages:**
   - On a server with one NUMA node, nothing changes (`vm.nr_hugepages`).
   - With several nodes, a boot unit `gencore-hugepages.service` reserves the pages on the
     ports' node. Every other node gets only what VPP's per-node buffer pool needs: about
     2.4 KiB a buffer, plus a margin.
4. **Recording the layout:** the computed `VPP_WORKERS` is written to the kept settings
   (ADR-0052), so a later upgrade keeps the layout the appliance was measured with.
5. **Measurement:** the lab smoke test (section 11) checks, over 10 s, that each worker CPU:
   - is isolated;
   - takes at most 50 local timer interrupts a second (about 250/s without `nohz_full` at
     Debian's HZ=250);
   - has its worker thread forced off the CPU at most 20 times;
   - runs no other user thread.

## Alternatives considered

- **Use the tier planner (`MakePlan`) as it is:** it would give Suricata pinned cores, which is
  the GencoreOS design. It is not suitable yet, for three reasons:
  - it would change the measured worker counts at the customer's next upgrade;
  - it gets NUMA wrong on multi-node-per-socket parts;
  - Suricata pinning is still open (IDS-01).

  The planner and the edition layout should converge with OS-05.
- **tuned `cpu-partitioning`:** an extra daemon and package on the customer's server for the
  same four kernel arguments. It also re-tunes things we do not control.
- **Isolate at runtime with cgroups/cpusets only:** this cannot move timer ticks, RCU
  callbacks or managed IRQs. It is a fallback, not the standard.
- **Edit `GRUB_CMDLINE_LINUX_DEFAULT` in place** (as the IOMMU arguments are): this cannot be
  changed or undone cleanly when the layout changes. The drop-in can.

## Consequences

- OS-11's boot tuning. The first measurement on the lab appliance is recorded in STATUS.
- Multi-node behaviour (main thread and pages on node 1, the remote buffer reserve) is
  unit-tested but **unverified on hardware**: the lab VMs have one node. It needs a two-socket
  server (LAB-01).
- Once Suricata's memif transport pins threads (`dataplane.ips.worker_cpus`), those CPUs must
  be housekeeping CPUs. Today the default (the last two CPUs) can be a worker CPU. Follow-up
  for IDS-01.
- `nohz_full` requires a kernel built with `CONFIG_NO_HZ_FULL`. The smoke test reports
  `nohz_full: none` if Debian's kernel lacks it, and the timer check then fails.

## Addendum (2026-12-23)

The convergence with the tier planner is done in ADR-0084. `MakePlan` now places threads
through `EditionLayout`; the tier only sets the default worker count on enterprise and
datacenter servers.
