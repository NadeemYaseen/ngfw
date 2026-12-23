# ADR-0084: One hardware plan: tiers set defaults, the edition layout places threads

- Status: accepted
- Date: 2026-12-23
- Deciders: Claude (owner direction: settle open decisions by industry practice)
- Relates to: ADR-0053 (CPU layout and isolation), DP-02, OS-05

## Context

Two functions plan the appliance's CPUs:

- **`hwprofile.MakePlan(inventory, tier)`** (DP-02) splits the CPUs by tier fractions between
  VPP, Suricata and services. Its only use is System › Hardware.
  - It treats the CPU package as the NUMA node.
  - It ignores which ports the data plane uses.
  - It reserves Suricata cores that nothing pins (IDS-01 is open).
- **`hwprofile.EditionLayout(inventory, ports, count, workers)`** (ADR-0053) places VPP's main
  thread and workers on the ports' NUMA node, decides isolation, and is what the installer
  (and GencoreOS's first boot) applies, through `gencore-agent hwlayout`.

So System › Hardware can show a layout the appliance does not run. ADR-0053 left the
convergence to OS-05. OS-05 also asks for tier defaults: hugepages, a local ClickHouse or not,
the capture disk.

## Decision

1. **`EditionLayout` is the only placer.** `MakePlan(inventory, tier, ports, workers)` calls
   it and adds the tier's resource defaults:
   - **Worker count when none is set:**
     - *edge* and *virtual* keep `DefaultWorkers` (2, 3 or 4 by CPU count). These are the counts
       measured since 0.0.1, including on the customer's VMware VM.
     - *enterprise* and *datacenter* take 40% and 45% of the physical cores on the ports' node,
       at least `DefaultWorkers` and at most 16. Beyond 16, RSS spreading and the per-worker
       NAT tables cost more than they bring without measurements (PERF-02, unverified).
     - An installed appliance keeps its recorded `VPP_WORKERS` (ADR-0053 §4), so upgrades never
       change a running layout.
   - **Hugepages:** 2 MiB pages, 2 GB from 16 GB of memory, else 1 GB (`HugepagesMB`).
     - This is the installer's sizing, measured since 0.0.1. VPP's 64k buffers and DPDK fit in
       it, and more workers do not need more pages at that buffer count.
     - The installer now takes it from `hwlayout` (`HUGEPAGES_DEFAULT`) instead of its own copy
       of the rule. `HUGEPAGES` still overrides it.
     - The DP-02 planner's tier formula (base plus 0.5 to 1 GB per worker, in 1 GiB pages) is
       dropped: nothing applied it, and nothing measured it.
   - **ClickHouse beside the data plane:** the plan recommends it on enterprise and datacenter,
     and on smaller tiers from 16 GB of memory. The installer keeps `CLICKHOUSE=local` as its
     default and warns below 16 GB, as before. The plan's flag is the same rule, shown on
     System › Hardware.
   - **Suricata** gets no dedicated cores. It runs on the housekeeping CPUs until IDS-01 decides
     its pinning. The plan says so rather than listing cores that nothing uses.
2. **The installer's default count comes from the tier:** `gencore-agent hwlayout` without
   `-workers` or `-count` uses the tier's count (`TierWorkers`). The tier comes from detection
   or from `GENCORE_TIER`; an unknown tier is refused.
3. **System › Hardware shows the applied plan:**
   - the agent passes the data ports from its configuration;
   - it passes the worker CPUs from VPP's `startup.conf` (`corelist-workers`);
   - the page shows the main thread, the workers, the isolation and the warnings that are
     actually in effect.
4. **The capture disk** stays a configuration value (`capture_disk_percent`, ADR-0060), not a
   tier default. It depends on the disk, not the CPU class.

## Alternatives considered

- **Keep both functions.** Rejected: two answers to one question, and the visible one is
  wrong.
- **Tier fractions for every tier.** Rejected: it would change the worker counts measured on
  the customer's VM at the next upgrade.
- **Pin Suricata now.** Deferred to IDS-01, which needs its measurements (inline throughput by
  worker count).

## Consequences

- The tier planner is now NUMA-correct and port-aware. System › Hardware and the installer agree.
- Large servers get more workers by default. This is unverified on such hardware, which is
  why there is a cap of 16; the PERF-02 lab work replaces it with a measured value.
- Suricata pinning remains open (IDS-01).
