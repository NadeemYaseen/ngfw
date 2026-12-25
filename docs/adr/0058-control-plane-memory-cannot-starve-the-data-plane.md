# ADR-0058: The control plane's memory cannot starve the data plane

- Status: accepted
- Date: 2026-12-05
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice

## Context

The first PERF-05 soak (build 500370a, 4 GB lab appliance) found a memory leak in the agent's
IPFIX collector (fixed in bdacf99). The agent grew to 1.35 GB. Available memory stayed at
0–20 MB for over 30 minutes, and then VPP aborted with "worker thread deadlock".

- The appliance has no swap. Under memory pressure the kernel evicts file-backed pages,
  including code.
- A VPP worker that faults on its code can miss the 1 s barrier timeout of a release build.
- When it does, VPP panics, and traffic stops until VPP restarts.

Neither the agent nor VPP had any memory limit or OOM preference, so one bug in management
code stopped forwarding. Appliances commonly fence the control plane: per-daemon cgroup limits
on Linux-based NOSes, and a protected data plane that is the last process to be killed.

## Decision

1. **The agent runs with `MemoryMax=40%`** of RAM in its systemd unit, set by the installer and
   the lab provisioning.
   - Its helpers run in the same cgroup and share the budget (`suricata -T`, ADR-0037).
   - At the cap, the kernel kills the agent alone. `Restart=on-failure` brings it back, and
     forwarding continues meanwhile (the agent is not in the packet path).
   - 40% leaves room for VPP (hugepages, set aside at boot), Suricata and the OS. On the 4 GB
     lab appliance it is about 1.6 GB, about five times the agent's working set under the soak
     load.
2. **The agent's Go soft memory limit is half its cgroup limit.** The agent reads `memory.max`
   at startup and calls `debug.SetMemoryLimit`. `GOMEMLIMIT` overrides it. The GC then works
   harder long before the hard cap, and the other half is left for helpers.
3. **VPP gets `OOMScoreAdjust=-900`.** If the system as a whole runs out, the OOM killer picks
   VPP last.
4. **The soak verdict stays strict.** Any growth of RSS or heap still fails PERF-05. The cap
   limits the harm a leak can do in the field; it does not replace finding the leak.

## Alternatives considered

- **`MemoryHigh` (throttling) instead of `MemoryMax`.** A leaking agent would crawl
  indefinitely: the API and commits would slow down, but nothing would restart it. A kill and
  restart is the better failure.
- **Run helpers in their own units.** That is cleaner accounting, but it would change how
  ruleset tests are run and reported. It can come later if `suricata -T` with large rulesets
  needs more than its share.
- **Swap.** Swap would only postpone the stall, and appliances usually run without it.

## Consequences

- A leak in the agent now costs a restart of management (a few seconds of API), not traffic.
  Restarts are visible in the soak report and in systemd's restart counter.
- The installer and `install.sh --upgrade` rewrite the units, so updated appliances get the
  limits.

## Addendum 2026-12-07: no transparent huge pages for the agent

In the second PERF-05 soak, the agent's RSS grew by 40 MB a day while its Go heap stayed flat
(+5.5 MB a day).

- **Cause:** the appliance runs with transparent huge pages set to "always" (Debian's default)
  and `khugepaged/max_ptes_none` at 511, and 260 MB of the agent's RSS were huge pages.
  khugepaged folds the heap pages the Go runtime has returned to the kernel back into huge
  pages. RSS then creeps towards the heap's reservation (560 MB at the check) while the heap
  itself does not grow.
- **Decision:** the agent disables THP for its own process at startup
  (`prctl(PR_SET_THP_DISABLE)`); helpers it starts inherit this. The system setting stays as
  it is, because VPP's memory is not involved and changing THP for the whole appliance would
  need its own measurement.
- **Verification:** the next soak.
