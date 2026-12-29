# ADR-0175: A memory budget for nDPI in the data plane

- Status: accepted
- Date: 2026-12-28
- Deciders: Gencore (product owner), Nadeem Yaseen (contractor), Claude

## Context

gdpi (ADR-0032) gives each new flow an nDPI flow structure, and nDPI allocates more while it
dissects (host names, certificates, protocol state). Its detection modules hold their automata.
All of it comes from libc `malloc`, outside VPP's heap.

Only the number of flows is bounded: 64 Ki per thread (`flows-per-thread`). A flood of new
flows, or flows that make nDPI keep large state, can grow the process by hundreds of
megabytes. On a 4 GB virtual appliance, which also runs ClickHouse and Suricata, that ends with
the kernel's out-of-memory killer. DPI-07 asks for memory caps.

Industry practice: DPI and IDS engines have a memory budget ("memcap": Suricata's flow, stream
and app-layer memcaps; Snort 3's memory caps). When it is used up, new flows are not inspected
(bypass) and a counter says so; traffic is not dropped. Forwarding must never depend on the
classifier's memory.

## Decision

1. **Count nDPI's memory.** gdpi installs nDPI's allocator functions
   (`ndpi_set_memory_alloction_functions`) in its init function, before any detection module
   exists:
   - every function (malloc, calloc, realloc, aligned allocation, free, and the flow
     allocator) uses libc as before;
   - each keeps a process-wide atomic count of the bytes held, as glibc's usable size of the
     block. No header is needed, and a block nDPI frees through another path cannot corrupt
     the count's pairing.
2. **The budget:** `gdpi { memory-mb <n> }` in startup.conf. The default is an eighth of the
   machine's memory, at least 256 MB and at most 4 GB. `memory-mb 0` turns the budget off.
3. **Over the budget, new flows are tracked but not given to nDPI.** This is the path gdpi
   already took when an allocation failed:
   - the flow's counters, rule limits and steering work as usual;
   - it is not classified, so application rules do not apply to it (fail-open, as for any
     unclassified flow);
   - flows already being classified continue.

   The node counter `nDPI memory budget used up, flow not classified` (Prometheus
   `gencore_vpp_errors_total`) and `show gdpi` (memory held, the budget, flows not
   classified) show it.
4. The extractors' per-flow buffers (ADR-0128) stay on VPP's heap, which has its own fixed size.

## Alternatives considered

- **Refuse allocations over the budget (return NULL).** Rejected: nDPI does not handle a
  failed allocation everywhere, and a crash of VPP is worse than an unclassified flow.
- **A per-thread budget.** Rejected: the modules and flows are unevenly spread over threads, and
  one shared atomic counter is cheap at allocation rates.
- **Lower `flows-per-thread` instead.** Rejected: it limits the flows tracked (counters, limits,
  steering), not only classification, and does not bound nDPI's per-flow growth.
- **Drop new flows over the budget.** Rejected: the classifier's memory must not stop traffic.

## Consequences

- With the default budget, nDPI on the dev box held 10.2 MB of 980 MB after the DPI tests.
- With `memory-mb 5`, every new flow was tracked and counted as not classified, and traffic
  passed.
- Flows over the budget get no classification or end record from gdpi. Their connection
  records from the flow probe are unchanged.
- The `tools/vpp-dev/vpp-dev.sh` option `GC_VPP_STARTUP_EXTRA` adds a startup.conf stanza for
  such tests.
- Task DPI-07.
