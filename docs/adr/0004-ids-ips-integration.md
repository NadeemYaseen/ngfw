# ADR-0004: Suricata inline via VPP memif (DPDK vdev), policy-steered

- Status: accepted
- Date: 2026-11-13

## Context

Suricata (GPLv2) must stay a separate process. Options: AF_PACKET via linux-cp tap
(slow), DPDK memif vdev from VPP (works per community reports, no RSS on memif),
libsuricata embedded in VPP (crashes, immature), or VPP snort shm protocol (Snort only).

## Decision

- Gencore `gsteer` VPP plugin: per-zone-pair policy decides none / IDS copy / IPS inline.
  It hashes flows symmetrically onto N memif queue pairs (one per Suricata worker core),
  and for IPS waits for the packet to return on the paired memif before forwarding
  (`copy-mode: ips` on the Suricata side). Fail-open or fail-closed is per policy.
- Elephant-flow bypass: after gdpi classifies a flow as a bulk/trusted app or after N MB,
  gsteer marks the session "bypass" so Suricata only inspects the beginning of flows.
- Suricata runs with `--dpdk` as DPDK primary with isolated EAL (`--file-prefix`), pinned
  cores, EVE JSON to a unix socket consumed by gencore-agent.
- Phase 4 option: implement a Suricata capture module speaking VPP's snort shm protocol
  (zero copy) and upstream it.

## Alternatives considered

- libsuricata in-process: license risk (GPL linking) and instability. Rejected.
- Span to AF_PACKET: ~1–3 Gbps ceiling. Rejected except for low-end profile.

## Consequences

- Must benchmark memif IPS path early (task PERF-04); if below target, prioritize the shm capture module.
- Suricata rule management, reload, and tuning become part of gencore-agent (tasks IDS-01..08).
