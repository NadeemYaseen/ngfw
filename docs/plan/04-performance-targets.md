# Performance Targets and Measurement Method

All numbers are commitments to be verified by our own CI benchmarks (TRex, CSIT-like
methodology: NDR/PDR binary search, 64B and IMIX, 60 s trials, 3 runs). Vendor figures
in research docs are unverified and are not targets.

## Reference platforms

- **ENT-24**: 24 cores (e.g. EPYC 9004/Xeon SPR), 64 GB, Intel E810 2×100G (or 4×25G), NVMe 2 TB.
- **EDGE-8**: 8 cores (Xeon-D/Atom P/ i5-class), 16 GB, 2×10G (X710/i226).
- **DC-64**: 64 cores, 256 GB, 2×100G ConnectX-6/E810, NVMe 8 TB (Phase 4).

## Targets (ENT-24 unless stated), IMIX unless stated

| Metric | Phase 1 (0.1) | GA (1.0) |
|---|---|---|
| L3 forwarding, 8 workers, 64B | ≥ 40 Mpps | ≥ 60 Mpps |
| Stateful FW (zone policy, 1k rules), established sessions | ≥ 40 Gbps | ≥ 100 Gbps |
| New sessions/sec (TCP) | ≥ 500k/s | ≥ 2M/s |
| Concurrent sessions | 4M | 32M |
| NAT44 throughput | ≥ 30 Gbps | ≥ 80 Gbps |
| IPsec AES-GCM-256 (SW) | ≥ 10 Gbps | ≥ 20 Gbps (≥ 40 with QAT) |
| WireGuard | ≥ 8 Gbps | ≥ 15 Gbps |
| DPI (gdpi) enabled, FW throughput retained | n/a | ≥ 85% of FW figure |
| IPS inline (Suricata 6 workers, ET Open) | n/a (Ph2: ≥ 5 Gbps) | ≥ 10 Gbps; ≥ 20 Gbps on DC-64 |
| Packet capture sustained to NVMe | n/a | ≥ 10 Gbps |
| Flow records/sec into ClickHouse (per appliance) | 50k/s | 200k/s |
| Config commit latency (1k rules) | < 2 s | < 1 s |
| HA failover (VRRP, connection-less / stateful) | n/a | < 3 s / < 1 s |
| EDGE-8 stateful FW / IPS | ≥ 5 Gbps / ≥ 1 Gbps | ≥ 10 Gbps / ≥ 2 Gbps |

## Method

- `tests/perf/` TRex profiles (stateless + ASTF stateful), results JSON → ClickHouse `perf_runs`, regressions > 5% fail CI nightly.
- Latency: p50/p99 at 50% NDR.
- Soak: 72 h at 70% NDR with session churn; zero crashes/leaks (memory growth < 1%).
- Scale tests: 100k policy objects, 10k rules, 1,000 devices in Central (synthetic agents).

## Measurements

### Central fleet simulation (CEN-10, 2026-11-16)

Our own measurements with `gencore-fleetsim` (`agent/cmd/gencore-fleetsim`). It enrols simulated
devices with the real agent client, heartbeats, applies pushes in memory and optionally streams
flows. The dev box has 8 shared cores. Central, PostgreSQL 18, ClickHouse and the simulator all
run on that one machine, so these are lower bounds for a dedicated deployment.

| Scenario | Result |
|---|---|
| Enrol 1,000 devices (64 parallel, auto-approve) | 3.2 s (≈ 310/s) |
| Group deploy: compile + validate + store 1,000 versions | 1.6 s |
| Push applied and confirmed on 1,000 devices, 10 s heartbeat | 20.7 s (two heartbeats: fetch+commit, then confirm) |
| Heartbeat latency, 1,000 devices at 10 s | p50 87 ms, p99 645 ms |
| Central RSS with 1,000 devices | ≈ 120 MB |
| 200 devices × 100 flows/s through the ingest gateway | 19,500 rows/s sustained, 0 errors (heartbeat p50 287 ms under that load) |

With the production 60 s heartbeat, a push to 1,000 devices completes in about two minutes,
inside the CEN-10 target of 5 minutes. The ingest number is limited by the shared box. The
CEN-10 target of 200 k flows/s needs a dedicated run (per-row re-encoding is the known cost,
ADR-0020). CI runs a 20-device smoke version on every change.
