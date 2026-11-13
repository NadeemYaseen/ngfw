# ADR-0002: Data plane is FD.io VPP with DPDK and VPP native drivers

- Status: accepted
- Date: 2026-11-13

## Context

Requirement: high-performance packet processing with VPP and DPDK. VPP 26.x bundles DPDK
25.11, offers native drivers (rdma for Mellanox, avf/iavf, af_xdp, virtio, igc-class
Intel), and a mature plugin graph.

## Decision

- Track VPP 26.06 (upgrade to each new release within one quarter after CSIT report).
- Physical NICs: DPDK `vfio-pci` drivers for Intel E810 (ice) / X710 (i40e) / X550; VPP
  native `rdma` for Mellanox ConnectX-5/6/7 (fallback DPDK mlx5); `af_xdp` for unsupported NICs (degraded mode).
- Virtual appliance: virtio-net native, vmxnet3 via DPDK, ENA via `dev_ena`, SR-IOV VFs via avf.
- Linux integration via `linux-cp` + `linux-nl` plugins so FRR, strongSwan, Kea, Unbound run unmodified.
- Build VPP from source in our CI (reproducible, patched as needed, patches kept in `dataplane/patches/` and upstreamed).

## Alternatives considered

- Kernel netfilter/nftables + XDP: easier but caps at ~10–20 Gbps per box and lacks the graph model.
- DPDK-only custom pipeline (no VPP): reinventing routing, NAT, IPsec, ACL, IPFIX.
- eBPF-based NGFW: not mature for stateful NAT/IPsec at line rate.

## Consequences

- Hardware compatibility list must be maintained (task OS-07).
- Cores dedicated to VPP workers; service plane (Suricata, agent, ClickHouse) on remaining cores (task DP-02 CPU layout).
