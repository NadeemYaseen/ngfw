# ADR-0179: NIC driver matrix and the hardware compatibility process

- Status: accepted
- Date: 2026-12-29
- Deciders: Gencore (product owner), Nadeem Yaseen (contractor), Claude

## Context

OS-07 asks for a hardware compatibility list (HCL) process and a NIC driver matrix. Gencore buys
no reference hardware (OPEN-Q2, LAB-01 blocked), so physical cards are validated only when a
customer or partner runs them.

ADR-0002 planned VPP's native rdma driver for NVIDIA/Mellanox ConnectX, with DPDK's mlx5 driver
as the fallback. What was built does not match it:

- The installer binds every data port to vfio-pci and lists it in `dpdk {}`.
- DPDK's mlx5 driver does not work on vfio-pci. It shares the port with the kernel's mlx5_core
  over the verbs interface (DPDK's mlx5 guide, unverified here without the card). A ConnectX
  port given to vfio-pci would not come up.
- The agent has no rdma interface kind, so `hwprofile`'s plan ("rdma, created via API by the
  agent") had no implementation behind it.

Our DPDK build, checked in `dpdk_plugin.so` on 2026-12-29, contains these drivers: net_mlx5 (with
rdma-core linked in), net_ice, net_i40e, net_ixgbe, net_e1000_igb, net_igc, net_iavf, net_bnxt,
net_ena, net_vmxnet3, net_virtio and net_netvsc.

## Decision

1. **One matrix in code**, `pkg/hwprofile` (`NICFamilies`, `LookupNIC`). It is keyed by the
   kernel driver Linux binds the card to. Each row gives:
   - the cards;
   - the DPDK driver;
   - the binding: `vfio-pci`, `kernel` (mlx5 only) or `af_xdp`;
   - Gencore's validation status:
     - **validated**: a Gencore test ran on it (virtio and VMXNET3 so far);
     - **supported**: DPDK's driver is in the build, but Gencore has not tested the card;
     - **fallback**: no DPDK driver, so the port runs with AF_XDP.

   Only families whose DPDK driver is in the build are listed as supported.
2. **ConnectX goes through DPDK's mlx5 driver, with the port on mlx5_core.**
   - The installer loads `ib_uverbs` and `mlx5_ib` and leaves the port on its driver.
   - The port does not need an IOMMU; a machine whose ports are all ConnectX installs without
     one.
   - VPP's native rdma driver stays unused until a measurement on the cards favours it. That
     needs hardware (PERF-02).
   - `hwprofile`'s plan says `dpdk` for Mellanox.
3. **Cards without a DPDK driver.** With `PORT_DRIVER=auto` the installer uses AF_XDP for all
   ports, with a warning. With `PORT_DRIVER=dpdk` it refuses and says why.
4. **`gencore-agent nics`** shows the machine's cards against the matrix, before or after
   installation. It has a table and a `-json` form; `-binding PCI` answers the installer. A
   port already on vfio-pci from an earlier installation stays a vfio-pci port.
5. **The process** (`docs/guide/hardware-compatibility.md`):
   - a card moves from supported to validated when the release tests (`tools/lab/feature-checks.sh`,
     the smoke test and a throughput run) pass on it, at Gencore or at a site;
   - the result is recorded with the release, firmware and date;
   - a card that fails is listed with the reason, and the matrix row says so.

## Alternatives considered

- **Native rdma driver now.** It needs an agent interface kind, read-back and tests. It cannot
  be verified without a card, and DPDK's mlx5 is the more widely deployed path. Deferred.
- **Keep binding everything to vfio-pci.** Rejected: it breaks ConnectX.
- **A per-device-ID list.** DPDK keeps its own; the kernel driver identifies the family, and the
  family is what the installer needs. Per-card results go in the HCL page.

## Consequences

- ConnectX installs as documented by DPDK. This is untested by Gencore until a card is
  available; it is marked supported, not validated.
- The guide's network card section points to `gencore-agent nics` and the HCL page.
- Task OS-07. ADR-0002's driver plan is narrowed as above; ADR-0002 is not edited.
