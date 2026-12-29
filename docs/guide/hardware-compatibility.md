# Gencore NGFW: hardware compatibility

Which network cards the data plane can use, how each is set up, and what Gencore has tested
(OS-07, ADR-0179). The matrix below is the one the installer uses; on a machine, `gencore-agent
nics` shows its own cards against it, before or after installation.

**Status values:**

- **validated**: Gencore's release tests ran on it;
- **supported**: the data plane's build has the card's DPDK driver, but Gencore has not yet
  tested the card (unverified);
- **fallback**: no DPDK driver; the port runs with AF_XDP on the kernel's driver, at a lower
  packet rate.

## Network cards

| Kernel driver | Cards | DPDK driver | How the port is given to the data plane | Status |
| --- | --- | --- | --- | --- |
| `virtio-pci` | virtio-net (KVM, QEMU, Proxmox, Google Cloud) | net_virtio | vfio-pci; AF_XDP without a virtual IOMMU | validated (CI live tests, KVM lab) |
| `vmxnet3` | VMware VMXNET3 | net_vmxnet3 | vfio-pci; AF_XDP without a virtual IOMMU | validated (customer site, lab VMware profile) |
| `ice` | Intel E810 | net_ice | vfio-pci | supported |
| `i40e` | Intel X710, XL710, XXV710 | net_i40e | vfio-pci | supported |
| `ixgbe` | Intel 82599, X520, X540, X550 | net_ixgbe | vfio-pci | supported |
| `igb` | Intel I350, I210, 82576 | net_e1000_igb | vfio-pci | supported |
| `igc` | Intel I225, I226 | net_igc | vfio-pci | supported |
| `iavf` | Intel E810 and X710 virtual functions | net_iavf | vfio-pci | supported |
| `mlx5_core` | NVIDIA/Mellanox ConnectX-4 Lx to ConnectX-7, BlueField | net_mlx5 | stays on `mlx5_core`; no IOMMU needed | supported |
| `bnxt_en` | Broadcom NetXtreme-E | net_bnxt | vfio-pci | supported |
| `ena` | AWS Elastic Network Adapter | net_ena | vfio-pci; AF_XDP without a virtual IOMMU | supported |
| `hv_netvsc` | Hyper-V and Azure synthetic NIC | (net_netvsc) | not yet supported by the installer | fallback |
| any other | | none | AF_XDP on the kernel's driver | fallback |

Notes:

- **Intel E810** needs its DDP package and firmware that matches Intel's DPDK compatibility
  table.
- **ConnectX** ports stay on the kernel's driver; DPDK's driver opens them through the verbs
  interface. The installer loads `ib_uverbs` and `mlx5_ib`.
- **Virtual machines** without a virtual IOMMU run their ports with AF_XDP (guide, section 2.2).

## Validated systems

Each row is one tested combination. A card is validated once the release tests pass on it:

1. the installer and first boot;
2. the lab feature checks (`tools/lab/feature-checks.sh`) and the smoke test;
3. a throughput run (`tests/perf`).

| Date | Release | System | Cards and firmware | Result | Tested by |
| --- | --- | --- | --- | --- | --- |
| 2026-12-08 | 0.0.2 | VMware VM | VMXNET3 | runs at the customer's site, installed with two hand patches to the installer; the lab's VMware profile (QA-04) repeats the checks | customer site |
| 2026-12-16 | 0.0.3 candidate | KVM VM (lab) | virtio-net | fresh install and upgrade tests pass | Gencore |

## Reporting a system

To add a system, send Gencore support:

- the output of `gencore-agent nics -json`;
- `ethtool -i` for each data port (driver and firmware versions);
- the release, and whether the checks above passed.

A failure is listed too, with the reason, and the matrix row changes if the whole family is
affected.
