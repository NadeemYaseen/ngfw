# ADR-0007: GencoreOS = Debian 13 immutable image with RAUC A/B signed updates

- Status: accepted
- Date: 2026-11-13

## Context

Appliance OS needs reproducible builds, atomic rollback-safe updates, hardening and a
small attack surface. Debian has current VPP/DPDK/Suricata/FRR toolchains and a 5-year
LTS cadence.

## Decision

- Base: Debian 13 (trixie) minimal, built with mkosi into a read-only root (dm-verity),
  separate `/data` (configs, ClickHouse, pcaps) and `/var/log`.
- Updates: RAUC symmetric A/B slots, bundles signed with Gencore keys (HSM-held), delta/
  streaming updates, automatic rollback on failed health check; optional UEFI Secure Boot
  with shim + signed kernel; TPM2-sealed disk encryption for `/data` optional.
- Kernel: Debian kernel with hugepages, isolcpus/nohz_full for VPP workers, vfio, IOMMU.
- Services: systemd; hardened units; no SSH by default (console + web); firewalling of
  the management plane by VPP punt policy and nftables on the LCP namespace.
- Form factors: bare-metal ISO/USB installer, OVA/qcow2, cloud images (AWS/Azure/GCP).

## Alternatives considered

- Yocto: maximum control, highest build cost; team familiarity lower.
- Ubuntu base (as TNSR): Canonical IP policy complicates redistribution of branded images.
- Mender: server is enterprise-licensed. OSTree: fine, but RAUC is simpler for whole-image + verity.

## Consequences

- Tasks OS-01..OS-10. Image signing key ceremony before first customer build (SEC-02).
