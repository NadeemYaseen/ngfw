# ADR-0062: GencoreOS image composition: what is built in, what first boot decides, where state lives

- Status: accepted
- Date: 2026-12-07
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice
- Refines: ADR-0007 (GencoreOS = Debian 13 immutable image with RAUC A/B). Its decisions
  stand; this records how the software edition's installer (OS-11, ADR-0052, ADR-0053) maps
  onto an image. Tasks OS-01..04.

## Context

The software edition installs on a customer's Debian with `install.sh`, which does at install
time, on a writable system, everything an appliance needs: Debian and Gencore packages, the
CPU and memory layout of the machine (`hwplan`, ADR-0053), kernel arguments through GRUB, NIC
binding to vfio-pci, VPP's `startup.conf`, ClickHouse, the agent's certificate and secrets,
the admin password and the initial configuration, and a snapshot for rollback (ADR-0052).

An image has a read-only root that is identical on every appliance and verified block by block
(dm-verity). Each of those steps therefore moves to one of three places. Immutable appliance
systems agree on the split: Fedora CoreOS and Flatcar (read-only `/usr`, writable `/var`,
`/etc` changed only by first-boot provisioning), Talos, and RAUC-based embedded appliances
(read-only rootfs per slot, one shared data partition).

## Decision

1. **Build time: everything identical on every appliance.** The root file system of a slot
   holds Debian 13 (minimal), the kernel, systemd, the Gencore packages (VPP and its plugins,
   the agent, Suricata, FRR, Kea, Unbound, ClickHouse server) at the versions of the release,
   their units, and the defaults the installer writes today that do not depend on the
   machine. It is built with mkosi from the same packages as the bundle, and is read-only,
   protected by dm-verity, with the root hash on the kernel command line of its boot entry.

2. **State: one writable data partition mounted at `/var`.** It is shared by both slots and
   survives updates: the agent's configuration store, secrets and certificate
   (`/var/lib/gencore-agent`), ClickHouse (`/var/lib/clickhouse`), rule sets, captures, logs
   (`/var/log`, its own volume with a quota, as ADR-0007 asks), and the first-boot results
   below. The partition is created and grown to the disk by systemd-repart on first boot.
   `/home` and `/root` live on it too; nothing else under `/` is writable except `/tmp` and
   `/run` (tmpfs).

3. **`/etc` is the image's, with a writable overlay.** `/etc` is an overlayfs: the image's
   `/etc` as the lower layer, `/var/lib/gencore-os/etc` as the upper layer. Files the
   appliance writes at run time (machine-id, the management interface's network file, the
   hostname, SSH host keys) land in the upper layer. An update replaces the lower layer; a
   factory reset empties the upper layer and the data partition.

4. **First boot: what depends on the machine or the device.** A first-boot unit
   (`gencore-firstboot`, before VPP and the agent) runs the steps of `install.sh` that depend
   on the machine, with the same code:
   - the CPU and memory layout (`hwplan`), VPP's `startup.conf` and the hugepage unit's
     parameters, written into the `/etc` overlay;
   - the kernel arguments for isolation and IOMMU, written to the boot partition as a
     per-device file that every slot's boot entry includes (not part of either slot, so
     updates keep it); a reboot follows when they changed;
   - the data NICs bound to vfio-pci (by PCI address, kept in the overlay);
   - the agent's certificate, secrets and device ID;
   - the management address and the admin password: from the installer's answers (OS-04) or
     an answer file on the boot medium, else DHCP and the setup page the agent already
     offers (`/api/v1/auth/setup`).

   The same unit runs again when the hardware changes (another NIC, more CPUs): it compares
   the machine with what it recorded.

5. **Updates are slots, not packages.** RAUC writes the new release's root file system into
   the inactive slot, switches the boot entry and reboots; the health gate of ADR-0052 (agent
   ready within its timeout) marks the slot good, else the boot loader falls back to the old
   slot. Package installation on a running appliance is not supported. The configuration
   store's migrations run at the first start of a new release, as with the bundle.

6. **Boot loader: GRUB with RAUC's grub backend.** It is the most proven A/B integration on
   x86 (boot attempts per slot in grubenv), and reads the per-device argument file. Secure
   Boot with signed unified kernel images is a later step (ADR-0007: optional), which would
   move to systemd-boot and signed command-line add-ons.

## Alternatives considered

- **Writable root, packages as today (a preinstalled bundle on a disk image).** Fastest to
  build, but loses what ADR-0007 wanted: verified, identical roots and atomic rollback.
- **`/etc` entirely on the data partition (symlinks or a bind mount).** An update could not
  change a default without a migration step, and a factory reset would have to know every
  file. The overlay gives both for free.
- **Kernel arguments baked into each slot's entry.** They depend on the machine, so every
  appliance would need its own image.
- **systemd-boot now.** Simpler with unified kernel images, but its A/B counting with RAUC is
  younger than GRUB's, and Secure Boot is not yet needed.

## Consequences

- `install.sh`'s steps are split into build-time configuration (mkosi) and a first-boot
  program; the machine-dependent parts move into Go (`hwplan` grows a `firstboot` subcommand)
  so the bundle installer and the image share them.
- OS-01: mkosi configuration for the slot image and the disk layout (ESP/boot, slot A, slot
  B, data); boot in the lab VM. OS-03: RAUC bundle, signing, health gate. OS-04: installer
  medium writing the disk layout and the answers.
- The software edition (bundle on the customer's Debian) stays for customers who install on
  their own Debian; both editions ship the same packages.
