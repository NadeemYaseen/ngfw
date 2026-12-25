# ADR-0086: GencoreOS installer ISO/USB

- Status: accepted
- Date: 2026-12-23
- Deciders: Claude (owner direction: settle open decisions by industry practice)
- Relates to: ADR-0062 (image composition), ADR-0063 (first boot), ADR-0081 (A/B layout), OS-04

## Context

GencoreOS ships as a disk image: OVA and QCOW2 for VMware and KVM (ADR-0081 §7). A physical
server, or a hypervisor without image import, needs install media: an ISO for a virtual CD or a
server's BMC, written to a USB stick for bare metal.

Firewall and appliance distributions all ship one. pfSense and OPNsense, VyOS, TrueNAS, Sophos
and Fortinet's VM ISO all work the same way:

- boot the media;
- answer a few questions on a text console that also works on a serial line;
- confirm that the disk is erased;
- the installer writes the system and reboots.

Most also take an answer file for unattended installs.

The slot's initrd (mkosi-initrd) already has everything an installer environment needs:

- systemd and udev;
- `mount`, `blkid`, `wipefs` and `partx`;
- drivers for the storage an appliance boots from: NVMe, AHCI, virtio, VMware PVSCSI and
  MPT, MegaRAID, and USB mass storage (xHCI, UAS);
- `isofs` and `vfat`.

## Decision

1. **The media boots the image's own kernel and initrd.** A small extra cpio is appended to the
   initrd; the kernel unpacks concatenated archives. It holds `gencore-installer` (Go, static)
   and its systemd target. GRUB starts it with
   `rd.systemd.unit=gencore-installer.target gencore.installer`, so the initrd runs the
   installer instead of looking for a root file system.
   - There is no second kernel or driver set to keep in step: the installer has exactly the
     hardware support of the system it installs.
2. **What it writes:** `gencoreos-ab.raw`, the same disk image as the OVA and QCOW2, gzip
   compressed on the media:
   - the ESP, slot A, and an empty slot B;
   - the data partition is made at first boot to fill the disk (ADR-0062).

   The installer works as follows:
   - **checks:** it verifies the image's SHA-256 against `gencore/SHA256SUMS` on the media while
     reading it;
   - **writing:** it clears old signatures at both ends of the disk, writes the image and skips
     runs of zeros, which are most of the empty slot B;
   - **re-reading:** it flushes and re-reads the partition table.

   The media's authenticity is that of the release (SEC-02: the ISO is signed with the bundle).
   The installer can only check that the copy on the media is intact.
3. **Questions** (text console, the same on VGA and serial). The installer asks for:
   - the target disk, 16 GB or more; the boot media itself is never offered;
   - the host name;
   - the ports, listed with PCI address, MAC, driver and link state:
     - the **management** port, on DHCP or a static address with gateway and DNS;
     - the **WAN** port, on DHCP or static;
     - the **LAN** address;
     - the defaults are ADR-0063's PCI order;
   - the admin password, asked twice and not shown. It may be left empty, and the web UI then
     asks for it, as in ADR-0063.

   It then shows a summary and asks the operator to type `erase` before it writes anything.
4. **Answers go where first boot reads them:** `gencore/install.conf` on the new disk's ESP
   (ADR-0063 §2). First boot learns `MGMT_PCI`, `MGMT_ADDRESS`, `MGMT_GATEWAY` and `MGMT_DNS`:
   - with a static address, it gives the management port a networkd configuration of its own;
   - DHCP stays the default.
5. **Unattended install:** `gencore/auto.conf` on the media holds the same keys plus:
   - `INSTALL_DISK`: a device name, or `first`, the first disk that is large enough;
   - `INSTALL_DONE`: `reboot`, the default, or `poweroff`.

   With it, the installer asks nothing. `os/make-iso.sh --answers` puts the file on the ISO.
   The automated test uses it.
6. **Media:** a UEFI-bootable ISO 9660 image, made with xorriso (a build tool, never shipped),
   that is also hybrid for USB (`dd` to a stick). The ESP image inside holds GRUB, with two
   entries: VGA console or serial console.
   - Legacy BIOS boot is not supported, the same as for GencoreOS itself (ADR-0081).

## Alternatives considered

- **A separate installer image (Debian live, debian-installer):** a second operating system to
  build, patch and keep compatible with the hardware. Rejected.
- **Install by booting the full GencoreOS image from the ISO** (a live system): this needs the
  verity root on ISO 9660 or in memory (more than 1 GB) for what is a disk copy. Rejected.
- **A TUI library** (bubbletea and others) or `dialog`/`whiptail` menus: numbered choices on a
  line console work the same on serial lines, KVM consoles and BMCs, and need no dependency.
  Rejected.
- **Partition the disk and install slot A through RAUC:** the disk image already is that
  layout, built once (ADR-0081) and used by the OVA and QCOW2, so a second partitioning code
  path is avoided. Rejected.

## Consequences

- `os/make-iso.sh <out dir> [--answers file]` builds `gencoreos-<version>.iso` from
  `build-image.sh`'s output. The release signs it like the bundle.
- `os/test-image.sh --iso` installs from the ISO onto an empty disk in QEMU (unattended), then
  boots the disk.
- Installing over an existing GencoreOS disk erases it. The installer says so; keeping the data
  partition (a "reinstall") is not offered.
