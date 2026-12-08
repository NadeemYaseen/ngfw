# ADR-0063: GencoreOS first boot: one installer code path, answers on the boot partition, default port roles

- Status: accepted
- Date: 2026-12-07
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice
- Refines: ADR-0062 §4 (first boot) and its consequence "the machine-dependent parts move into
  Go (`hwplan firstboot`)", which this replaces. Task OS-01; OS-04 (installer) builds on it.

## Context

ADR-0062 split `install.sh` into what is the same on every machine (built into the image) and
what depends on the machine (first boot). The first half is done: `tools/install/static-setup.sh`
runs in the installer and, offline, in the image build. The second half is the larger part of
`install.sh`: the CPU and memory layout, hugepages, kernel arguments, NIC binding, VPP's
`startup.conf`, ClickHouse, `agent.json`, the admin password and the initial configuration
committed through the agent's API. That code is exercised by every release's fresh-install and
upgrade tests on the lab (docs/plan/09-release-process.md).

Three things the bundle installer gets from the operator's `install.conf` have no source on an
image that is written to a disk and powered on: which port is management, WAN and LAN; their
addresses; the admin password.

Practice elsewhere: OPNsense and pfSense images boot with default port roles in device order and
a default LAN address (192.168.1.1/24), and offer reassignment on the console; Fedora CoreOS and
Flatcar take an answer file (Ignition) from a partition or the cloud and otherwise come up with
DHCP on every port; appliances without a default password ask for one on first login (the agent
already offers `/api/v1/auth/setup` for this).

## Decision

1. **First boot runs the bundle installer's machine-dependent steps, the same script.**
   `install.sh --firstboot` (from `/usr/lib/gencore/setup` in the image) skips what the image
   already contains (packages, the agent binary, the static setup, the release copy kept for
   rollback) and runs the rest unchanged. One code path, tested by every release; moving it to
   Go is a refactor for later, not a prerequisite. `gencore-firstboot.service` runs it once
   (marker `/var/lib/gencore-os/firstboot.done`, so a factory reset runs it again); it enables
   and starts VPP and the agent itself, so it is not ordered before them.

2. **Answers: an `install.conf` on the boot partition.** `gencore/install.conf` on the EFI
   system partition, with the keys of the bundle's `install.conf`. FAT is writable from any
   operating system after the image is written to a disk, and the OS-04 installer writes the
   same file. First boot copies it into `/etc/gencore/install.conf` (without the password) and
   removes the file from the boot partition, so the password does not stay in clear text there.

3. **No answers: default port roles in PCI order.** The Ethernet ports, sorted by PCI address:
   the first stays with Linux as the management port (DHCP), the second is WAN (DHCP), the
   third LAN with 192.168.1.1/24, a fourth DMZ (10.20.0.1/24, if present). Fewer than three
   ports: first boot stops with a message on the console naming the answer file, and the
   management port keeps DHCP.

4. **No password in the answers: the web UI asks for one.** First boot sets a random temporary
   password, commits the initial configuration with it, logs out and removes it
   (`gencore-agent set-password -clear`), so the first login on the setup page chooses it. No
   default password exists at any time after first boot.

5. **Kernel arguments.** The IOMMU arguments (`intel_iommu=on iommu=pt`) are the same on every
   appliance and are in the image's command line: Debian's kernel leaves the Intel IOMMU off by
   default and has no vfio no-IOMMU mode, so without them no data port can be bound. The
   machine's isolation arguments go to `gencore/cmdline` on the boot partition (ADR-0062 §4)
   instead of GRUB's drop-in; the boot loader reads them from OS-03 (GRUB with RAUC). Until
   then the worker CPUs are not isolated on GencoreOS.

6. **ClickHouse.** Taken from the image when it contains the server packages; an image without
   them uses `CLICKHOUSE=none` unless the answers name a remote server. Including the
   packages in the image is part of OS-01.

## Alternatives considered

- **A Go `firstboot` subcommand (ADR-0062's consequence).** The right end state, but a second
  implementation of the installer now, tested only on the image; the release tests would
  cover one and not the other.
- **A console wizard asking for the port roles.** OPNsense does this; it needs someone at the
  console, which a remote or unattended install does not have. It can come with OS-04's
  installer, which writes the same answer file.
- **A default admin password.** Common on older appliances, rejected by current guidance
  (the UK PSTI Act and California SB-327 forbid universal default passwords).

## Consequences

- `install.sh` gains `--firstboot`; the bundle path is unchanged apart from that flag's
  branches, and the release tests still cover it.
- The image includes `install.sh`, `gencore-rollback` and `install.conf.example` under
  `/usr/lib/gencore/setup`, and the `gencore-firstboot` unit.
- Re-running on hardware changes (ADR-0062 §4) remains open: first boot records the machine
  (`/var/lib/gencore-os/machine`), a later step compares it.
