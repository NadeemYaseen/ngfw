# ADR-0081: GencoreOS A/B boot: GRUB, per-slot boot partitions, RAUC bundles and a health gate

- Status: accepted
- Date: 2026-12-16
- Deciders: Claude (contractor team); delivery plan M1 (OS-03, OS-04 export, AGT-08 rollback)

## Context

ADR-0062 §5 and §6 decided that GencoreOS updates by slots: RAUC writes the inactive slot, the
boot loader is GRUB with RAUC's grub backend, and the agent's health decides whether the new slot
stays. The image built so far (OS-01) boots slot A only, with systemd-boot and a unified kernel
image. This ADR settles the details:

- Where each slot's kernel lives. A slot's root is erofs verified by dm-verity. GRUB 2.12, the
  version in Debian 13, cannot read erofs; erofs support arrived in GRUB 2.14.
- How a slot's root hash reaches the kernel.
- How the per-device kernel arguments of ADR-0063 §5 reach the kernel. First boot writes them
  to the ESP, but nothing reads them yet.
- What "healthy" means, who marks a slot good, and what happens when nobody does.
- How a bundle and a disk image for VMware and KVM are produced.

## Decision

1. **Disk layout (GPT, fixed partition numbers):**

   | # | Label | Type | Size | Content |
   | --- | --- | --- | --- | --- |
   | 1 | `gc-esp` | ESP | 256 MB | GRUB, `grub.cfg`, `grubenv`, `gencore/` (answers, per-device arguments) |
   | 2 | `gc-boot-A` | Gencore boot slot | 512 MB | vfat: kernel, initrd, `slot.cfg` |
   | 3 | `gc-root-A` | root (x86-64) | 4 GB | erofs (verity data) |
   | 4 | `gc-verity-A` | root verity | 128 MB | dm-verity hash tree with superblock |
   | 5–7 | `gc-boot-B`, `gc-root-B`, `gc-verity-B` | as 2–4 | as 2–4 | empty until the first update |
   | 8 | `gencore-var` | Linux generic | rest | data (ADR-0062 §2), made by systemd-repart on first boot |

   The boot slot partitions have their own GPT type
   (`2bb5d4a5-7c2a-4c2b-9a0c-6f1b9d0e8a61`, Gencore boot slot), so that repart's data-partition
   definition (Linux generic) can never claim them. The sizes leave room for growth: the
   product's root is about 1.5 GB today.
   - The disk needs 9.5 GB before the data partition.
   - The installer and the guide ask for 64 GB or more.

2. **A slot is three partitions written together**: boot, root and verity. RAUC sees them as
   one slot group: the parent `rootfs` (bootname `A` or `B`) with the children `boot` and
   `verity`. All three are `raw` slots. A bundle carries one image for each.
   - The boot partition holds that release's kernel and initrd, and `slot.cfg`.
   - `slot.cfg` is the GRUB fragment that boots the slot. It holds the release's kernel
     arguments and the root hash.
   - The root hash is the trust anchor of the verified root. It sits in the slot's own boot
     partition, written by the same update. The ESP's `grub.cfg` carries no release data.
   - Secure Boot (a later step, ADR-0007) moves `slot.cfg` and the kernel into a signed
     unified kernel image on the same partition.

3. **The kernel finds its root by partition label, not by discovery.** The command line is:

   ```text
   root=/dev/mapper/root ro roothash=<hash>
   systemd.verity_root_data=PARTLABEL=gc-root-X systemd.verity_root_hash=PARTLABEL=gc-verity-X
   rauc.slot=X
   ```

   It also carries the release's base arguments and the device's. GPT auto-discovery matches
   partition UUIDs to the root hash, but RAUC writes partition contents, not GPT entries, so
   discovery cannot follow an update. `rauc.slot=` tells RAUC which slot is booted.

4. **GRUB on the ESP: a stable selector, built at image build time.**
   - **Build:** `grub-mkimage` builds the binary from Debian's `grub-efi-amd64-bin`, with the
     modules it needs built in. No module directory on the ESP. UEFI only.
   - **Slot choice:** `grub.cfg` picks the first slot in `ORDER` with `X_OK=1` and fewer than
     three attempts. It counts the attempt in `X_TRY` and boots that slot's `slot.cfg`.
   - **The rest:** it reads the device's arguments from `gencore/cmdline.cfg`. A menu lists
     both slots on the console for a manual choice.
   - **Who writes what:** RAUC's grub backend writes `ORDER`, `X_OK` and `X_TRY`:
     - mark-good sets `X_TRY=0`;
     - mark-active puts the slot first, with `X_OK=1` and `X_TRY=0`;
     - mark-bad sets `X_OK=0`.

   Three attempts rather than RAUC's example of one: a slot that is rebooted on purpose before
   its health is known must not count as broken. First boot's reboot for the isolation
   arguments is one such case, and an operator's restart is another.

5. **Health gate and rollback.**
   - **Who marks the slot good:** the agent, on every boot. When `/readyz` has been ready for
     five checks in a row (as ADR-0052's gate), it runs `rauc status mark-good booted`. That
     resets the attempt count and writes `/run/gencore-os/boot-good`.
   - **When nobody does:** `gencore-boot-check.timer` fires 15 minutes after boot, independent
     of the agent. If the slot was not marked good and the other slot is good, it marks the
     booted slot bad and reboots into the other one.
   - **When there is nothing to roll back to:** it only logs, and the health page shows the
     failure. Rebooting into nothing helps nobody.
   - **When the boot itself fails:**
     - A kernel panic reboots after 10 s (`panic=10`).
     - The initrd's emergency mode reboots after 30 s: on an appliance the root account is
       locked, so the emergency shell is a dead end.
     - The attempt count in `grubenv` then moves to the other slot after three attempts.
   - **The agent's state follows the release.** A new release may migrate the agent's state
     (configuration store, secrets, accounts) on its first start, which the previous release
     might not read.
     - An install records the update: the version, the slot it was installed from, and the boot
       ID.
     - At the new release's first start, before the agent opens anything, the agent copies its
       state directory to `/var/lib/gencore-os/update-snapshot`.
     - If the previous slot boots again, the agent puts that copy back before it starts.
     - Excluded are the spools and caches it rebuilds (telemetry, EVE spool, rule sets) and
       the captures. Also excluded is the append-only audit log, whose entries from the failed
       release must survive.
     - The record and the copy go when the new release is marked good.
     - This is ADR-0052's snapshot, applied to slots.
   - **Rollback reporting (AGT-08):** the restored previous release reports the rollback with
     the release that failed:
     - in its log and on System › Updates;
     - to Central, by resetting the updater's record of the `os` class, so a rollout sees the
       release as not installed.

6. **Bundles.** A RAUC bundle (`gencoreos-<version>.raucb`) holds:
   - the format: `verity`;
   - the compatible string: `gencore-ngfw-x86_64`;
   - the images: `root.img`, `verity.img` and `boot.vfat`.

   The bundle is signed with a CMS signature. The image's keyring (`/etc/rauc/keyring.pem`)
   holds the certificate authority that signs bundles.
   - **Development:** builds without keys create a development authority, kept outside the
     repository (`<out>/rauc-dev/`). Those images and bundles are marked `-dev` in their
     version and must not reach a customer.
   - **Releases:** the release authority comes from the key ceremony (SEC-02, ADR-0071), which
     gains an X.509 authority for RAUC next to the Ed25519 key for software-edition bundles.
   - **Install:** RAUC 1.13 from Debian, as a separate program (LGPL-2.1), with its D-Bus
     service.

7. **Disk image exports.** `os/export-image.sh` turns the disk image into a QCOW2 image (KVM)
   and an OVA.
   - The OVA holds a streamOptimized VMDK and an OVF with EFI firmware, 4 vCPUs, 8 GB, a
     64 GB disk, and three VMXNET3 NICs (management, WAN, LAN).
   - It also has the virtual IOMMU on (`vvtd.enable`), which DPDK's vfio-pci needs. This needs
     hardware version 14 or later.
   - The VMware side is not verified in our lab (KVM only); the customer's site is the first
     VMware test.

8. **Updates without Central.** The customer's appliances are not managed by Central, so the
   web UI installs a bundle directly.
   - **API:** `POST /api/v1/system/os/install` takes the bundle as the request body (at most
     4 GiB), with an admin session only, and is audited.
   - **Checks first:** RAUC checks the signature and the compatible string (`rauc info`)
     before anything is written.
   - **Install and reboot:** `rauc install` writes the standby slot in the background. A
     separate call reboots into it (`POST /api/v1/system/os/reboot`).
   - **Trust:** the agent never trusts the upload itself. The image's keyring decides, as for
     Central's offers (ADR-0022), which in addition pass TUF.

## Alternatives considered

- **Kernel inside the root, ext4 roots.** GRUB could read the kernel from an ext4 root, but
  ADR-0062 chose erofs with dm-verity. GRUB would read the kernel from an unverified file
  system either way, so a boot partition costs nothing in trust and keeps erofs.
- **Kernels for both slots on the ESP.** RAUC has no slot type for "files in a directory".
  Writing the ESP from a post-install hook would make the one shared partition part of every
  update, and an interrupted update could break both slots.
- **systemd-boot with boot counting.** Rejected by ADR-0062 §6. Also, a unified kernel image
  ignores the loader's command line only under Secure Boot; without it the loader's line
  replaces the root hash.
- **GPT auto-discovery of the root.** It does not follow an update, because RAUC does not
  rewrite partition UUIDs (§3).
- **Marking good from a separate unit that polls `/readyz`.** The agent already owns
  readiness and the updater. The independent part, the timer, needs no knowledge of health.
- **One boot attempt (RAUC's example `grub.cfg`).** A deliberate reboot before the gate would
  roll back a good release (§4).

## Consequences

- **Build:**
  - `os/build-image.sh` runs mkosi for slot A's parts (kernel, initrd, root, verity), then
    `os/image/assemble.sh`, which builds the ESP, the boot partition, the A/B disk and the
    bundle.
  - The build container gains GRUB, RAUC, squashfs-tools and qemu-utils.
  - The image gains `rauc`, `rauc-service` and `grub-common` (for `grub-editenv`, which
    RAUC's grub backend runs).
- **First boot** (`install.sh --firstboot`) writes `gencore/cmdline.cfg`, which GRUB reads.
  The isolation arguments now take effect after the first-boot reboot.
- **Tests:** `os/test-image.sh --ab` boots slot A, installs a bundle into B, boots B, then
  breaks B and checks that the appliance comes back on A by itself.
- **Disk space:** a disk smaller than 16 GB cannot hold the layout with a useful data
  partition. The installer (OS-04) refuses such disks.
- **Licences:** GRUB (GPL-3.0) is a separate program, the boot loader; register it in the
  licence policy. RAUC is already registered.
