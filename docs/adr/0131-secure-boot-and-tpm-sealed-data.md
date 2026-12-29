# ADR-0131: UEFI Secure Boot through shim, signed per-slot kernel images, and a data partition sealed to the TPM

- Status: accepted
- Date: 2026-12-25
- Deciders: Claude (contractor team), decided by industry practice (the product owner wants
  decisions settled, not asked back); OS-10, follows ADR-0007, ADR-0062, ADR-0081, ADR-0124

## Context

GencoreOS (ADR-0062, ADR-0081) boots GRUB from the ESP, which picks slot A or B and loads that
slot's kernel and initrd from the slot's boot partition; the root is erofs under dm-verity and its
hash is on the kernel command line (`slot.cfg`). Nothing verifies GRUB, the kernel, the initrd or
the command line: anyone at the console or with the disk can change the root hash and boot
anything. The data partition (`/var`: configuration, secrets, logs, captures) is plain ext4;
ADR-0124 encrypts the secret store under a KEK sealed to the TPM, but not the rest.

Constraints:

- The first customer runs a VMware VM (0.0.2, software edition). VMware VMs, KVM with OVMF's
  "ms" variables and almost every server ship firmware whose db trusts only Microsoft's keys.
  Enrolling our own key into db needs the platform owner's key (custom mode), which VMware does
  not offer in its UI.
- Appliances restart unattended: no passphrase at boot.
- Updates must never brick a running appliance; an upgrade from a release without this must keep
  booting; encrypting existing data is opt-in or done at a controlled point.
- Measured on Debian 13 (shim 16.1, GRUB 2.12-9+deb13u4, systemd 257) in QEMU with OVMF:
  Debian's GRUB under Secure Boot refuses to load anything without shim's protocol
  ("shim_lock protocol not found"); shim, through GRUB, refuses kernel images above about 60 MB
  (54 MB passes, 64 MB fails; the Authenticode check of the larger image fails whether signed by
  sbsign or systemd-sbsign; the cause in shim was not identified).

Industry practice: Debian, Ubuntu, RHEL and SUSE boot through Microsoft-signed shim and let the
owner add their own key as a Machine Owner Key (MOK) with MokManager at the console; systemd's
model (ParticleOS, mkosi, Fedora's UKI work) puts kernel, initrd and command line into one signed
unified kernel image (UKI) and seals disk keys to PCR 7 plus a signed PCR 11 policy
(systemd-cryptenroll, systemd-repart `Encrypt=tpm2`), so updates need no resealing; BitLocker
and Ubuntu's TPM FDE also bind to PCR 7 (Secure Boot state and the certificates that verified the
boot) with a recovery key for when measurements change.

## Decision

1. **Chain: shim → GRUB → signed UKI.**
   - The ESP's removable-media loader `EFI/BOOT/BOOTX64.EFI` is Debian's shim (signed by
     Microsoft's UEFI CA 2011 and 2023), next to `grubx64.efi` and MokManager (`mmx64.efi`).
   - GRUB stays the slot selector of ADR-0081. It is Debian's build assembled with
     `grub-mkimage` (modules built in, now with `chain` and `peimage`), signed with our image
     signing key. Its SBAT metadata is copied from Debian's signed GRUB of the same version (the
     build checks the version), plus `grub.gencore,1`.
   - Without Secure Boot shim verifies nothing and loads GRUB: the same files work with Secure
     Boot on and off (measured both ways).
   - Rejected: systemd-boot with our key in db (needs custom-mode key enrolment, impossible on
     VMware's UI; also ADR-0081 rejected systemd-boot for A/B); our GRUB without shim (Debian's
     GRUB refuses, measured); Debian's own signed GRUB (fixed prefix `/EFI/debian`, cannot carry
     our slot logic).
2. **Key enrolment: our certificate as a MOK.** The image certificate is on the ESP
   (`gencore/secureboot.der`) and in the image (`/usr/lib/gencore-os/secureboot/gencore-db.der`).
   With Secure Boot on and the key not enrolled, shim refuses GRUB and starts MokManager
   (measured); the administrator chooses "Enroll key from disk", picks the file, confirms and
   reboots: once, at the console (VMware's console is enough). Machines whose owner manages db
   can add the certificate to db instead; shim checks db too. Firmware without Microsoft's UEFI CA
   (owner keys only) is not supported in this release.
3. **Slots carry signed UKIs.** Each boot partition holds `uki-A.efi` and `uki-B.efi`: the same
   kernel and initrd, each with its slot's command line built in (root hash, the slot's
   `PARTLABEL`s, `rauc.slot=`), because RAUC writes the same partition image into either slot.
   `slot.cfg` chainloads `uki-$slot.efi`. ukify builds them in `os/image/assemble.sh`, signs them
   (sbsign) and embeds the PCR public key and the signed expected PCR 11 values for the
   `enter-initrd` phase. Under Secure Boot systemd-stub ignores GRUB's command line and uses the
   built-in one, so the root hash and the slot cannot be changed at the GRUB prompt. Without
   Secure Boot the stub takes GRUB's line, which also carries the machine's arguments
   (`gc_device_args`, ADR-0084) as before.
   - **Consequence:** under Secure Boot the per-device CPU isolation arguments (isolcpus,
     nohz_full, rcu_nocbs, irqaffinity) are not applied. Signed per-device arguments would need a
     signing key on the appliance, which would defeat Secure Boot. Follow-up: apply isolation at
     run time (cgroup cpuset isolated partitions, IRQ affinity); the cost to the data plane under
     Secure Boot is unmeasured.
   - The initrd carries only the modules the boot needs (mkosi's default set, storage and RAID
     controllers of servers and VMs, USB and CD for the installer, TPM), the strongest zstd level,
     and no hwdb or perl: the UKI is 50 MB, under the 54 MB measured to verify. The build fails
     above that.
   - Kernel lockdown: Debian's kernel turns on `integrity` lockdown under Secure Boot (measured);
     modules must be signed (Debian's are). DPDK with vfio-pci is unaffected in principle; the
     product image under Secure Boot was not tested (only the development image).
4. **The data partition: LUKS2 sealed to the TPM**, made by systemd-repart in the initrd on first
   boot (`Encrypt=tpm2`) when a TPM 2.0 is present and the installer's answers do not say
   `DATA_ENCRYPTION=off` (default `auto`). Policy: **PCR 7** (literal) and **PCR 11** through a
   policy signed by the image's PCR key (systemd-cryptenroll `--tpm2-pcrs=7
   --tpm2-public-key-pcrs=11`).
   - PCR 7 holds the Secure Boot state, db/dbx/KEK/PK and the certificates shim used: our image
     certificate for GRUB and the UKIs. A kernel verified by any other certificate (a Debian
     kernel loaded at the GRUB prompt) changes it.
   - PCR 11 holds the UKI's sections and the boot phase; the signature covers `enter-initrd`
     only, so the key is released in the initrd and not after (systemd measures `leave-initrd`).
     Only images signed with our PCR key unlock.
   - Not PCR 0/2/4 (firmware and boot-loader code change with every firmware or GRUB update),
     not PCR 8/9 (GRUB measures its commands and grubenv, which changes every boot), not
     pcrlock (`systemd-pcrlock-make-policy` is masked).
   - **Updates** ship UKIs signed by the same keys: no resealing, rollback included. Changing the
     image signing certificate or the PCR key needs a resealing release first (not built).
   - **When the TPM refuses** (Secure Boot turned on or off, db/dbx or firmware changed, disk
     moved, TPM cleared): the initrd asks for the recovery key on the console and the serial
     line; after a correct key it seals the key again to this boot's measurements (as BitLocker
     resumes), so the next start is unattended. `ERASE` (confirmed with `ERASE-ALL-DATA`) deletes
     the partition and starts over (factory reset of the data), for an appliance whose key is
     lost; the configuration then comes from a backup.
   - What it protects: a disk or disk image taken away; with Secure Boot also booting other
     software on the appliance to read it. Without Secure Boot an attacker who can boot their own
     code on the same machine can replay PCR 11; the partition is then protected only against
     removal (as ADR-0124's TPM KEK).
   - `/etc/fstab` mounts `/var` from `/dev/gencore/var`, a udev link to the file system, plain or
     opened from LUKS2, so one root image serves both.
5. **No TPM: not encrypted.** A passphrase at every boot does not fit an unattended appliance.
   The report says so; ADR-0124's file KEK still protects the secrets in copies.
6. **Recovery key:** systemd's recovery key (256 bits, modhex), enrolled in the initrd right after
   creation (while the TPM still releases the key), passed to the running system in `/run` and
   kept on the encrypted partition (`/var/lib/gencore-os/recovery-key`, 0600) until an
   administrator shows it (`GET /api/v1/system/boot-security/recovery-key`, admin session,
   audited) and confirms it was recorded (`DELETE`), which removes the copy. The boot-security
   report has a note until then.
7. **SEC-05's keyring is unchanged.** Its KEK stays sealed to the TPM without a PCR policy
   (ADR-0124), now also on an encrypted partition. A cleared TPM loses both: the partition opens
   with the recovery key, but the agent cannot unseal its KEK and stops (ADR-0124 §1); restore
   the backup. The update installer should refuse, on an encrypted appliance, a bundle whose
   release cannot open the partition: bundles now carry `[meta.gencore] data-encryption=luks2-tpm2`
   for that check (the agent-side check is not built yet).
8. **Existing installs and migration.**
   - The software edition (the customer's 0.0.2 on VMware) is untouched; the agent reports the
     Secure Boot and TPM state there too (`data.managed=false`).
   - A GencoreOS appliance installed before this release keeps its ESP: updates never write it.
     Its old GRUB has no chain loader, so the new `slot.cfg` boots the boot partition's kernel and
     initrd as before when the ESP's `grub.cfg` does not set `gc_uki=1`; the new boot partition
     carries both. Such an appliance keeps working with Secure Boot off.
   - To turn Secure Boot on there, the administrator replaces the ESP's loaders from the running
     release's copy (`POST /api/v1/system/boot-security/esp`, which runs
     `/usr/lib/gencore-os/esp-update`; each step leaves an ESP that boots), enrols the key in
     MokManager and enables Secure Boot.
   - An existing plain data partition is never encrypted by an update (repart does not touch an
     existing partition). Encrypting it is a controlled step: back up, reinstall from the image or
     ISO (new partitions encrypted), restore. In-place `cryptsetup reencrypt` in the initrd was
     rejected: an interrupted run on the only copy of the data is the one failure this design
     must never risk.
9. **Keys.** `os/image/secureboot-keys.sh` makes development keys (RSA-2048/SHA-256 image signing
   key and certificate, PCR policy key; PK and KEK for test VMs) in `<build dir>/secureboot-dev`,
   outside the repository, as RAUC's development authority; images built with them are marked
   `-dev`. Release keys come from the key ceremony (SEC-02, OPEN-Q23): `os/build-image.sh
   --secureboot <dir>`. Signing UKIs on the offline machine (as `sign-os-bundle.sh` does for
   bundles) is not built: today the build machine needs the keys.

## Alternatives considered

- **systemd-boot + UKI, own keys in db:** the cleanest chain, but key enrolment needs the platform
  key; VMware and most servers ship Microsoft's PK. Would also replace ADR-0081's boot loader.
- **One multi-profile UKI** (systemd 257 `@N` profiles) instead of two images: half the space,
  less proven; two images fit the 512 MB partition.
- **PCR 7 only:** simpler, but any image signed by our certificate, an old or a development one,
  would unlock; the signed PCR 11 policy narrows it to images signed with the PCR key and to the
  initrd phase.
- **Encrypt by default with a passphrase when there is no TPM:** unattended restarts fail.
- **Clevis/Tang (network-bound):** needs a Tang server the customer does not have.

## Consequences

- Build: the build container gains shim, MokManager, sbsigntool, binutils and Debian's signed
  GRUB (read only); test tools swtpm and virt-firmware. Its image is tagged with the Dockerfile's
  hash (`os/build-env.sh`). The image gains systemd-cryptsetup, the TPM 2.0 libraries and
  mokutil; the initrd gains systemd-cryptsetup and the TPM libraries.
- Tests: `os/test-secureboot.sh` (QEMU, OVMF with Microsoft's keys, swtpm). The VMware vTPM and
  physical TPMs, the product image under Secure Boot and the ESP replacement are not tested.
- The ISO installer still boots its own unsigned GRUB: install with Secure Boot off, then turn it
  on (follow-up).

## Addendum 2026-12-28

Follow-ups done:

- **§2 isolation:** CPU isolation under Secure Boot is applied at run time (ADR-0174).
- **§7 bundle check:** an encrypted appliance refuses a GencoreOS bundle whose manifest lacks
  `[meta.gencore] data-encryption=luks2-tpm2`. This covers both an upload (System › Updates)
  and a Central rollout. The agent reads the bundle with `rauc info --output-format=shell`,
  which verifies the signature first, before the slot is written.
- **Installer ISO:** it boots under Secure Boot through shim (ADR-0174 §3).
- **UI:** System › Boot security shows this report, the recovery key flow, the replacement of
  the ESP's loaders and the CPU isolation mode.
