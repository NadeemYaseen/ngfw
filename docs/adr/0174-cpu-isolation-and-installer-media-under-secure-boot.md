# ADR-0174: CPU isolation at run time and installer media under Secure Boot

- Status: accepted
- Date: 2026-12-28
- Deciders: Gencore (product owner), Nadeem Yaseen (contractor), Claude

## Context

ADR-0131 boots each slot from a signed unified kernel image (UKI). Under Secure Boot,
systemd-stub uses the image's built-in command line and ignores the loader's. Two things
follow:

1. **CPU isolation is lost.** This machine's isolation arguments are computed at first boot
   from the CPU layout (ADR-0053, ADR-0063 §5) and kept in `gencore/cmdline` on the ESP:
   `isolcpus=managed_irq,domain,<workers> nohz_full=… rcu_nocbs=… irqaffinity=<housekeeping>`.
   Under Secure Boot the kernel never sees them. Signing per-machine arguments would need the
   signing key on the appliance, which defeats Secure Boot.
2. **The installer ISO cannot start.** It boots an unsigned `grub-mkstandalone` image, which
   firmware refuses with Secure Boot on. VMware and most servers ship with Secure Boot on.

Industry practice:

- Run-time isolation with cgroup v2 cpusets is how systemd distributions and Kubernetes
  partition CPUs without boot arguments: systemd's `AllowedCPUs=` on `system.slice`,
  `user.slice` and `init.scope` (as in OpenShift's workload partitioning and tuned's
  cpu-partitioning). It is combined with IRQ affinity (`/proc/irq/*/smp_affinity_list`,
  `default_smp_affinity`) and the unbound work-queue mask
  (`/sys/devices/virtual/workqueue/cpumask`).
- `nohz_full` and `rcu_nocbs` are boot-only.
- Debian's and Proxmox's installer media boot through shim, a signed GRUB and a signed kernel.
  The initrd is not verified.

## Decision

1. **`gencore-cpu-isolation.service`** runs `gencore-agent cpu-isolation` as root before
   VPP on every GencoreOS boot. If `isolcpus` is on the kernel command line it records
   `MODE=kernel` and does nothing. Otherwise, when the ESP's arguments ask for isolation
   (`MODE=runtime`), it:
   - confines `system.slice`, `user.slice` and `init.scope` to the housekeeping CPUs
     (`systemctl set-property --runtime … AllowedCPUs=`);
   - steers every interrupt that allows it, and the default for new ones, to the
     housekeeping CPUs;
   - sets the unbound work-queue mask to the housekeeping CPUs.

   VPP runs in its own **`gencore-dataplane.slice`** (a `vpp.service` drop-in in the image),
   which keeps every CPU; VPP pins its main thread and workers itself. The result is in
   `/run/gencore-os/cpu-isolation` (mode, CPUs, interrupts moved and refused, the arguments
   not applied). `GET /api/v1/system/boot-security` and System › Boot security report it,
   with a note that `nohz_full` and `rcu_nocbs` are not applied. A failure is logged and
   isolation stays partial; it never stops the boot.
2. **First boot does not reboot for arguments Secure Boot ignores.** With Secure Boot on, the
   installer records the arguments on the ESP as before, so they apply if Secure Boot is turned
   off, and restarts `gencore-cpu-isolation` instead of rebooting.
3. **Installer ISO:** the boot image carries Debian's shim (`BOOTX64.EFI`), MokManager and a
   GRUB built from Debian's packages with the image's SBAT and signed with the image signing
   key. That GRUB reads `/EFI/BOOT/grub.cfg` and starts the image's own kernel, Debian's
   signed kernel, which shim verifies. The certificate is on the boot image
   (`gencore/secureboot.der`). With Secure Boot on and the certificate not enrolled, shim
   starts MokManager: "Enroll key from disk", then reboot. The installed appliance needs no
   second enrolment. `os/make-iso.sh --secureboot <dir>` takes the release's signing key; it
   defaults to the development keys of the image build.

## Alternatives considered

- **Sign the arguments on the appliance.** Rejected: it needs the signing key on the
  appliance.
- **Bake isolation into the UKI.** Rejected: the CPU layout depends on the machine, and the
  image is the same for all.
- **Per-layout UKIs (2, 4, 8 … workers).** Rejected: the combinations multiply with CPU counts
  and NUMA placement, and each UKI is about 50 MB in a boot partition that holds two.
- **systemd's `CPUAffinity=` in `system.conf`.** Rejected: it needs a `daemon-reexec` and does
  not move processes that are already running. Cpusets apply at once and also cover services
  started later.
- **A cpuset partition of type `isolated` for the workers.** Rejected for now: VPP's main
  thread shares a housekeeping CPU, and moving only the worker threads needs threaded cgroups
  that VPP does not manage. It is a possible follow-up once measured.
- **A signed installer UKI.** Rejected: it would put the installer under the shim size limit
  (ADR-0131 §2) for no gain. The media's initrd is not verified either way, as with Debian's
  installer.

## Consequences

- Under Secure Boot the workers still take the timer tick and RCU callbacks. The throughput
  cost is unmeasured and to be measured on hardware (OS-10, performance).
- Verified in a Debian 13 systemd container:
  - PID 1, `system.slice`, `user.slice` and services started later are confined;
  - `gencore-dataplane.slice` keeps every CPU across VPP restarts;
  - `init.scope` accepts the property.

  Interrupt steering is unit-tested only.
- The installer media need the release signing key at ISO build time, like the image.
- Task OS-10. Code: `agent/internal/cpuiso`, `agent/cmd/gencore-agent/cpuisolation.go`,
  `os/mkosi/mkosi.extra/usr/lib/systemd/system/gencore-{cpu-isolation.service,dataplane.slice}`,
  `os/iso/build-iso.sh`, `tools/install/install.sh`.
