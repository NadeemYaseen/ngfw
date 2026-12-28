# Gencore NGFW virtual lab (KVM / libvirt) — task INF-03

A three-node topology (plus optional TRex generator) that boots in minutes on any Linux host with
KVM. CI uses it for end-to-end smoke tests of the data plane and agent before anything touches the
physical lab (LAB-01). It is **functional**, not a performance environment: virtio numbers are not
targets (see `docs/plan/04-performance-targets.md`).

## Topology

```
                      gencore-mgmt  10.99.0.0/24  (libvirt NAT, gw 10.99.0.1, SSH for all VMs)
      ┌─────────────────┬───────────────────┬──────────────────┬──────────────────┐
      │ .11             │ .10               │ .12              │ .13 (optional)   │
 ┌────┴─────┐      ┌────┴──────────────┐    ┌┴─────────┐      ┌─┴──────────────┐
 │  client  │ lan  │    appliance      │wan │  server  │      │     trex       │
 │ Debian13 ├──────┤ Debian13 + VPP    ├────┤ Debian13 │      │ Debian13+TRex  │
 │ 10.1.0.10│      │ lan 10.1.0.1      │    │10.2.0.10 │      │ p0: lan .100   │
 │ iperf3   │      │ wan 10.2.0.1      │    │ iperf3 -s│      │ p1: wan .100   │
 └──────────┘      │ nat44-ed, acl     │    └──────────┘      └───┬────────┬───┘
                   │ 4 vCPU 8 GB       │                          │        │
                   │ hugepages, vIOMMU │     gencore-lan ─────────┘        │
                   │ virtio multiqueue │     gencore-wan ──────────────────┘
                   └───────────────────┘
```

- `gencore-lan` and `gencore-wan` are isolated L2 bridges (no host IP). `gencore-mgmt` is NAT'd so
  VMs can `apt-get`.
- Appliance lan/wan NICs sit at fixed PCI addresses `0000:02:00.0` / `0000:03:00.0`, are bound to
  `vfio-pci` in the guest and driven by VPP/DPDK (virtio-net PMD). The mgmt NIC stays in the kernel.
- The appliance can boot a **GencoreOS** image instead of Debian + provisioning: set
  `APPLIANCE_IMAGE=/path/to/gencoreos.qcow2` (OS-01/OS-04).

## Host requirements

- Linux with KVM, `libvirt-daemon-system`, `virsh`, `qemu-system-x86_64`, `qemu-img`,
  `genisoimage` (or `mkisofs`/`xorriso`), `curl`, `ssh`; user in the `libvirt` group.
- 2 MiB hugepages for the appliance (and TRex): `sudo sysctl vm.nr_hugepages=4352` (8 GB + slack);
  add TRex: `6400`. `lab.sh up` warns if too few are free.
- ~25 GB disk in `$LAB_DIR` (default `~/.cache/gencore-lab`, or `/var/lib/gencore-lab` as root:
  libvirt's qemu user cannot open disks under `/root`): base image (~400 MB) + qcow2 overlays.
- An SSH key (`~/.ssh/id_ed25519.pub` or `SSH_PUBKEY_FILE=...`).

The base image is Debian 13 "trixie" genericcloud
(`https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2`), verified
against the published `SHA512SUMS` before use (URL and sums file checked 2026-11-13).

## Usage

```
make lab-up            # or: tools/lab/lab.sh up [--with-trex]
make lab-provision     # installs VPP (dataplane/out/*.deb if present, else fd.io packagecloud fallback)
make lab-test          # ping, iperf3, NAT44 session check — exit code is the result
make lab-ssh VM=appliance
make lab-down          # keep disks; make lab-purge removes networks/disks too
make lab-check         # bash -n / py_compile / shellcheck, no VMs needed
```

(Root `Makefile` must `include tools/lab/Makefile.inc`.) Overrides go in `tools/lab/lab.env.local`
(git-ignored) or the environment: `APPLIANCE_VCPUS`, `APPLIANCE_MEM_MB`, `APPLIANCE_QUEUES`,
`WITH_TREX=1`, `LAB_DIR`, `LIBVIRT_URI`, `APPLIANCE_IMAGE`, `SMOKE_ACL=0`.

## What `provision` configures on the appliance

`tools/lab/provision/appliance.sh` (runs as root inside the VM):

1. Installs `vpp vpp-plugin-core vpp-plugin-dpdk vpp-dev python3-vpp-api` from `/tmp/vpp-debs`
   (copied from `dataplane/out/` when `dataplane/scripts/build-vpp.sh` has run). Fallback: the fd.io
   packagecloud repo `fdio/2610`, **bookworm** dist, because packagecloud has no trixie dist as of
   2026-11-13 (HTTP 404). The fallback is for convenience only; shipping builds come from `dataplane/`.
2. Binds lan/wan to `vfio-pci` (vIOMMU is enabled in the domain XML; falls back to no-IOMMU mode).
3. Renders `/etc/vpp/startup.conf` (dev variant of `dataplane/startup.conf.tmpl`: main core 0, workers
   `1..N-2`, `dev ... { name lan|wan }`, plugin allow-list: dpdk, acl, nat, ping, flowprobe, linux_cp).
4. Writes `/etc/vpp/lab.vpp` startup config: lan/wan addresses, `nat44 plugin enable`, `set interface
   nat44 in lan out wan`, SNAT pool = wan address, reflexive ACL (`permit+reflect` on wan output,
   `deny` on wan input), IPFIX export (flowprobe l3/l4) towards the client address port 4739 as a stand-in
   for the agent collector.

Known check for the real lab (DP-04/FW-02): confirm `acl-plugin-in-ip4-fa` runs before
`nat44-ed-out2in` on the wan input arc (`vppctl show features`); otherwise return traffic of SNAT'd
flows will not match the reflexive session. `SMOKE_ACL=0` disables the ACL lines meanwhile.

## CI integration (INF-02 / INF-03)

A self-hosted runner with nested KVM runs:

```
make lab-up && make lab-provision && make lab-test; rc=$?; make lab-down; exit $rc
```

Artifacts to collect on failure: `virsh console` logs (`lab.sh console <vm>`), `journalctl -u vpp`,
`/var/log/vpp/vpp.log` from the appliance.

## HA pair (AGT-10, AGT-11)

`LAB_HA=1` adds a second appliance, `appliance2` (mgmt 10.99.0.14), on the same lan and wan
segments. `ha-failover.sh <bundle> <install.conf>` installs the bundle on both (lan and wan .2
and .3, without IDS or ClickHouse so two fit in 2100 host hugepages at 2048 MB each: set
`APPLIANCE_MEM_MB=2048` in `lab.env.local`), pairs them through the API (VRRP on lan and wan
with the virtual addresses 10.1.0.1 and 10.2.0.1 that the client and server route through,
gfw v2 enforcing, session sync over lan), and then:

1. runs a TCP and a UDP flow (`ha-probe.py`, whose server echoes the source address it sees)
   and an iperf3 stream from the client through the pair's source NAT;
2. cuts the active node's power (`virsh destroy`) and checks that the flows go on through the
   other node with the same translation;
3. starts the first node again, lets it take its groups back (preempt) and checks the same
   across the failback.

`HA_SKIP_INSTALL=1` reuses an installed pair; `HA_FAILBACK=0` skips step 3.

## Files

| Path | Purpose |
|---|---|
| `lab.sh` | orchestrator: networks, base image + checksum, qcow2 overlays, cloud-init seeds, domains, ssh wait |
| `lab.env` | defaults (sizes, addressing, image URL); `lab.env.local` for overrides |
| `networks/*.xml` | libvirt networks `gencore-mgmt` (NAT), `gencore-lan`, `gencore-wan` (isolated) |
| `domains/*.xml.tmpl` | domain templates: `host` (client/server), `appliance` (hugepages, vIOMMU, multiqueue, fixed PCI), `trex` |
| `cloud-init/*.tmpl` | NoCloud `meta-data`, `network-config` (v2, MAC-matched), `user-data` (user, key, packages, IOMMU kernel args + reboot) |
| `provision/appliance.sh` | VPP install + vfio bind + startup.conf + lab firewall/NAT config |
| `smoke-test.sh` | end-to-end check used by `make lab-test` |
| `ha-failover.sh`, `ha-probe.py` | HA pair failover and failback test with running connections |
| `multiwan-check.sh`, `multiwan-probe.py` | Multi-WAN acceptance with a second WAN on VLAN 100: weights, failover of running flows, stickiness, recovery (ha-probe.py is the echo) |
| `queues-check.sh` | Queues per client: an every-client queue and a single-client exception under load (DP-16) |
| `policer-rtt-probe.sh` | One TCP connection through a rule limit against the round trip, NAT on and off (DP-08) |
| `capture-v6-check.sh` | Alert-triggered capture of an IPv6 connection with Suricata: the session, its endpoints, the pcap from the SYN (CAP-01) |
| `nat64-check.sh` | NAT64 with an IPv6 client and an IPv4 server beside masquerade on the wan (FW-03) |
| `app-limit-check.sh` | Rate limits per application (a custom app by port, YouTube by HTTP Host) against the same zones' other traffic (DPI-04) |
| `ids-cut-check.sh`, `cut-probe.py` | Alert-driven blocking in copy mode: time from an attack response to the cut, a clean stream beside it (IDS-12) |
| `dns-category-check.sh` | Web categories by the resolver (RPZ) on real sites, the DNS filter log, the rule's removal (DPI-09; the server forwards to the Internet for the check) |
| `ids-reload-check.sh` | Suricata rule reloads during an inline UDP stream: loss against a baseline without reloads, gsteer's released and dropped packets, Suricata's capture drops (IDS-03, ADR-0035); `RATE`, `DURATION`, `RELOADS` |
| `tel07-check.sh` | Client analytics with a real DHCP client: systemd-networkd on a macvlan of the client VM, served by the appliance's Kea; its DHCP device record, the resolver's answers for Internet names, and the client page (TEL-07, ADR-0129) |
| `access-cut-check.sh` | Network access control: a revoked device's open connections end, its traffic with the appliance continues, other commits leave connections alone (FW-15, ADR-0169) |
| `ospf-bfd-check.sh` | OSPF with BFD against the server's FRR: adjacency, BFD, learned route, failure detection time, recovery |
| `Makefile.inc` | `lab-*` targets |

## Not yet verified here

This host could not create VMs in this session; scripts pass `bash -n`/`py_compile` only. First run
on a KVM host should confirm: cloud-init reboot timing after the IOMMU grub change, virtio-net PMD
multiqueue with `vfio-pci` under the vIOMMU, VPP package installability on trixie, and the ACL/NAT
feature ordering noted above.
