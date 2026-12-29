# Triage: GencoreOS image scan, 2026-12-29 (SEC-07)

- **Source:** `tools/release/scan-image.sh` on the product image of 2026-12-23
  (`/root/work/os-product`, the image of 0.0.2-85), Grype on Debian's security tracker.
- **Totals:** 63 critical findings, none with a fix in Debian, and 447 high, 4 of them with a
  fix (2,511 findings in all). The packages behind them are listed below.
- **Assessed by:** Claude, under `vulnerability-management.md` §2.
- **Decision:** approved by the security owner (the product owner) on 2026-12-29, as proposed.
  They are reviewed with the open exceptions each quarter.
- **The exceptions** in `.grype.yaml` expire on 2027-03-31, the next quarterly review, so the
  scan reports the findings again then.

## How the appliance exposes these packages

- **Forwarded traffic** goes through VPP. The kernel's network stack carries only the
  appliance's own management traffic and the engines' control traffic:
  - IKE goes to charon;
  - BGP and OSPF go to FRR;
  - DNS and DHCP go to Unbound and Kea;
  - SNMP goes to snmpd.
- **IPsec:** VPP carries the ESP. charon keeps its SAs in the kernel without policies
  (`engines/strongswan/gencore.conf`), so no kernel xfrm policy matches packets.
- **No network or foreign filesystem** is mounted: no SMB, NFS, NTFS or Ceph. The appliance runs
  no file server, no KDC and no Python or Perl service.
- **curl and libcurl** are used by the installer, on the loopback interface. RAUC links
  libcurl, but the agent hands it local bundle files. None of the auth, proxy, FTP or HTTP/2
  features named below is used.
- **Python** runs only in the installer (`install.sh`), never as a service.

## Critical (25 CVEs in 63 findings)

| CVE | Package | Debian | What it needs | Rating here | Decision |
| --- | --- | --- | --- | --- | --- |
| CVE-2026-146029 | linux (xfrm) | not fixed | kernel xfrm policy matching of IPv6 atomic fragments | not reachable: no kernel xfrm policies | not affected |
| CVE-2026-145989, CVE-2026-89637 | linux (SMB client) | not fixed | a mounted SMB share and a malicious server | not reachable: no SMB mount; `cifs` now blocked | not affected |
| CVE-2026-31536 | linux (ksmbd) | not fixed | the in-kernel SMB server | not reachable: not run; `ksmbd` now blocked | not affected |
| CVE-2026-145952, CVE-2026-89675 | linux (NFS client, nfsd) | not fixed | NFS mounts or the NFS server | not reachable; `nfs`, `nfsv4`, `nfsd` now blocked | not affected |
| CVE-2026-64066, CVE-2026-64067, CVE-2026-64160, CVE-2026-72355 | linux (netfs) | not fixed | a network filesystem on netfs (NFS, SMB, Ceph, AFS, 9p) | not reachable: none mounted, their modules blocked | not affected |
| CVE-2026-89610, CVE-2026-89611 | linux (ntfs) | not fixed | mounting a crafted NTFS volume | not reachable: never mounted; `ntfs3` now blocked | not affected |
| CVE-2026-139120 | linux (blk-mq) | not fixed | a race while a block device's queue is set up | Low: local, at device setup | not affected (no untrusted trigger); the fix comes with the next image once Debian ships it |
| CVE-2026-80670 | linux (perf tools) | not fixed | the `perf` user-space tool on crafted data | not reachable: `perf` is not installed | not affected |
| CVE-2026-19931, CVE-2026-11856, CVE-2026-86414, CVE-2026-9079, CVE-2026-8926 | curl, libcurl | won't fix | Negotiate or Digest auth across origins, proxy auth, `.netrc` | not reachable: unauthenticated HTTPS and loopback only | not affected |
| CVE-2026-92388 | curl, libcurl | won't fix | FTP wildcard `LIST` | not reachable: no FTP | not affected |
| CVE-2026-10536, CVE-2026-18924 | curl, libcurl | won't fix | HTTP/2 stream dependencies or server push with shared handles | not reachable: not used by the installer or RAUC | not affected |
| CVE-2026-151128, CVE-2026-151129 | perl (Module::Load) | not fixed | module names chosen by an attacker | not reachable: no Perl program takes outside input | not affected |
| CVE-2026-19445 | python3.13 (ssl) | won't fix | a Python TLS server with an `sni_callback` | not reachable: no Python server | not affected |

## High (196 CVEs in 447 findings)

By what they need, with the network-facing ones looked at one by one:

- **Fixed: the Go standard library in `gencore-agent`.** The image's agent was built with
  go1.27.4. The repository builds with go1.27.5 (`go.mod` toolchain), which fixes
  GO-2026-7051, -7052, -7037 and -7038 (and the medium and low GO-2026-7039 and -7049). The next
  image takes it. These were the 4 high findings with a fix.
- **Kernel subsystems the appliance does not use:** wifi, Bluetooth, KVM, s390, LoongArch,
  RISC-V, ARM, GPU drivers (amdgpu, xe, panthor), media, memstick, i3c, EDAC, NVMe-oF, RDMA,
  ublk, and the f2fs, ocfs2, btrfs, Ceph, NTFS, SMB and NFS filesystems.
  - They are not reachable: no such hardware or mount, and the filesystem and Bluetooth
    modules are now blocked.
  - Not affected.
- **Kernel networking:**
  - **MPTCP (5):** needs sockets that ask for MPTCP, and nothing on the appliance does. MPTCP
    is now turned off (`net.mptcp.enabled = 0`). Not affected.
  - **xfrm (3):**
    - `xfrm_dev_state_flush` needs IPsec offload to a NIC, which is not used.
    - The skb extension refcount needs kernel ESP processing, which does not happen.
    - CVE-2026-146151 (`xfrm_migrate` rollback) needs a MOBIKE migration that fails. charon
      migrates its kernel SAs when an authenticated peer changes address. Rated Medium: it
      needs an authenticated VPN peer.
    - Debian has not fixed it yet; the next image takes the fix.
  - **skbuff folio refcounts (2):** splicing or cloning on the kernel's own sockets, the
    management traffic. Rated Medium: they need many references to one page, which is a local
    workload. Fixed when Debian ships them.
  - **udp reuseport (1), ipv6 route GC (1):** about a local port check and a slow path under
    route-cache pressure. Rated Low and Medium; the kernel carries only management traffic.
    Fixed when Debian ships them.
  - **netfilter (2):** x_tables unregistering and nftables device-hook transactions. Both need
    a local administrator changing rule sets; the appliance loads its nftables guard at boot.
    Rated Low.
  - **net/mlx5 LAG (1):** an error path when a LAG is set up on a ConnectX. Rated Low: local, at
    setup.
  - **bpf (4):** need loading BPF programs, which only root does (AF_XDP's program, by VPP).
    Unprivileged BPF stays off (`kernel.unprivileged_bpf_disabled = 2`). Rated Low.
- **FRR (3):**
  - CVE-2026-120221 needs `bgp listen range` with `soo`.
  - CVE-2026-129456 needs `soft-reconfiguration inbound`.
  - CVE-2026-37460 needs BGP VNC (rfapi).
  - Gencore's FRR renderer emits none of them (`agent/internal/render/frr.go`). Not affected.
- **snmpd SMUX (1):** CVE-2026-89147 needs the SMUX listener, and snmpd runs with
  `-I -smux` (`static-setup.sh`). Not affected.
- **OpenSSL (1):** CVE-2026-120664 needs RFC 3779 path validation (RPKI), which nothing uses.
  Not affected.
- **libyang (3):** they need YANG data or LYB blobs from an attacker. FRR's northbound reads
  only the configuration the agent renders. Rated Low.
- **libexpat (7):** they need an attacker's XML document, and no service parses outside XML.
  Rated Low.
- **MIT krb5 (5):** KDC and kadmind flaws, and the appliance runs no KDC. The client library
  is unused. Not affected.
- **libpcap (2):** they need a crafted BPF filter. Capture filters come from an authenticated
  administrator. Rated Medium (needs an administrator).
- **glibc (2), sqlite (7), util-linux and bsdutils, grub, dracut, cryptsetup, acl, ncurses,
  hiredis, sasl, json-glib, libmariadb, gcc-base:**
  - They need local input: an environment variable, a database file, a command line or a
    boot-time image.
  - Rated Low: no outside input reaches them on the appliance.

## Actions

1. **Done (this triage):**
   - GencoreOS blocks the unused kernel modules: `cifs`, `ksmbd`, `nfs`, `nfsv2` to `nfsv4`, `nfsd`,
     `ntfs3`, `f2fs`, `ocfs2`, `ceph` and `bluetooth`
     (`os/mkosi/mkosi.extra/etc/modprobe.d/gencore-unused.conf`);
   - it turns MPTCP off and keeps unprivileged BPF off
     (`os/mkosi/mkosi.extra/etc/sysctl.d/70-gencore-hardening.conf`).
2. **Next image build:** the Go 1.27.5 agent, plus whatever Debian has fixed by then. Scan it
   again (release step 5).
3. **Exceptions** for the critical "not affected" CVEs are in `.grype.yaml`, expiring on
   2027-03-31.
4. **Done the same day:** the installer's Python helpers are `gencore-agent setup` subcommands
   (`clickhouse-schema`, `agent-config`, `initial-config`), and the product image installs no
   python3 interpreter. The output matches the old Python's for the same answers, and both files
   are now validated as the agent will read them.
   - The 0.0.3 image (rescanned the same day) still holds `libpython3.13`. Debian builds Unbound
     with an optional Python module, so the library is a dependency.
   - The module is loaded only by `module-config: python`, and the agent's Unbound
     configuration never sets it: `respip`, `dns64`, `validator` and `iterator` only.
   - CVE-2026-19445 stays excepted, and libpython's four high CVEs are not reachable for the
     same reason.
   - Rescan of the 0.0.3 image: 0 critical, 427 high. None of the high ones has a fix in Debian,
     and the Go stdlib findings are gone.
5. **Security owner:** approved 2026-12-29; reviewed again at the quarterly review, by 2027-03-31.
