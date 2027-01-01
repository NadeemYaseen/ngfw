# Gencore NGFW: installation, configuration and operation guide

For the network administrator who installs and runs the appliance. Version of this guide:
2027-01-01, for release 0.0.5, matching the installation bundle `gencore-ngfw-<version>.tar.gz`
it ships in. What each release added is in the release notes; every feature with the release
that brought it and its section here is in `features.md`, next to this guide.

## Contents

1. [What the system does](#1-what-the-system-does)
2. [Before you start](#2-before-you-start)
3. [Installation](#3-installation)
4. [First login and securing access](#4-first-login-and-securing-access)
5. [How configuration changes work](#5-how-configuration-changes-work)
6. [Network settings](#6-network-settings)
7. [Firewall policy](#7-firewall-policy)
8. [Intrusion detection and prevention](#8-intrusion-detection-and-prevention)
9. [Tracking connections](#9-tracking-connections)
10. [Day-to-day operation](#10-day-to-day-operation)
11. [Troubleshooting](#11-troubleshooting)
12. [Current limits](#12-current-limits)
13. [Command reference](#13-command-reference)

---

## 1. What the system does

The appliance is a firewall that sits between your LAN and your Internet connection and
records every connection that passes through it. It:

- **routes and filters** traffic between zones (LAN, Internet, optionally a DMZ) with an ordered
  rule list;
- **translates addresses** (NAT): LAN clients reach the Internet behind the firewall's public
  address, and you can publish internal servers;
- **identifies applications** in the traffic (YouTube, Teams, Netflix, SSH and several hundred
  others) and can block by application;
- **detects and blocks attacks** with Suricata and the free ET Open ruleset;
- **keeps a history of connections**: who connected to what, when, how much data, which
  application, and whether an alert was raised. It is searchable in the web interface.
- **logs every address translation** (NAT log), so that "who used our public address X, port Y
  at time T" can be answered later.
- **connects sites and users** by VPN (WireGuard, IPsec, OpenVPN), dials or serves PPPoE, and
  routes with BGP and OSPF over one or several Internet links;
- **controls who gets on the network** (network users, access approval, captive portal) and
  shapes, limits and queues bandwidth per rule, client or user;
- **looks inside HTTPS** for the clients you choose (TLS inspection), so that web categories,
  full addresses and the IDS/IPS see the decrypted traffic;
- **runs as a pair** (high availability) and is managed alone or with many others from Gencore
  Central.

Every feature, the release that brought it and the section that explains it are listed in
`features.md`, next to this guide.

Inside the server:

| Part | What it does |
| --- | --- |
| Data plane (VPP) | Forwards packets on the LAN/WAN ports at high speed; the firewall, NAT, application identification and the steering to Suricata run here |
| Suricata | Inspects traffic for attacks; can drop it (inline mode) |
| gencore-agent | Manages everything: the web interface and API, configuration and its history, collecting connection records |
| ClickHouse | Database of the connection history and alerts |
| gencore-tlsproxy | Decrypts the HTTPS of the clients chosen for TLS inspection (7.6); off unless turned on |
| Zeek, FRR, strongSwan, OpenVPN, Kea, Unbound | Optional network logs, routing, VPN, DHCP and DNS services, each run only when configured |

The data ports are taken over by the data plane: Linux no longer sees them. A separate
**management port** stays with Linux; the web interface is reached through it.

```text
            Internet
               │
        ┌──────┴──────┐
        │  ISP router │
        └──────┬──────┘
               │ WAN port
        ┌──────┴──────────────┐     management port
        │   Gencore appliance ├──────────────────── admin PC (web UI)
        └──────┬──────────────┘
               │ LAN port
         ┌─────┴─────┐
         │ LAN switch│── clients (gateway = the appliance's LAN address)
         └───────────┘
```

## 2. Before you start

### 2.1 Hardware

| | Minimum | Recommended |
| --- | --- | --- |
| CPU | x86-64 with SSE4.2, 4 cores | 8 cores or more |
| Memory | 8 GB (connection history on another server) | 16 GB with the history on the appliance |
| Disk | 64 GB SSD | 256 GB SSD or more for long history |
| Network ports | 3: LAN, WAN, management | add a 4th for a DMZ |
| BIOS | VT-d (Intel) or AMD-Vi enabled | |

**Network cards.** The data ports must be supported by DPDK, the driver framework the data plane
uses. Intel E810, X710, XL710, 82599/X520 and I350 and NVIDIA/Mellanox ConnectX cards are common
choices; virtual machines can use virtio or VMXNET3 NICs. The management port can be any card
Linux supports. Before installing, `gencore-agent nics` (in the bundle's `bin/`) lists the
machine's cards and says how the data plane will use each. The full list, with what Gencore has
tested, is in the [hardware compatibility list](hardware-compatibility.md). Note: the software
has been validated on virtio and VMXNET3 NICs in virtual machines; the physical cards are
supported by DPDK but not yet tested by Gencore (unverified). A card without a DPDK driver still works with AF_XDP, at a lower
packet rate.

**Sizing notes, measured in a 4-core virtual machine** (physical hardware will be faster;
unverified until measured on your server):

- Firewall and NAT alone: about 9 Gbit/s.
- With application identification and attack detection on a copy of the traffic: about 5.8 Gbit/s.
- With inline prevention and the full ET Open ruleset (53,000 rules): 0.5 to 0.8 Gbit/s.
- Suricata needs about 0.45 GB of memory for the full ET Open ruleset, and as much again during
  a ruleset update.

### 2.2 Running in a virtual machine

The data plane takes its ports over from Linux (vfio-pci), which needs an **IOMMU**. On a
server that is VT-d or AMD-Vi in the BIOS. A virtual machine has none unless the hypervisor
gives it one. Without one, the installer gives the ports to the data plane through **AF_XDP**,
on Linux's own NIC driver, and warns "the data ports use AF_XDP". That works with any NIC whose
Linux driver supports XDP, at a lower packet rate and with an MTU of at most 1500. For the full
rate, give the VM an IOMMU in one of two ways:

1. **PCI passthrough of the LAN and WAN cards (recommended).** The host gives the VM the
   physical ports; the VM's IOMMU comes with them and the data plane runs at the card's speed.
   Enable the IOMMU on the host (BIOS and host kernel) and add the two ports to the VM as PCI
   devices. The management port can stay a virtual NIC.
2. **Virtual NICs (virtio) with a virtual IOMMU.** Gencore tests this way, on QEMU/KVM with
   libvirt: machine type q35, an Intel virtual IOMMU with interrupt remapping and caching mode,
   and the data NICs set to translate their DMA through it:

   ```xml
   <features><ioapic driver='qemu'/></features>
   <iommu model='intel'><driver intremap='on' caching_mode='on' aw_bits='48'/></iommu>
   <interface type='network'> ... <model type='virtio'/>
     <driver name='vhost' queues='2' iommu='on' ats='on'/>
   </interface>
   ```

   Without `iommu='on' ats='on'` on the data NICs the data plane's virtio driver hangs.

   **Proxmox VE** (unverified: not yet tested by Gencore): machine type q35 with *vIOMMU: Intel*
   (Hardware › Machine), and, because the web interface has no setting for the NICs' DMA
   translation, a line in the VM's file `/etc/pve/qemu-server/<vmid>.conf`:

   ```text
   args: -global virtio-net-pci.iommu_platform=on -global virtio-net-pci.ats=on
   ```

   Stop and start the VM (not only reboot it from inside) after changing these.

   **VMware ESXi / Workstation** (unverified: not yet tested by Gencore): the data plane drives
   VMXNET3 NICs (DPDK's vmxnet3 driver is in the build). With the VM powered off, enable the
   virtual IOMMU: ESXi: Edit Settings › CPU › *Expose IOMMU to the guest OS* (VM hardware
   version 14 or later, EFI firmware); Workstation: Processors › *Virtualize IOMMU*. Use VMXNET3
   for all three NICs. PCI passthrough (DirectPath I/O) of physical cards works as option 1.

In both cases the VM needs **three network ports** (management, LAN, WAN), and the installer
asks for one reboot to turn the IOMMU on in the VM's kernel.

To choose yourself, set `PORT_DRIVER` in the answers: `dpdk` stops the installer when there
is no IOMMU, rather than falling back; `af_xdp` uses AF_XDP even with one. `auto`, the
default, falls back only on a virtual machine. A server without an IOMMU always stops, with
the advice to enable it.

### 2.3 The three ports and their addresses

The appliance has three kinds of port. Each needs a decision before the installation:

```text
   Internet (ISP router)
          │
          │  WAN port      public address from the ISP, e.g. 125.209.78.138/30
   ┌──────┴───────────────────────┐
   │       Gencore firewall       │── management port: the server's own address,
   └──────┬───────────────────────┘   e.g. 172.16.1.235/20 (web UI, SSH, downloads)
          │  LAN port      the office clients' gateway, e.g. 192.168.10.1/24
          │
   Office PCs, switch, Wi-Fi
```

| Port | What it connects to | Address | Configured in |
| --- | --- | --- | --- |
| **Management** | the network you administer the server from | a fixed address of that network, with its gateway and DNS | Debian's installer (section 3.1); **not** in `install.conf` |
| **WAN** | the ISP's router or modem | the address, prefix and gateway the ISP gave you, or `dhcp` | `WAN_PCI`, `WAN_ADDRESS`, `WAN_GATEWAY` |
| **LAN** | the office network (switch, Wi-Fi) | a free address of the office network: it becomes the clients' default gateway | `LAN_PCI`, `LAN_ADDRESS` |
| DMZ (optional) | servers reachable from the Internet | a free address of the DMZ network | `DMZ_PCI`, `DMZ_ADDRESS` |

**The management port.**

- It stays with Linux: the web UI (`https://<management address>/`) and SSH use it.
- **It needs Internet access, during the installation and afterwards.** While the installer
  runs, the WAN port is not working yet, so everything is downloaded through the management
  port:
  - Debian's packages (the installer adds Kea, Unbound, FRR and other dependencies from
    Debian's mirrors);
  - ClickHouse from `packages.clickhouse.com`, for the connection history on the appliance;
  - the attack rules from `rules.emergingthreats.net`;
  - the country data from `download.db-ip.com`.

  After the installation the appliance keeps using the management port for rule and
  country-data updates. Give it a default gateway and DNS servers that reach the Internet
  over HTTPS (port 443), directly or through a proxy-free route. The gateway may be the
  firewall itself once it runs, if the management network is one of its LAN networks.
- Check it before you start: `curl -sI https://deb.debian.org | head -1` must answer
  `HTTP/... 200`.

**The WAN port.**

- Use exactly the address and **prefix** the ISP gave you (a `/30` has two usable addresses: the
  ISP router's and yours). A wrong prefix makes the firewall look for the ISP router in the
  wrong place.
- `WAN_GATEWAY` is the ISP router's address (in a `/30` usually the other usable address).
- With an ISP that gives addresses by DHCP: `WAN_ADDRESS=dhcp` and no gateway.

**The LAN port.**

- `LAN_ADDRESS` is an unused address of the office network, with that network's prefix. Check
  that it is free: `ping` it from a PC must get no answer.
- After the installation every office PC must use it as its **default gateway** (change the
  DHCP server's "router" option, or use the firewall's DHCP server, section 6.3). Traffic that
  does not go through the firewall is neither filtered nor seen.
- The management network and the office network can be **separate** (recommended: a
  dedicated management network) or **the same**. If they are the same, the LAN address and the
  management address are two different free addresses of that network, both with the network's
  real prefix (for example `172.16.1.235/20` for management and `LAN_ADDRESS=172.16.1.242/20`).

**Every data port (WAN, LAN, DMZ) must be unconfigured in Linux.** No address, no DHCP, not in
`/etc/network/interfaces`. The data plane takes the port away from Linux; the installer stops
if a data port still has an address or a route ("is it the management NIC?"). If Debian's
installer configured one, remove its lines from `/etc/network/interfaces` and run
`sudo ip addr flush dev <name>`.

**Which PCI address is which port.** `LAN_PCI` and `WAN_PCI` are PCI addresses, not Linux names.
For each port name: `ethtool -i <name> | grep bus-info`. The management port (the one with the
server's address) is never one of them.

### 2.4 Information to collect

| Item | Example | Where it goes |
| --- | --- | --- |
| LAN address of the firewall and prefix | 192.168.10.1/24 | `LAN_ADDRESS` |
| WAN address and prefix, or DHCP | 203.0.113.2/29 | `WAN_ADDRESS` |
| ISP gateway | 203.0.113.1 | `WAN_GATEWAY` |
| DNS servers for the firewall | 1.1.1.1 9.9.9.9 | `DNS_SERVERS` |
| Management address of the server | 10.0.0.5 (set during Debian installation) | Debian installer |
| Time zone | Asia/Karachi | `TIMEZONE` |
| How long to keep connection history | 30 days of flows, 90 days of sessions | `FLOW_RETENTION_DAYS`, `SESSION_RETENTION_DAYS` |

The LAN clients will use the firewall's LAN address as their default gateway. If a DHCP server
on the LAN hands out a different gateway today, change it (or use the firewall's DHCP server,
section 6.3).

## 3. Installation

The installation takes about 30 minutes. You need console or SSH access to the server.

### 3.1 Install Debian 13

1. Install **Debian 13 (trixie), 64-bit**, "minimal" with the SSH server. No desktop.
2. Give the **management port** a static address during installation. Leave the LAN, WAN and DMZ
   ports **unconfigured** (no address, no DHCP).
3. Make sure the management port reaches the Internet over HTTPS: the installer downloads
   Debian packages, ClickHouse, the attack rules and the country data through it (section 2.3).

### 3.2 Copy the bundle and find the port addresses

Gencore delivers the bundle `gencore-ngfw-<version>.tar.gz` with its signature
`gencore-ngfw-<version>.tar.gz.sig`. Check the signature **before** unpacking, on any computer
with OpenSSH (Linux, macOS, Windows 10 or later), with Gencore's release key, which Gencore
gives you separately and whose fingerprint it confirms by phone. Put the key line in a file
`gencore-release-signers`, then:

```sh
ssh-keygen -Y verify -f gencore-release-signers -I release@gencore -n gencore-bundle \
  -s gencore-ngfw-<version>.tar.gz.sig < gencore-ngfw-<version>.tar.gz
# must print: Good "gencore-bundle" signature for release@gencore ...
```

The installed appliance keeps the key and checks every later update itself (10.5). Then copy the
bundle to the server and unpack it:

```sh
tar xzf gencore-ngfw-<version>.tar.gz
cd gencore-ngfw-<version>
sha256sum -c SHA256SUMS        # every line must say OK
```

List the network cards with their PCI addresses:

```sh
lspci -D | grep -i ethernet
ip -br link
```

Example output:

```text
0000:03:00.0 Ethernet controller: Intel Corporation Ethernet Controller X710 for 10GbE SFP+
0000:03:00.1 Ethernet controller: Intel Corporation Ethernet Controller X710 for 10GbE SFP+
0000:05:00.0 Ethernet controller: Intel Corporation I210 Gigabit Network Connection
```

To tell which port is which, unplug a cable and watch `ip -br link` change, or use
`ethtool -p <name> 10` to blink a port's LED. Note the PCI address (`0000:03:00.0`) of the LAN
port and of the WAN port. The management port (the one with the address you set in 3.1) is not
used here.

### 3.3 Fill in the settings

```sh
cp install.conf.example install.conf
nano install.conf
```

The file explains each setting. The important ones:

```sh
HOSTNAME_FW=fw1
TIMEZONE=Asia/Karachi
DNS_SERVERS="1.1.1.1 9.9.9.9"

LAN_PCI=0000:03:00.0
WAN_PCI=0000:03:00.1
LAN_ADDRESS=192.168.10.1/24
WAN_ADDRESS=203.0.113.2/29        # or: dhcp
WAN_GATEWAY=203.0.113.1           # empty with dhcp

CLICKHOUSE=local                  # history on this server
FLOW_RETENTION_DAYS=30
SESSION_RETENTION_DAYS=90
NAT_RETENTION_DAYS=180            # NAT log: which client used which public address and port

IPS_MODE=ids                      # off, ids (detect) or ips (also block)
ET_OPEN=yes
```

Start with `IPS_MODE=ids`. Switch to prevention later, once you have seen which alerts your
traffic raises (section 8).

### 3.4 Run the installer

```sh
sudo ./install.sh install.conf
```

It asks for a password for the web account **admin** (12 characters or more), then:

1. installs the packages;
2. places the data plane on the CPUs: its worker threads go on the CPUs next to the ports
   (the same NUMA node) and are kept free of other work after the next reboot (CPU isolation);
3. enables the IOMMU and reserves memory for the data plane, on the ports' NUMA node;
4. hands the LAN/WAN ports to the data plane;
5. installs ClickHouse and creates the database;
6. installs and starts the agent;
7. writes the initial configuration: interfaces, a default route, zones **lan** and **wan**,
   the rule "LAN to Internet" with NAT, and attack detection.

A successful run ends like this:

```text
[gencore] data plane: main thread CPU 0, workers CPUs 1-3 (NUMA node 0 of 1), isolated: yes
[gencore] VPP v26.10-release owns the data ports (workers 1-3)
[gencore] ClickHouse ready at http://127.0.0.1:8123 (database gencore; flows kept 30 days, sessions 90 days)
[gencore] initial configuration committed: lan 192.168.10.1/24, wan 203.0.113.2/29, LAN to Internet allowed with NAT
[gencore] done. Web UI: https://10.0.0.5:443/  (user admin)
[gencore] WARNING: reboot now to activate the kernel settings (IOMMU, CPU isolation): sudo reboot
```

If it asks for a reboot, reboot. The appliance starts by itself afterwards.

The installer keeps its settings, without the admin password, in `/etc/gencore/install.conf` for
later updates (section 10.5). It can be run again at any time to repair an installation; it does
not overwrite the configuration you made in the web interface.

The worker threads poll the ports, so their CPUs are fully busy even without traffic: `top`
shows them at 100 %. That is expected. `CPU_ISOLATION=off` in `install.conf` turns the isolation
off (run the installer again and reboot); `VPP_WORKERS` chooses the CPUs yourself.

The number of workers on a first install depends on the server's class, which the installer
detects:

- **Small servers and virtual machines** get 2 to 4 workers.
- **Servers with 16 or more CPUs and 48 GB or more** get about 40% of the physical cores on
  the data ports' NUMA node; at 32 CPUs and 120 GB or more, 45%. The maximum is 16.
- `GENCORE_TIER=edge|enterprise|datacenter|virtual` forces a class.

Later runs keep the CPUs chosen the first time. **System › Hardware** shows the layout in
effect: the main thread, workers, housekeeping CPUs, isolation, hugepages and warnings.

### 3.5 Check that traffic flows

1. Connect the LAN and WAN cables.
2. On a LAN client with the firewall as its gateway: `ping 1.1.1.1` and open a web site.
3. In the web interface (next section), **System › Overview** shows every readiness check as
   **OK**.

![System overview after installation](img/17-system.png)

### 3.6 Alternative: the appliance image for VMware and KVM

Instead of installing Debian and running the installer, you can import the **GencoreOS image**:
a complete appliance with a read-only, verified system and two system slots for safe updates
(section 10.5).

- **VMware ESXi or vCenter:** deploy `gencoreos-<version>.ova` (*Deploy OVF Template*).
  - The template asks for three networks, in this order: **Management**, **WAN** and **LAN**.
  - It sets up EFI firmware, the virtual IOMMU (*Enable IOMMU*, which the data plane needs),
    4 vCPUs, 8 GB of memory and a 64 GB disk.
  - It needs ESXi 6.7 or later (hardware version 14).
- **KVM, Proxmox:** create a VM from `gencoreos-<version>.qcow2`:
  - UEFI firmware (OVMF), a q35 machine with an Intel IOMMU;
  - three network cards in the order management, WAN, LAN;
  - at least 4 vCPUs and 8 GB of memory.

On the first start the appliance configures itself:

1. It gives the first port DHCP for management, the second (WAN) DHCP from the ISP, and the third
   (LAN) 192.168.1.1/24.
2. It restarts once to apply its CPU layout.
3. The console then shows the web address. Open it, set the admin password (section 4.1), and
   change the addresses under **Network › Interfaces**.

The connection history (ClickHouse, section 9) runs on appliances with 16 GB of memory or more.
With less, it stays off so that the data plane and Suricata keep their memory. Give the VM 16 GB,
or set `CLICKHOUSE=local` in the answers to run it anyway.

To give the answers in advance (addresses, admin password), put an `install.conf` (section 3.3)
in the folder `gencore/` of the disk's first partition before the first start.

On KVM, Proxmox or OpenStack you can give the answers as a **NoCloud seed** instead: a small
disk or ISO labelled `cidata` with two files.

- `user-data`: `install.conf` lines (section 3.3).
- `meta-data`: `instance-id: <a name of 12 characters or more>` and, optionally,
  `local-hostname: <name>`.

Without `ADMIN_PASSWORD` in the user data, the admin password is the instance ID. Cloud-init's
own formats (`#cloud-config`) are not read.

The image is new in this release. It has been tested on KVM, and on VMware's virtual hardware
(paravirtual SCSI, VMXNET3) as QEMU emulates it. It has not yet been tested on VMware ESXi itself.

### 3.7 Alternative: install GencoreOS on a server from the ISO or a USB stick

For a physical server (or a VM that should not be imported), boot the **installer ISO**,
`gencoreos-<version>.iso`. It installs the same appliance as section 3.6.

**Requirements:**

- UEFI firmware (the installer does not start in legacy BIOS mode). Secure Boot may be on: the
  media start through Microsoft-signed shim. The first time, shim shows "Verification failed"
  and MokManager. Choose *Enroll key from disk*, the media's boot partition, `gencore`,
  `secureboot.der`, confirm, and *Reboot*. The installed appliance then starts without asking
  again (section 4.7).
- A disk of 16 GB or more. **The installer erases it.**
- Three Ethernet ports or more.

**Prepare the media:**

- **CD or virtual media** (iDRAC, iLO, IPMI, VMware): attach the ISO.
- **USB stick:** write the ISO to the whole stick, not to a partition. On Linux:
  `dd if=gencoreos-<version>.iso of=/dev/sdX bs=4M conv=fsync`. On Windows use a tool that
  writes raw images, such as Rufus in *DD image* mode.

**Install:**

1. Start the server from the media. The menu offers the screen console (default) and the serial
   console (115200 baud) for servers without a screen.
2. The installer asks:
   - the disk (the installation media itself is never offered);
   - the host name;
   - the ports, listed in PCI order with their vendor: **management** (web UI and SSH; DHCP or a
     fixed address with its gateway), **WAN** (DHCP or the ISP's address and gateway) and
     **LAN** (the firewall's address on the inside network);
   - the DNS servers;
   - the admin password, twice. Leave it empty to set it in the web UI on the first visit
     (section 4.1).
3. It shows a summary. Type `erase` to install; anything else goes back to the questions.
4. It writes and checks the system. This takes a few minutes. If the media is damaged, the
   installer says so and the disk is not left bootable.
5. Remove the media and press Enter. The server starts GencoreOS. First boot configures the
   ports with your answers and restarts once for its CPU layout, as in section 3.6.

**Unattended installation:** the installer asks nothing when the media carries an answers file,
`gencore/auto.conf` (your Gencore contact builds such an ISO; `os/iso/auto.conf.example` lists
the keys):

```sh
INSTALL_DISK=first          # or a device: /dev/sda, /dev/nvme0n1
INSTALL_DONE=reboot         # or poweroff
HOSTNAME_FW=fw-branch1
MGMT_ADDRESS=10.0.0.5/24
MGMT_GATEWAY=10.0.0.1
WAN_ADDRESS=dhcp
LAN_ADDRESS=192.168.1.1/24
DNS_SERVERS="1.1.1.1 9.9.9.9"
```

Other keys of `install.conf` (section 3.3), such as `TIMEZONE`, `NTP_SERVERS`, `IPS_MODE` or
`CLICKHOUSE`, are passed to the first start as given.
Ports not named (`MGMT_PCI`, `WAN_PCI`, `LAN_PCI`) take the PCI order: management, WAN, LAN.
`INSTALL_DISK=first` takes the first disk of 16 GB or more in name order; be sure which disk
that is on a server with several disks.

The installer is new in this release. It has been tested in QEMU (UEFI, virtio). It has not yet
been tested on physical servers.

### 3.8 Alternative: public clouds (AWS, Google Cloud)

The GencoreOS image also runs as a cloud instance. Build the cloud images with
`os/export-image.sh --cloud`, or take them from your Gencore contact. Then import one:

- **AWS:** upload `gencoreos-<version>-aws.vmdk` to S3.
  - Import it: `aws ec2 import-snapshot`.
  - Register the snapshot as an image: `aws ec2 register-image --boot-mode uefi
    --ena-support --architecture x86_64 --root-device-name /dev/xvda`.
- **Google Cloud:** upload `gencoreos-<version>-gcp.tar.gz` to Cloud Storage.
  - Create the image: `gcloud compute images create`, with
    `--guest-os-features=UEFI_COMPATIBLE,GVNIC,MULTI_IP_SUBNET`.

Give the instance at least 4 vCPUs, 8 GB of memory (16 GB for the connection history) and
**three network interfaces**, in this order: management, WAN, LAN. A fourth one becomes the DMZ.
For example, an AWS c6i.xlarge or a Google n2-standard-4.

- Each interface is in its own subnet. On Google Cloud, each one is in its own VPC network.
- **AWS:** turn off the **source/destination check** on the WAN and LAN interfaces.
- **Google Cloud:** create the instance with **IP forwarding** on.
- Point the LAN subnets' route tables (AWS) or routes (Google Cloud) at the LAN interface.
- Allow HTTPS (443) to the management interface only from your own addresses.

On the first start the appliance reads its settings from the cloud's metadata:

- the ports, matched by MAC address: management by DHCP, WAN and LAN with the private
  addresses the cloud gave those interfaces;
- the WAN's default route through the subnet's router;
- the host name, and the cloud's time server;
- your **user data**, if you gave any: `install.conf` lines (section 3.3), which win over the
  values above. Use it for `ADMIN_PASSWORD`, `IPS_MODE`, `CLICKHOUSE` and the other settings.

Without `ADMIN_PASSWORD` in the user data, **the admin password is the instance ID** (for
example `i-0abc123def4567890`). Log in at `https://<management address>/` as `admin` and
change it at once (section 4.3).

If something is wrong, the instance's serial console shows the reason. Common reasons are
fewer than three interfaces, and user data in cloud-init's format (`#cloud-config`, not read).
Fix it and restart: the first start runs again.

These clouds give instances no IOMMU, so the data ports use AF_XDP (section 2.2): the
NICs stay on Linux's ENA or gVNIC driver and the data plane reads their queues directly. The MTU
of the data ports is at most 1500, which is what these clouds use between subnets and to the
Internet.

Limits:

- **Not tested on AWS or Google Cloud yet.** The first start has been tested on KVM with an
  emulated EC2 metadata service and AF_XDP on virtio NICs; real instances and AF_XDP on ENA
  and gVNIC have not, and the packet rate in the clouds has not been measured.
- **Azure** is not supported yet: its network interfaces need a different driver.
- Marketplace listings are not available.

## 4. First login and securing access

### 4.1 Log in

Open `https://<management address>/` in a browser on the management network. The browser warns
about the certificate the first time (it is self-signed; see 4.2). Log in as **admin** with the
password from the installation.

![Login page](img/01-login.png)

The menu on the left:

| Menu | Contents |
| --- | --- |
| Dashboard | Traffic, applications, clients and alerts at a glance |
| Network | Interfaces, routes, DHCP, DNS, VPN |
| Policy | Firewall rules, zones, objects, NAT, IPS profiles, live connections |
| Applications | The applications used on the network, with volume, connections and clients |
| Threats | Alerts from Suricata and the state of inspection |
| Clients | Every client and every connection it made |
| Diagnostics | Ping, traceroute and packet capture from the data plane |
| System | Status, configuration history, users, backups, audit log |

### 4.2 Use your own certificate

The appliance creates a self-signed certificate at installation. To use a certificate from your
own certificate authority:

1. Copy the certificate (PEM, with intermediates) and its key to `/etc/gencore/tls/api.crt` and
   `/etc/gencore/tls/api.key` (mode 0600 for the key).
2. In `/etc/gencore/agent.json`, in the `"api"` section, add
   `"tls_cert_file": "/etc/gencore/tls/api.crt", "tls_key_file": "/etc/gencore/tls/api.key"`.
3. `sudo systemctl restart gencore-agent`

### 4.3 Accounts and two-factor login

- **System › My account**: change your password and turn on two-factor login (TOTP: Google
  Authenticator, Microsoft Authenticator, and so on). Do this for every administrator.
- **System › Users**: create one account per person. Roles: *admin* (everything), *operator*
  (configuration and connections), *auditor* (read only, including the audit log) and *ipdr*
  (only the IPDR portal, 9.6).
- Five failed logins lock an account for 15 minutes. Sessions end after 30 minutes without
  activity.

**API keys** (System › API keys) let scripts and other systems use the appliance's API without
a person's login, for example a monitoring system reading the health status or a backup job:

- **Create key**: a name, a role (*auditor* read only, *operator* edit and commit, *admin*
  everything) and an expiry (30, 90 or 365 days, or never). A key never gets a higher role than
  the account that creates it.
- The token is shown **once**, right after creation: copy it into the other system's secret
  store. Send it as `Authorization: Bearer <token>` or `X-API-Key: <token>`.
- The list shows who created each key and when it was last used. **Revoke** ends a key at once.
  Creating and revoking keys, and every request made with a key (under its name and ID), are
  in the audit log (10.4).
- The API is described at `https://<management address>/api/v1/openapi.json` (OpenAPI 3.1).

![My account: password and two-factor login](img/25-account-mfa.png)

![Users](img/24-users.png)

### 4.4 What the networks can reach on the appliance

On the data networks (LAN, WAN, DMZ and so on), the appliance answers only for the services you
configured, and only where you configured them. Everything else addressed to the appliance is
dropped:

| Service | Reachable from |
| --- | --- |
| DNS resolver (6.3) | the interfaces under *Listen on* |
| DHCP server (6.3) | the interfaces of its subnets |
| BGP and BFD (6.2) | the configured neighbours' addresses only |
| OSPF (6.2) | the area's interfaces (not the passive ones) |
| RADIUS accounting (7.3, *Rules for users and groups*) | the configured RADIUS clients only |
| Port forwards (7.4), WireGuard and IPsec (6.4) | as configured; the data plane handles them |
| Ping | every network |

The list is built from the configuration on every commit, so a service you add is reachable
as soon as it runs, and a service you remove is closed first. The management interface (web UI,
API, SSH) is on the management network only and never on the data networks. A support bundle
(10.6) includes the rules and how many packets they dropped.

### 4.5 Management access: who can reach the appliance itself

The server the appliance runs on answers only:

- the web interface and API;
- SSH, on the ports its SSH server uses;
- the other services you list under **System › Management access**.

Everything else addressed to the server is dropped. Outgoing connections (updates, DNS, time,
mail) are not affected.

- **Management networks**: only these networks reach the web interface, the API and SSH, for
  example `192.0.2.0/24` for the IT network. Empty means any address that can reach the
  management network.
- **Other services on the host**: a monitoring agent or anything else you run on the server,
  with its protocol and ports, and optionally the addresses allowed to reach it.
- **Commit with Commit-confirmed** (section 5) when you change these. If the new list does not
  include the address you work from, you cannot confirm, and the appliance goes back by itself.
- On a server that runs services the firewall cannot know about, the filter can be turned off:
  `MGMT_FILTER=off` in `install.conf`, then `install.sh --upgrade`.
- If you change the SSH port, run `install.sh --upgrade` so the filter learns it, or add the new
  port as a host service first.

### 4.6 Passwords and keys on the disk: encryption at rest

The appliance encrypts every secret it stores (account passwords, two-factor seeds, VPN keys and
pre-shared keys, PPPoE, routing, RADIUS and mail passwords) with a key of its own, the
*key-encryption key*. How that key is kept depends on the machine:

- **With a TPM 2.0** (a security chip on the server's board, or a virtual TPM added to the VM:
  in VMware, *Add New Device › Trusted Platform Module*; vSphere sets requirements for it, see
  VMware's documentation): the key is
  sealed to the TPM. Only this machine's TPM can unseal it, so a copy of the disk is of no use
  elsewhere.
- **Without a TPM**: the key is a file that only root can read, under
  `/var/lib/gencore-agent/keys`. Copies of the secret files alone, for example in material sent
  to support, are of no use; a copy of the whole disk is, because the key is on it.

**Policy › Profiles**, under the capture profiles, shows which one this appliance uses:
*Key sealed to the TPM* or *Key in a file* with the reason (no TPM, or `tpm2-tools` missing).
The API returns it under `protection` in `GET /api/v1/secrets`.

Good to know:

- Nothing to set up. A TPM added later (a vTPM added to the VM) is used from the next restart of
  the agent (`sudo systemctl restart gencore-agent`): the key moves into it.
- The first start after the upgrade encrypts the secrets left from the release before. The
  copy the upgrade keeps for a rollback (`/var/lib/gencore/upgrade/<date>-<version>`) still
  holds them unencrypted until two later upgrades remove it; delete that directory once you
  will not roll back.
- **Keep a backup with secrets** (section 10.3, with a passphrase). If the TPM is cleared, the
  board is replaced or the VM loses its vTPM, the key cannot be unsealed: the agent does not
  start and says so in `journalctl -u gencore-agent`. Install again and restore the backup with
  its secrets.
- To insist on a TPM, set `"key_protection": "tpm"` in `/etc/gencore/agent.json`: the agent then
  refuses to start without one. `"file"` never uses the TPM.
- The whole disk is not encrypted by this; the GencoreOS image encrypts its data partition
  (section 4.7).

### 4.7 Secure Boot and the encrypted data partition (GencoreOS image)

Applies to appliances installed from the GencoreOS image or ISO, not to the bundle installed on
your own Debian. **System › Boot security** shows the state: firmware, Secure Boot, kernel
lockdown, the TPM, the data partition and the CPU isolation
(`GET /api/v1/system/boot-security`).

**The data partition.** On first boot, when the machine has a TPM 2.0 (a vTPM in a VM), the
appliance makes its data partition (configuration, logs, captures) a LUKS2 volume whose key is
sealed to the TPM. It opens by itself at every start. Without a TPM it is not encrypted. To turn
this off, put `DATA_ENCRYPTION=off` in the installer's answers. An existing partition is never
encrypted by an update: back up, reinstall, restore.

**The recovery key.** First boot also makes a recovery key (eight groups of eight letters). On
**System › Boot security**, an admin clicks **Show recovery key**, stores it away from the
appliance, then clicks **I have recorded it**, which deletes the appliance's copy (API:
`GET`, then `DELETE`, on `/api/v1/system/boot-security/recovery-key`). Until then the page
reminds you. When the TPM does not release the key (Secure Boot turned on or off, firmware or
its keys changed, the disk moved to another machine, the TPM cleared), the appliance stops at
start and asks for the recovery key on the console and the serial line. After the right key it
seals the key to the TPM again, so the next start is unattended. Typing `ERASE` (then
`ERASE-ALL-DATA`) deletes the data partition instead: the appliance starts as new and you restore
the configuration from a backup.

**Turning Secure Boot on.** The appliance boots through Microsoft-signed shim, so the firmware's
usual keys (VMware, KVM, servers) are enough; Gencore's certificate is added once as a machine
owner key:

1. Appliances installed before this release: replace the ESP's boot loaders first. **System ›
   Boot security** offers **Replace boot loaders** while they are the old ones
   (`POST /api/v1/system/boot-security/esp`, admin).
2. Have the recovery key at hand: the change of Secure Boot state makes the TPM refuse once.
3. Enable Secure Boot (VMware: VM options › Boot options › Secure Boot) and start the VM with its
   console open. The appliance shows "Verification failed" and MokManager: choose *Enroll key
   from disk*, the ESP, `gencore`, `secureboot.der`, confirm, *Reboot*.
4. Enter the recovery key when asked.

**CPU isolation under Secure Boot.** Under Secure Boot the kernel's command line is fixed by the
signed kernel image, so the machine's isolation arguments (section 3.4) cannot reach it. The
appliance isolates the data plane's CPUs at run time instead, on every start: services, logins,
interrupts and kernel work queues stay on the housekeeping CPUs, and only VPP runs on the
worker CPUs. Two boot-only settings, `nohz_full` and `rcu_nocbs`, cannot be applied that way.
The workers still take the timer tick, so throughput can be somewhat lower than with Secure
Boot off; this has not been measured. System › Boot security shows **At run time** for this.

**Updates of an encrypted appliance.** An appliance whose data partition is encrypted refuses a
GencoreOS update made before encryption support. Such a release could not open the partition.
The refusal happens before anything is written, both for an upload and for a Central rollout.

## 5. How configuration changes work

Changes are not applied one by one. Every edit goes into a **candidate** configuration; you
review it and **commit** it as a whole. Every commit is kept as a version that you can return
to.

1. Make a change on any page. A blue banner appears: **Uncommitted changes**.

   ![A pending change](img/20-candidate-banner.png)

2. Click **Review and commit** (or go to **System › Configuration**).
3. **Validate** checks the candidate. **Diff against running** shows exactly what changes.
4. Enter a **commit message** ("allow SSH to the backup server") and click **Commit**.

   ![Commit page](img/21-commit.png)

**Commit-confirmed.** For changes that could cut you off (management access, routing), choose a
time in **Commit-confirmed** (for example 5 minutes). The appliance applies the change and goes
back to the previous version by itself unless you click **Confirm** within that time.

**Going back.** In **Versions**, **Roll back** on an older version makes it the running
configuration again (as a new version). **Snapshots** give a version a name ("before migration").
**Discard** throws the candidate away.

![Configuration versions](img/16-configuration.png)

## 6. Network settings

### 6.1 Interfaces

**Network › Interfaces** lists the LAN and WAN interfaces the installer created. **Edit** changes
addresses, MTU or the description; **Add VLAN** creates 802.1Q sub-interfaces on a port. The
status column shows **No link** in red when an enabled port has no carrier (a cable unplugged,
or the switch port down), and the link speed when the card reports it.

**Add bond** aggregates ports into one link, for example two ports to a switch stack:

- **LACP (802.3ad)**: the switch side is an LACP port channel. **Fast LACP rate** notices a
  failed link in 3 seconds instead of 90. The switch must use the same rate.
- **Active-backup**: one port carries traffic and the other takes over when it fails. The switch
  needs no configuration.
- **Static (XOR)**: a static port channel on the switch, without LACP.

The dialog offers only free data ports. Give the bond the addresses, zone and VLANs; its member
ports carry none of their own. Traffic is spread over the links by addresses and ports, so one
connection uses one link. Changing a bond's members or MTU later re-creates it, which interrupts
traffic on it for a moment.

Once committed, the bond's row shows each port's state: *in use* (green) when it carries
traffic, *link down* (red), and, for LACP, *standby* or *no LACP partner* (amber). *No LACP
partner* means the switch port is not configured as an LACP port channel.

**Add bridge** joins ports, VLANs or bonds into one network segment, like the ports of a switch:
devices on any member are in the same subnet. Give the bridge the addresses and put the bridge,
not its members, in a zone. The DHCP server and DNS resolver serve it like any interface.
Traffic between two members is switched and, by default, not filtered; traffic to other zones
passes the policy as usual. A bridge does not run the spanning tree protocol: do not connect two
members to the same switch, or frames will loop.

To filter traffic between the members (a filtering bridge), **Edit** the bridge and tick
**Filter traffic between members**. The bridge's zone then decides as it does between two
interfaces of one zone: its own rules (from and to the zone, in order), then its intra-zone
action. For example, set the zone's intra-zone action to deny and add a rule from the zone to
itself that allows printing to the printer's address. A filtering bridge needs a zone and static
addresses. Rules that name applications or an IPS profile apply there by addresses and services
only, and traffic inside the bridge is not inspected or recorded as flows.

![Interfaces](img/03-interfaces.png)

**PPPoE.** If your ISP's line needs a PPPoE login (DSL and many fibre services), use **Add
PPPoE** under the interfaces:

- **Over interface**: the port, VLAN or bond connected to the ISP's modem or ONT. Remove its
  addresses: it only carries the PPPoE session. If the ISP uses a VLAN (for example VLAN 7 or
  35), add that VLAN on the port first and choose the VLAN here.
- **User name** and **Password** from the ISP. The password is kept in the secret store.
- **Service name** and **Access concentrator** only if the ISP asks for them.
- **MTU** 1492 unless the ISP says otherwise; TCP connections are adjusted to it.

The connection is a WAN interface, `pppoe0` by default: put it in your WAN zone and use it as
the masquerade interface of your source NAT rule. The appliance dials as soon as the change is
committed and redials when the line drops. The table shows the state (**Connected** or
**Connecting**), the address the ISP assigned and the ISP's DNS servers. A default route through
the connection is installed while it is up, unless you turn it off.

One PPPoE connection is supported per appliance. Port forwards need a static public address, so
they cannot use a PPPoE connection.

**PPPoE server.** The appliance can also be the PPPoE server for subscribers on your LAN ports,
as an ISP's access concentrator is: each subscriber's router dials in with a network user's name
and password (guide 7.3) and gets an address from a pool. Use **Set up PPPoE server** on
Network › Interfaces:

- **Name** is the interface of all subscriber sessions, `subs` by default. Put it in a zone of
  its own, allow that zone to the WAN zone and add it to your source NAT rule, as you would a
  LAN.
- **Appliance address** is the firewall's own address on the sessions: the subscribers'
  gateway and, unless a profile says otherwise, their DNS server. It must be outside every pool,
  for example `100.64.255.1`.
- **Serve on**: the ports, VLANs or bonds subscribers dial in on. Their own addresses and DHCP
  keep working beside PPPoE.
- **Network user groups**: who may dial in (*All network users*, or groups). A user's
  **Services** must include PPPoE.
- **Authentication**: CHAP and MS-CHAPv2 by default; turn on PAP only for old clients, as it
  sends the password in clear text.
- **Default profile** and its **address pool** (a /16 to /30 network).

**Profiles** give their users an address pool, DNS servers and optionally a download and upload
limit per session, in kbit/s (limits need DPI on). A user gets the server's default profile
unless their entry names another (**PPPoE profile**); **Static PPPoE address** always gives
them the same address, inside the profile's pool. Other users keep their last address while it
is free.

**PPPoE sessions** lists who is dialled in, with their address, client MAC, profile and since
when. **Disconnect** ends a session; the user can dial in again, so disable the user to keep them
out. Disabling, expiring or deleting a user, or changing their password, ends their session
within seconds (an expired user with a notice page set redials into it, see below). A user who
dials in again ends their previous session. A session whose client stops answering ends after
30 seconds.

**Quotas.** A profile can limit its users' **daily and monthly traffic** (in MB of 1,000,000
bytes, download and upload together) and **daily and monthly online minutes**. Days and months
follow the appliance's time zone (`TIMEZONE` at install, `system.timezone`). **When a quota is reached** the user either
moves to another, usually slower, profile without losing their session or connections, or is
**blocked**. Both last until the day or month the quota counts ends; then the user is back on
their own profile. **Subscriber usage** on Network › Interfaces shows each user's traffic and
minutes today and this month against their quota, and whether they are online.

**Notice page.** Set a **Notice page address** in the server settings (an address outside the
pools, for example `100.64.255.2`) and a **message**, such as how to renew. Users who are expired,
or blocked by a quota, can then still dial in, but reach only this page: every name they look up
leads to it, so the first web page they open (and the "sign in to network" prompt of phones and
laptops) explains why they have no service, with your message. Secure (https) sites show a
browser error instead; open any plain http site. Without a notice page address these users are
refused at login. When the reason is gone (a new day or month, a new expiry date, another
profile), the session ends and the router dials back into normal service.

**Accounting.** Every session writes a record when it starts, every 5 minutes while it lasts
(**Accounting interim**), and when it ends, with the user, address, MAC, profile, duration,
traffic and why it ended. Records are kept 13 months; **Export accounting (CSV)** downloads the
current and the previous month, and the API (`GET /api/v1/network/pppoe-server/accounting`) takes
any period. To also send them to your billing system, add up to two **accounting servers**
(standard RADIUS accounting, port 1813 by default) with the shared secret as a secret reference.
Turn on **Subscribers** in System › Notifications to be mailed when a user reaches a quota or is
blocked.

Changing the server settings restarts the server and ends every session (subscribers redial);
editing users and profiles does not. Not yet supported: IPv6 for subscribers, compression and
MPPE encryption, an external RADIUS server, and usage quotas.

**IPv6 from the ISP.** Most ISPs give IPv6 dynamically: the WAN learns its router from the
ISP's router advertisements, and your networks get a prefix *delegated* by DHCPv6, usually a
/56, which can change when the line reconnects. To use it:

1. **Edit** the WAN interface and set **IPv6** to *From the ISP*. Keep **Request a delegated
   prefix** on; keep **Also request an address with DHCPv6** on unless the ISP only uses SLAAC.
   The interface takes an address and the IPv6 default route from the ISP.
2. **Edit** each LAN, VLAN or bridge and set **IPv6** to *From a delegated prefix*: choose the
   WAN and a **Subnet ID** in hex (`0` to `ff` for a /56, unique per WAN). The interface gets
   `<prefix>:<subnet ID>::1/64`.
3. Add the LAN under **Network › DHCP › IPv6 router advertisements** (*SLAAC*), so its clients
   form addresses in the prefix.

The interface table shows the IPv6 setting of each interface. When the ISP changes the prefix,
the LAN addresses, the firewall's zones and the router advertisements follow within seconds, and
clients are told to drop the old prefix. The policy works as for IPv4: allow the LAN zone to the
WAN zone; IPv6 has no NAT, and the default denies traffic from the Internet to your devices.
Not yet supported: IPv6 over PPPoE, the ISP's IPv6 in a VRF, the DHCPv6 server on a delegated
prefix, and the firewall's own IPv6 traffic (updates, DNS forwarding) over a dynamic WAN.

**LLDP** (Network › Interfaces › LLDP): choose the ports on which the firewall announces itself
to the switches (its host name, the port's description and the management address). The card
lists what each port hears: the switch (usually by its MAC address) and the switch port, which
helps to find where a cable goes.

### 6.2 Routes

**Network › Static routes** holds the default route to your ISP and any routes to internal
networks behind other routers.

![Static routes](img/04-routes.png)

**Network › Dynamic routing** exchanges routes with other routers instead:

- **BGP**, typically with an ISP or a core router. Enter your AS number, then **Add neighbor**
  with the neighbor's address and AS. List the networks to announce: each must also be reachable
  through a connected or static route. An optional password (TCP-MD5) must match the
  neighbor's; it is kept in the secret store. **Fast failure detection (BFD)** notices a broken
  path in about a second instead of up to 3 minutes; the neighbor must enable BFD too.
  **Accept from neighbor** limits what is learned:
  - *Default route only* is the usual choice towards an ISP.
  - *Only listed prefixes* suits a provider network (MPLS) or a partner. Write one entry per
    line: `10.0.0.0/8` accepts exactly that route, and `10.0.0.0/8 le 24` also accepts the
    routes inside it up to /24.

  **Maximum prefixes** closes the session if the neighbor sends more.

  Only the networks you list are announced: the appliance never passes one neighbor's routes to
  another, so with two ISPs it never carries traffic between them.

  **Primary and backup links** (two ISPs, each a neighbor; edit a neighbor to change these):
  - **Local preference** steers outgoing traffic. Routes from the neighbor with the higher value
    win, so give the primary 200 and leave the backup at the default 100.
  - **AS-path prepend** steers incoming traffic. On the backup neighbor, 2 or 3 makes your
    networks look farther away through it, so the Internet prefers the primary.
  - **MED** does the same towards two links to the *same* provider (lower is preferred). It is
    only compared between links to one AS.
- **OSPF**, typically with routers on the inside. **Add area** with the interfaces that take
  part. Mark user subnets *passive*: they are announced, but no neighbor is formed there.
  Tick **Fast failure detection (BFD)** on an area to notice a broken path to a neighbor in
  about a second and a half instead of the dead interval (40 seconds by default); its routes
  are then withdrawn. It runs on the area's interfaces, not the passive ones, and the neighbors
  must enable BFD too. The Status card shows each neighbor's BFD state.

The **Status** card shows each BGP session (Established when it is up, with the prefixes
received and sent) and each OSPF neighbor. A learned network joins the zone of the interface it
is reached through, so the policy applies to it at once. When a zone learns more than 1000
networks (a full BGP table), it is treated as owning every address no other zone has, as with a
default route.

When the neighbor is reached through an interface with source NAT, the appliance accepts its
BGP (and BFD) connection without translation, so peering with an ISP on the NAT interface needs
nothing special on either side.

![Dynamic routing](img/34-routing.png)

**Several Internet links (multi-WAN).** Under **Network › Interfaces › Multi-WAN**, add each
Internet link with its interface and gateway. Leave the gateway empty on a DHCP or PPPoE
interface: it comes from the lease or the session. Remove the static default route: the links
replace it.

- **Weight** shares new connections among the links of a tier: weights 3 and 1 send about three
  connections in four by the first link. Each connection stays on its link, with that link's
  address, so web sessions and VPN clients are not disturbed. Replies to a port forward leave by
  the link the connection came in on.
- **Tier** makes a backup: a tier 2 link (an LTE router, say) carries traffic only while every
  tier 1 link is down.
- **Health checks.** The appliance pings through each link twice a second, by default the
  gateway and 1.1.1.1; **Health check targets** replaces them with your own (up to 4). A link
  goes **down** when 4 rounds in a row get no answer (about 2 seconds). It also goes down when
  over 40% of the pings, or an average round trip over 800 ms, is measured over the last 10
  seconds. The links' connections then continue on the other links with their addresses: UDP
  and calls carry on, TCP connections start again. The link comes back **up** after 5 seconds
  of good answers, and only new connections use it. The table shows each link's state, loss and
  round trip. Going down and up is mailed with the **network** notifications.
- Masquerade translates by the address of the link a connection leaves by. A port forward
  names the link's address it is reached on.
- **IPv6.** Set **IPv6 prefix of the LANs** to the prefix your LANs are numbered from. That is
  usually the prefix of one link's ISP; a unique local prefix (fd00::/8) also works. Then give
  each link its **IPv6 prefix**: the prefix that ISP routes or delegates to you, not the network
  of the link itself. All the prefixes must have one length, for example all /48.
  - IPv6 connections are shared and kept on their link like IPv4 ones.
  - On a link whose prefix is not the LANs' prefix, they are translated into its prefix
    (NPTv6, RFC 6296). This is one-to-one, so a LAN host keeps one address per link and can
    also be reached through each link.
  - The translation may change the subnet part: with /48 prefixes, 2001:db8:a::10 leaves
    another link as 2001:db8:b:fffe::10.
  - **IPv6 gateway** is optional: empty, the appliance uses the router that advertises
    itself on the link.
  - A link without an IPv6 prefix carries no IPv6.
  - The **IPv6** column shows each link's prefix, **Translated**, or **Not used for IPv6**
    with the reason in its tooltip.
  - Without the LANs' prefix, IPv6 follows the main routes, as before.

**Policy › Policy routes** send chosen connections by a chosen link: a network, a server, a
service or the devices of some users (by source, destination, service and user, as in a rule).
The first matching route applies. While its link is down, a route either uses the other links
(the default) or drops the connections (**Drop the connections**, for traffic that must never
leave by another link). Multi-WAN needs application recognition (DPI), which is on by
default. Without it, the links share traffic by plain routes, connections do not stay on their
link after a recovery, and policy routes do not apply; the Multi-WAN card says so.

### 6.3 DHCP and DNS

- **Network › DHCP**: the firewall can hand out addresses on the LAN (subnet, range, gateway, DNS
  servers, fixed reservations by MAC address). Turn off any other DHCP server on that LAN first.
  The **Active leases** table lists every device that has an address from the appliance, with
  its MAC, host name and expiry; **Reserve** turns a lease into a reservation, so that device
  always gets the same address (commit to apply).
- **Network › DHCP › IPv6 router advertisements**: for IPv6 on a LAN, give the interface an
  IPv6 address with a /64 prefix (for example `2001:db8:10::1/64`) and add the interface here.
  The firewall then announces itself as the IPv6 router: clients form their own addresses in
  the prefix (SLAAC) and learn the DNS servers (by default the firewall, when the DNS resolver
  listens on the interface). *Router only* suits networks whose devices have static IPv6
  addresses. Windows, macOS, iOS, Android and Linux all work with SLAAC. Removing an interface
  tells its clients at once that the router is gone.
- **Network › DHCP › DHCPv6 server**: for IPv6 addresses handed out and recorded by the
  firewall, or fixed IPv6 addresses, add a DHCPv6 subnet on the interface (the subnet and a pool
  are filled in from its address) and set the interface's router advertisement mode:

  | Mode | Clients' IPv6 addresses |
  | --- | --- |
  | Addresses by SLAAC | chosen by the clients in the prefix |
  | Addresses by DHCPv6 (managed) | from the DHCPv6 pool only |
  | SLAAC and DHCPv6 | both |
  | Router only | static, set on each device |

  Android does not take addresses from DHCPv6: where Android devices connect, use *SLAAC and
  DHCPv6*. In every mode, clients may ask the DHCPv6 server for the DNS servers and search
  domains. A fixed address is given by the client's DUID, a DHCPv6 client identifier; the
  Active leases table shows it, and **Reserve** turns an IPv6 lease into a reservation.
- **Network › DHCP › DHCP relay**: forwards the DHCP requests of clients on the chosen
  interfaces to DHCP servers elsewhere in the network, for example a central Windows or Kea
  server.
  - The data plane relays from the first chosen interface's address and tells the server each
    client's own subnet (relay agent information, link selection), so one relay serves several
    subnets. The server must route that address back to the appliance and serve the clients'
    subnets.
  - Clients renew their leases directly with the server: allow UDP port 67 from the relayed
    zones to the servers in the policy.
  - Requests on the other interfaces are not relayed. The appliance's own DHCP server can serve
    those interfaces at the same time.
  - An interface either relays or is served: if a chosen interface is also in the DHCP server's
    subnets, it is served, not relayed, and the commit warns.
  - IPv6 servers in the list relay DHCPv6 the same way, from each chosen interface's first
    global IPv6 address.
- **Network › DNS resolver**: the firewall can answer DNS queries for the LAN and block domains
  with response-policy (RPZ) lists.
  - By default it looks names up itself, from the root servers. **Upstream servers** send every
    query to the servers you name instead.
  - **Use the ISP's DNS servers** (with no upstream servers) sends queries to the DNS servers the
    WAN links learned from the ISP (PPPoE sessions, DHCP leases). It follows them when a redial
    or a lease changes them, without restarting the resolver. While none are known, the resolver
    looks names up itself. Use it when the ISP allows DNS only to its own servers.
  - DNSSEC validation stays on with either: an upstream or ISP server that strips DNSSEC makes
    signed names fail to resolve.
  - **Blocked lookups**, below the settings, lists what the filtering feeds and web categories
    blocked in the last 24 hours: the most blocked names, and the latest blocks with the client,
    the list that blocked them and the answer. Each client's page shows its own. Blocks are kept
    30 days. Lookups that clients send to other DNS servers are not covered.

Clients that get their address from the firewall's DHCP server also appear by host name and MAC
address in the connection history.

![DHCP](img/23-dhcp.png)

### 6.4 VPN: remote access and branch offices (WireGuard, IPsec, OpenVPN)

**Network › VPN** sets up WireGuard tunnels: staff connect from laptops and phones, and branch
offices connect their networks. Each tunnel is an interface (wg0, wg1, …). Put it in a zone and
allow its traffic with firewall rules like any other interface.

![VPN tunnels](img/28-vpn.png)

**Create the tunnel once:**

1. **Add tunnel**. Keep the proposed name, port (UDP 51820) and tunnel address (for example
   10.99.9.1/24; clients get addresses from this subnet). Leave *Source address* empty when the
   Internet interface has a static address and a default route. With a DHCP Internet connection,
   enter the public address.
2. Choose the zone. *New zone "vpn"* is the usual choice.
3. Commit (section 5). The appliance generates its own key; the page shows its public key.
4. In **Policy › Firewall rules**, add a rule *from vpn to lan* that allows what remote users may
   reach, for example all of the LAN or only some servers.

The tunnel port must reach the appliance. If another router sits in front of it, forward UDP
51820 to the appliance's Internet address.

**Add a user's laptop or phone:**

1. **Add client** on the tunnel and enter a name (for example `laptop-anna`). The page proposes
   the client's tunnel address, the appliance's public address and the networks it reaches.
   *Send all the client's traffic through the tunnel* also routes its Internet traffic through
   the office. For that the client needs:
   - a firewall rule *from vpn to your Internet zone* (wan). The page offers to add it when it
     is missing. Without it the client reaches the LAN but not the Internet.
   - DNS servers it can reach through the tunnel. Add the tunnel (for example `wg0`) to the
     DNS resolver's interfaces (Network › DNS resolver): the page then proposes the appliance's
     tunnel address, and the client's lookups get the same filtering as the office's.
     Otherwise it proposes public resolvers (your resolver's upstream servers, if you set
     them). The client's usual DNS server, often its home router, is not reachable once all
     traffic goes through the tunnel.
2. **Create client** shows the client configuration as a QR code and as text. The client's
   private key is shown only this once.
3. Commit the change.
4. On the user's device, install the WireGuard app (wireguard.com):
   - on a phone, choose *Add tunnel › Scan from QR code* and scan the code;
   - on a computer, import the file from **Download .conf**.

![Adding a client](img/29-vpn-client.png)

![The client configuration, shown once](img/30-vpn-client-config.png)

The peer list shows a client as *connected* while its last handshake is under 3 minutes
old (a connected WireGuard client renews it every 2 minutes), with the time of the last
handshake. WireGuard has no disconnect message, so a client that goes away shows as not
connected within 3 minutes.

**Edit** changes a peer's name, networks, endpoint and keepalive. A client's keys cannot be
changed there.

To remove a user's access, delete their peer and commit. A lost configuration file cannot be
shown again: delete the peer and create a new client.

**Connect a branch office:** on the branch's WireGuard device, create a tunnel with this
appliance's public key and address as its peer. Here, use **Add site** with:

- the branch's public key;
- its address and port, if it has a fixed address;
- the branch networks (for example 192.168.50.0/24).

Routes to the branch networks through the tunnel are added automatically. Allow the traffic
with rules between the vpn zone and your zones.

Connections through the VPN appear in Sessions and Clients like any other traffic, under the
client's tunnel address.

**IPsec to another firewall.** To link to a branch or partner whose firewall speaks IPsec
(Fortinet, Cisco, Palo Alto, pfSense, strongSwan, …):

1. **Add IPsec connection** and fill in:
   - a name;
   - the other firewall's public address or DNS name;
   - your local network and their network (for example 10.1.0.0/24 and 192.168.60.0/24).

   Keep the generated pre-shared key, or enter one agreed with the other side.
2. Commit. The connection is a tunnel interface (ipsec0, …) in the vpn zone, and a route to
   their network goes through it. Add rules between vpn and your zones, as for WireGuard.
3. Configure the other firewall to match:
   - **IKEv2**, with the same pre-shared key;
   - **IKE**: AES-GCM-256, PRF SHA-384, DH group 15 (MODP-3072);
   - **ESP**: AES-GCM-256, **without PFS**;
   - **identities**: the two public IP addresses;
   - the two networks swapped.
4. The *State* column shows **connected** once the tunnel is up. The appliance starts the
   connection itself and retries while the other side is unreachable.

To use other algorithms, enter IKE and ESP proposals in strongSwan's notation, for example
`aes256gcm16-prfsha384-ecp384` for IKE and `aes256gcm16-ecp384` for ESP with PFS. Elliptic-curve
groups (ECP-256, ECP-384, Curve25519) and PFS are accepted. MODP-1024 and smaller groups are
refused as weak. ESP is limited to what the data plane carries: AES-GCM, AES-CBC or AES-CTR
with SHA-1/SHA-2, and ChaCha20-Poly1305.

**Certificates instead of a pre-shared key.** Choose *Certificates* under **Authentication**:

- **Peer's CA certificate:** paste the certificate (PEM) of the authority that issued the
  other firewall's certificate. Only a certificate from that authority is accepted.
- **Peer identity:** what the other side's certificate names, for example its DNS name. It
  defaults to its address, and it is required when the peer is given by DNS name.
- **This appliance's certificate:** by default, the appliance's own VPN CA issues it for its
  address (or the *Own identity* you enter). Give the other side that CA with **Download CA
  certificate**. To use your organisation's PKI instead, choose *Import* and paste the
  certificate, its intermediates and its private key (PEM, without a passphrase). The bundle
  is kept in the secret store.
- **Between two Gencore appliances,** paste each one's downloaded VPN CA into the other's
  *Peer's CA certificate*. No shared secret is needed.
- **Revocation lists (CRL, OCSP) are not checked yet.** To shut out a peer, replace or remove
  its CA certificate, or delete the connection.

Current IPsec site-to-site limits:

- one network per side in the page (for more, use "all" on both sides and add static routes
  through the tunnel).

**IPsec remote access (built-in VPN clients).** Laptops and phones can connect with the IKEv2
client built into Windows, macOS, iOS and Android, with a user name and password and no app to
install:

1. Under **IPsec remote access**, choose **Set up remote access** and fill in:
   - the **server name**: the DNS name or public IP address users will type. The appliance's
     certificate is issued for exactly this name;
   - the **client addresses**: a network not used anywhere else (10.97.0.0/24 is proposed);
   - the **DNS servers** given to clients;
   - the **networks through the tunnel**: empty sends all of the clients' traffic through the
     appliance, or list your networks for a split tunnel;
   - the **first user**.
2. A password is generated for the user and shown once. Give it to the user, then commit.
3. The clients' tunnel interface (ipsec1, …) joins the vpn zone. Add rules from vpn to the
   zones remote users may reach, and to the Internet for all-traffic clients (the page warns
   when that rule is missing).
4. **Download CA certificate** and install it on each device as a trusted root. The page's
   "Setting up a client" section gives the steps for each system. Windows needs one PowerShell
   command after the VPN is added, because by default it offers only weak Diffie-Hellman groups,
   which the appliance refuses. The command is given on the page.

To give remote users the appliance's own DNS resolver (local names, filtering), add the
clients' tunnel interface to the resolver's listen interfaces (Network › DNS). The card then
offers the tunnel address, the first address of the client network, as the clients' DNS server.

Users are added, disabled, given a new password, disconnected or deleted from the same card.
Connected users show their tunnel address, where they connect from, and since when. A disabled
user cannot connect. Disconnect closes the user's current session, and the client may connect
again.

Instead of keeping users on the VPN card, you can admit **network users** (Policy › Users, 7.3)
by group. Under **Network user groups**, tick the groups whose users may connect, or *All network
users*. They connect with their own user name and password. A network user who is disabled,
expires, leaves the group or gets a new password is disconnected within seconds.

The four built-in clients are tested against the appliance's settings with strongSwan as the
client. The native clients themselves are still to be confirmed on the test lab (unverified).

**OpenVPN server (OpenVPN Connect).** For users who already use OpenVPN, or where IKEv2 is
blocked, the appliance runs an OpenVPN 2.6 server. Users install OpenVPN Connect (Windows,
Android, macOS, iOS), import one profile, and sign in with their own user name and password.

1. Under **OpenVPN server**, choose **Set up OpenVPN** and fill in:
   - the **server name**: the DNS name or public IP address the clients connect to. The
     server certificate is issued for it by the appliance's VPN CA;
   - the **protocol and port**: UDP 1194 by default. Use TCP 443 only where UDP is blocked,
     because TCP inside TCP is slower;
   - the **client address pool**: a network not used anywhere else (10.8.0.0/24 is proposed);
   - the **DNS servers** and the **networks through the tunnel** (empty: all traffic), as for
     IPsec;
   - **who may connect**: network user groups (Policy › Users, 7.3; the users need the vpn
     service), and optionally a **RADIUS server** that checks everyone else (PAP).
2. The clients' interface (ovpn0) joins the vpn zone. Add rules from vpn to the zones users
   may reach. Commit.
3. **Download profile** and give the file to the users. It holds no password, but it does
   hold the key that lets a device talk to the server at all, so share it like an internal
   document. Downloading it is recorded in the audit trail. If it leaks, users still need a
   password.

The card lists the connected clients: user, VPN address, where they connect from, since when,
and traffic. **Disconnect** ends a session; the client may reconnect. A user who is disabled,
expires or leaves the admitted groups is disconnected within 10 seconds.

Every login is decided by the appliance's agent, not by OpenVPN: wrong passwords are limited to
5 a minute per address and 10 per user name, and logins, failures and disconnects are in the
audit trail. The clients' traffic enters the data plane on ovpn0, so the firewall policy, NAT,
application identification and flow records apply as for any other zone.

OpenVPN encrypts in software on one core: expect roughly 0.5 to 1 Gbit/s for all clients
together (unverified on our hardware). For more, use IPsec or WireGuard. OpenVPN Connect on
Windows and Android is still to be confirmed against a running appliance (unverified).

![VPN tunnels and IPsec connections](img/28-vpn.png)

### 6.5 High availability: two appliances as a pair

Two appliances can share virtual addresses so that one takes over when the other fails or loses
a link. One node is **active** and answers for the virtual addresses; the other is **standby**.
Clients use the virtual addresses as their gateway and DNS server.

**What you need:**

- two appliances with the same interfaces, cabled to the same networks;
- static addresses on the interfaces that carry virtual addresses (one address per node, plus
  the virtual address in the same subnet);
- a **sync link**: a data interface both nodes share, often a direct cable. Each node has its
  own address on it.

**Set it up** under System › High availability, on each node:

1. Turn on **This appliance is one node of an active/passive pair**.
2. **Role:** Primary on one node, Secondary on the other.
3. **Peer address:** the other node's address on the sync link.
4. **Pair key:** the same key on both nodes, at least 16 characters.
5. **Add group** for each network: the interface, a VR ID (the same on both nodes, unique on
   that network) and the virtual address with its prefix length, for example `10.0.1.1/24`.
   IPv6 needs its own group.
6. **Tracked interfaces** (optional): when one of them goes down, the node hands the group over,
   for example the WAN interface in the LAN group.
7. Save and commit on both nodes.

**What the pair does:**

- **Takeover:** the standby takes over about three advertisement intervals after the active
  node stops (about 3 s with the default 1 s).
- **Priorities:** the primary runs each group at its priority (default 200), the secondary 100
  lower. The primary takes the groups back when it returns, unless preemption is turned off.
- **DHCP** runs on both nodes with lease sync: the active node answers, and the standby takes
  over with the leases. Router advertisements come only from the active node.
- **Outbound NAT** on an interface with a group uses the virtual address, so replies reach
  whichever node is active.
- **VPN tunnels** should use a virtual address as their local address; the settings warn when
  they do not.
- **Configuration sync:** the primary pushes the shared settings to the secondary after every
  commit, together with the secrets they use. Shared are policy, VPN, security, identity,
  reports, DNS, DHCP, routing, shaping and the groups. The secondary keeps its own system
  settings, interfaces and Central link. Make shared changes on the primary: changes on the
  secondary are overwritten.

**The pair state** at the top of the page shows Active, Standby or Split. Split means this
node holds only some groups, because a tracked interface is down on each node. The page also
shows each group's state and priority, and whether the configuration is in sync. Each change
of state is an event (`ha.state`) for notifications.

**Limits:**

- **Connection sync** carries running connections over, with firewall engine v2 (the
  default). The active node sends its TCP and UDP connections to the standby over the sync
  link: new ones each second, and all of them once every 30 s, a slice each second. Their NAT
  sessions go with them, so a masqueraded or port-forwarded connection keeps its outside
  address and port, the same way: new ones each second, all of them once every 30 s. The page
  shows both counts under **Connection sync** and **NAT session sync**.
- **Sync link size:** about 62 bytes per connection every 30 s, plus the new connections. For
  example, 1 million connections need about 17 Mbit/s (ADR-0180; computed from the measured
  message size, not yet measured on a pair). A dedicated 1 Gbit/s link is enough for the
  largest tables. Not carried over: ICMP,
  CGNAT (its port blocks are fixed per subscriber, but its connections start again) and
  connections opened in the last second before the takeover, which may lose a few packets
  until TCP resends them. With engine v1, open connections reconnect after a takeover.
- On **VMware**, the port groups need **MAC address changes** and **Forged transmits** set to
  Accept (unverified). Where multicast is filtered, enter the other node's address under
  **Unicast peers**.

## 7. Firewall policy

**Policy** holds the zones, objects and rules. Rules are checked **top to bottom; the first
matching rule wins**. Traffic that matches no rule gets the **default action**, deny (see
**Policy › Defaults**).

### 7.1 Zones

A zone is a group of interfaces with the same trust level: **lan**, **wan**, **dmz**. Rules
are written between zones ("from lan to wan").

![Zones](img/07-zones.png)

**Protect the Internet zone.** Edit the zone facing the Internet (usually **wan**) and set
*Protection*:

- *Anti-spoofing: strict*. Drops packets whose source address belongs to one of your inside
  networks, or is not routed back through the WAN. Use *loose* only with several Internet
  links. It is not applied to an interface that gets its address by DHCP.
- *Drop reserved sources*: loopback, documentation, multicast and other addresses no real
  sender uses.
- *Drop private sources*: only if your provider does not itself use private addresses
  (10.x, 172.16–31.x, 192.168.x, 100.64.x) between you and the Internet.

These drops happen before any rule; the Rules page counts them under *Zone protection*.

**Control-plane protection** (Policy › Defaults) limits the traffic the data ports hand to the
appliance's own services (DNS resolver, DHCP server, VPN key exchange) to 10,000 packets per
second, so a flood cannot overload them. Traffic passing through the firewall is not affected.
Raise the limit only if a very large LAN uses the appliance's DNS resolver.

**Flood protection** (Edit a zone › *Flood protection*) limits the new connections arriving on a
zone, so a SYN flood or a scan from the Internet cannot fill the connection table:

- **TCP SYN**, **UDP** and **ICMP** each have three rates per second. *Alarm* only raises the
  zone's flood alarm. Above *activate*, new connections are dropped at random, more the nearer
  the rate gets to *maximum*; above *maximum*, all are. Connections already open are not
  affected.
- **Sessions per source address** caps the concurrent connections one address of the zone may
  hold, for example 200 on a guest zone so that one infected device cannot exhaust the table.
  Empty means no limit.
- **Policy › Defaults › Flood protection** shows each zone's rate now, its maximum, the drops and
  any alarm.

These limits are applied by the session firewall v2 (7.7). With engine v1 it runs in shadow
mode for them by itself; nothing else changes.

### 7.2 Objects

**Policy › Objects** gives names to things rules refer to:

- **Addresses**: a host, a network, a range, a **host name** (for example
  `backup.vendor.com`), or a group of them (`file-servers`, `management-pcs`). Host names are
  resolved by the appliance every minute; a rule follows the addresses the name returns,
  including those seen in the last 15 minutes. Services behind large CDNs rotate many
  addresses, so for them a host-name rule is approximate.
- **Countries**: one or more country codes (for example `CN`, `KP`), to block or allow traffic
  by country. They use the free DB-IP country data, which the installer downloads and a timer refreshes
  monthly (`sudo gencore-agent geoip-update` does it by hand); without it, rules with countries
  are refused. A country is many address ranges (in the data of December 2026 the United
  States has about 270,000, Pakistan about 1,800), and the rule needs an entry for each range,
  destination and service. Keep rules with large countries few, and their destinations and
  services narrow. Connections already open
  when the rule is committed continue until they go idle. Rules apply to traffic through the
  firewall, not to the appliance's own services (VPN).
- **Devices**: one or more MAC addresses (type *Device (MAC address)*), for rules and queues
  that follow a device rather than an address: a phone or tablet that gets a different address
  from DHCP keeps its rules. **Clients** shows each device's MAC address. The appliance finds
  the device's current addresses (IPv4 and IPv6) from its neighbor table and the DHCP leases,
  checked every 2 seconds, so a rule follows a device within seconds of its first packet at a
  new address. A device the appliance has not seen yet is matched once it appears, and an
  address it gave up stays with it for 2 minutes unless another device takes it. Three limits:
  - only devices on networks attached to the appliance are seen; a device behind another router
    shows that router's MAC address;
  - a device chooses its own MAC address (phones randomise it per Wi-Fi network unless that is
    turned off for yours), so a device object identifies a device but does not prove who it is:
    use it to limit or block devices, and rules for users (7.3) for access that must be earned;
  - connections already open when the device moves continue until they go idle, as with any
    rule change.
- **Threat feeds**: lists of malicious addresses that the appliance downloads and keeps
  current, such as botnet command-and-control servers. Feeds are set up in two steps:
  1. On the **Threat feeds** tab, add the feed. *Add threat feed* offers abuse.ch's botnet C2
     list (Feodo Tracker, free to use). Any `https://` list with one address or network per
     line also works, as does a Tor exit list in TorDNSEL format. The appliance fetches it
     hourly, or at the interval you set. A feed without a URL gets its list from Gencore's
     signed updates (Central or the update server): name it `tor-exits` for the addresses of
     Tor exit relays, from the Tor Project's exit lists (CC0), refreshed hourly.
  2. Create an address object of type *Threat feed* that names the feed, and use it in a deny
     rule. A rule from **any** to the object stops infected machines reaching their
     controllers; a rule from the object to **any** keeps the listed addresses out.

  A feed of type *Domains* lists malicious sites by name instead: one domain per line, a hosts
  file (`0.0.0.0 example.com`) or Adblock rules (`||example.com^`). Name it in an
  application group as the web category `feed-<name>` (the dialog offers it), and use the group
  in a deny rule. Like a web category, it blocks the listed sites and their subdomains by TLS
  name and HTTP host, and by DNS for clients of the appliance's resolver. Without a URL, a
  domain feed's list comes with Gencore's signed updates (Central or the update server).

  How the appliance handles feeds:
  - It applies each change to the list without a commit.
  - If a download fails, the feed keeps its last good list, and the tab shows the error.
  - The appliance's own addresses and the networks under **Block exceptions** are never
    blocked by a feed.
  - Each listed network takes a firewall entry, like country objects. Lists of more than
    200 000 networks are refused.
  - A feed without an address takes its list from Gencore's signed updates (Central or the
    update server, 10.5), for appliances without Internet access.
- **Services**: protocol and ports (`https` = TCP 443, `rdp` = TCP 3389).
- **Applications**: groups of applications recognised in the traffic, by name (YouTube, NetFlix,
  TLS.Github) or by category (Streaming, SocialNetwork), and of **web categories**: kinds of
  sites, such as gambling, adult or social networks.
- **Custom applications**: your own applications, for services the appliance does not recognise
  by itself (an in-house system, a regional service). On the **Custom applications** tab,
  **Add custom application** with a name (a letter, then letters, digits, `_` or `-`) and what
  identifies its traffic:
  - **host names**, matched against the name a TLS or QUIC connection asks for, the HTTP host
    and DNS names; `example.com` also matches `www.example.com`;
  - **server networks**, such as `203.0.113.0/24`;
  - **server ports**, such as `tcp:8443` or `udp:5000-5010` (at most 5 per protocol).

  A custom application blocks nothing by itself: name it in an application group, like any
  application, and use the group in a rule. The name must not be one the appliance already
  recognises; the commit then fails and says so. A change takes effect at the commit without
  interrupting traffic; connections that were still being recognised at that moment keep the
  best guess so far. Templates in Gencore Central carry custom applications to every appliance
  of a group.
- **Web categories**: block or allow sites by category (59 categories: gambling, adult, social
  networks, VPN services, malware and others). To block gambling sites:
  1. On the **Applications** tab, add an application group (for example `betting`) and tick
     **gambling** under *Web categories*.
  2. Add a deny rule from your LAN zone to the Internet zone with that group under
     *Applications*, above the rule that allows LAN traffic out. Commit.

  How web categories work:
  - The lists are the Université Toulouse Capitole blacklists (UT1, CC BY-SA 4.0), used by
    many firewalls. The appliance downloads the categories your groups name, once a day, and
    keeps the last good list when a download fails. The **Web categories** tab shows each list,
    its number of domains and its state.
  - A site is recognised by the name the browser connects to: the TLS or QUIC server name, or
    the HTTP host. A listed domain covers its subdomains. Connections to a plain IP address have
    no category.
  - A blocked HTTPS site fails as a dropped connection, not a block page.
  - The first packets of each connection pass while the appliance reads the name, as for
    applications.
  - Browsers that hide the server name (Encrypted Client Hello) and use their own DNS
    provider are not recognised. To narrow this, block the **doh** category (DNS-over-HTTPS
    providers).
  - The lists are good, but not a commercial vendor's: check that the sites you care about are
    categorised as you expect.
  - After the first commit that names a category, the rule matches nothing until its list is
    downloaded, usually within a minute. Commit shows a warning meanwhile.
  - **Clients that use the appliance's DNS resolver** (Network › DNS) also get "site not found"
    for a blocked category at once, before any connection. The resolver applies only what
    holds for a client whatever else it does: a deny rule with web categories and no users,
    schedule, services or destination addresses, for the networks of its source zones (and its
    source addresses). A category that an earlier allow rule may let through for the same
    clients is left to the data plane, so the resolver never blocks more than your rules. The
    **DNS** column of the **Web categories** tab says which categories the resolver blocks.
    Together they may hold at most 2 million domains; larger categories, such as **adult**, are
    blocked by the data plane only.
  - For an appliance without Internet access, `security.url_categories.source` can name a
    mirror of the UT1 download directory on your network (HTTPS), or be
    `update-repository`: the lists then come signed from Gencore Central or the update server
    (*System › Updates*), with the threat feeds. Only the categories your objects name are
    downloaded. Until a list arrives, the **Web categories** tab shows it as not distributed
    yet; ask your update server's operator to publish it
    (`gencore-release urlcat --category <name>`).
  - **Categories for reports**, at the bottom of the **Web categories** tab, adds categories
    only to see them in web activity and reports (9.4), without any rule naming them. They
    block nothing, in the data plane or the resolver. **Add a common set** adds about twenty
    everyday kinds (social networks, streaming, shopping, games, webmail, news and so on).
    **adult** and **porn** are left out of the set because their lists hold millions of domains,
    but you can add them one by one. Each is a list downloaded daily. Rule and report categories
    together are at most 64.
- **Bandwidth**: download and upload limits that allow rules use (7.3, *Limiting bandwidth*).

An object that a rule uses cannot be deleted.

![Address and service objects](img/08-objects.png)

![Application groups](img/09-applications.png)

### 7.3 Rules

**Policy › Firewall rules** lists the rules in order, with the **hits** each one had since the
data plane started. **Add rule** creates one; **Edit**, **Duplicate**, **Delete** and the
*On* checkbox manage them.

- **Order:** drag a rule to its new place, or use the arrows. Dragging works on the full list,
  not on search results.
- **Several rules at once:** tick them in the first column (or the header for all shown), then
  **Enable**, **Disable**, **Add tag** or **Delete**.

![Firewall rules](img/05-rules.png)

A rule has:

| Field | Meaning |
| --- | --- |
| From zone / To zone | where the traffic comes from and goes to |
| Source / Destination | address objects; empty means any |
| Services | service objects; empty means any |
| Applications | application groups; the rule then applies only to those applications |
| Action | allow, deny or reject |
| IPS profile | inspect the traffic this rule allows (section 8) |
| Schedule | when the rule applies; empty means always |
| Users or groups | the rule applies only to traffic from where these users are logged in (below); empty means everyone |
| Logging | on a deny or reject rule: record the connections it denies (below) |
| Bandwidth | on an allow rule: a bandwidth profile that limits its connections (below) |
| DSCP marking | on an allow rule: the DSCP value (0–63) its packets carry, both directions |

![Editing a rule](img/06-rule-edit.png)

**Rules that apply at certain times.** Create a schedule under **Policy › Objects ›
Schedules**: weekly (days, and from–until in the appliance's time zone; an *until* earlier than
*from* runs past midnight) or once (a date range). Then select it as the rule's **Schedule**.
Outside its window the rule does not apply. The change takes effect within 30 seconds of the
window opening or closing; connections already open when a window closes continue until they
end.

**Rules for users and groups.** The appliance learns who is at which address from RADIUS
accounting, which Wi-Fi controllers, VPN gateways and 802.1X switches can send. Under **Policy ›
Users**, **Add RADIUS client** with the controller's address and the shared secret, commit, then
point the controller's RADIUS accounting at the appliance's LAN address, UDP port 1813, with
the same secret. Logged-in users appear on that page with their groups (the Class or Filter-Id
attribute your controller sends). Then give a rule **Users or groups**, for example *staff*. A
login ends at the controller's Stop message, or 12 hours after its last update.

**Network users.** **Policy › Users › Network users** is the appliance's own list of people who
connect by VPN, PPPoE or the captive portal (7.5), with one password for every method. They cannot
sign in to this management interface. For each user you set:

- a **password**, typed or generated. It is kept in the appliance's secret store, never in the
  configuration or in backups without secrets;
- **groups**, defined under **User groups**;
- the **services** they may use (none ticked: all);
- an optional **expiry**: after it the user cannot connect and is disconnected, with no commit
  needed;
- **Disable**, which disconnects the user at once;
- with the PPPoE server (6.1), their **PPPoE profile** and an optional **static PPPoE address**.

While users are connected, they appear under *Logged in now* with their groups, so a rule's
**Users or groups** applies to them like to users reported by RADIUS. The IPsec remote access
admits network users by group (6.4), and so does the PPPoE server (6.1).

**Groups from Active Directory or LDAP.** **Policy › Users › Directory** connects the appliance
to your directory, so rules can name the groups you already have:

1. Tick **Use a directory**, and give:
   - the **servers**, as `ldaps://dc1.corp.example`, one per line (tried in order). For
     `ldap://` servers, tick **StartTLS**. Plain LDAP is refused, because it would send the
     password in clear;
   - the **certificate authority** that issued the servers' certificates, if it is your own
     (an Active Directory Certificate Services CA, for example);
   - a **service account** and its password. A read-only account is enough: the appliance only
     searches;
   - the **base DN** (for example `DC=corp,DC=example`);
   - for OpenLDAP, the **login name attribute** `uid` (Active Directory's `sAMAccountName` is the
     default). `CORP\alice` and `alice@corp.example` find the same user.
2. Type a user name under **Test with user** and choose **Look up**: the page shows the user's DN
   and groups, or the server's error, before you commit.
3. Commit.

Then every logged-in user (from RADIUS accounting, the VPNs, the PPPoE server or the portal)
gets their directory groups besides the ones the source reports. The appliance's own network
users keep their own groups. Groups are known by their name (the CN): a rule's **Users or
groups** of *Finance* matches members of `CN=Finance,OU=Groups,…`.

- A user's groups are looked up a moment after they log in, then again every 15 minutes while
  they are logged in (**Look groups up again after**). A change in the directory reaches the
  rules within that time.
- **Nested groups** (Active Directory) also gives the groups a user's groups belong to.
- If the directory cannot be reached, logins keep the groups they had, and the card says since
  when the lookups fail.

The captive portal (7.5) and the OpenVPN server (6.4) also accept directory users with their
directory password. Name a directory group under the service's **groups**: `*` admits the
appliance's own network users only, so adding a directory never lets a whole domain log in.

**Blocking an application.** Create an application group (for example *streaming* with NetFlix
and YouTube), then a rule *from lan to wan*, *Applications: streaming*, *deny*, and move it
**above** the general "LAN to Internet" rule. The first packets of a connection pass while the
application is being recognised; the connection is then cut. The rule's hits column shows
"*n* flows blocked by app".

**Seeing what the firewall denied.** Set **Logging** on a deny rule (any mode other than *No
logging*). The connections it denies then appear in **Clients › Sessions** with verdict *deny*
and the rule's name (filter *Verdict: deny*). To see what the default action blocks, set
**Logging** under **Policy › Defaults**. It is off by default because scans from the Internet
make it noisy.

- One attempt is one record: a client that retries (a TCP client resends its first packet
  several times) within 10 seconds is recorded once.
- At most 1000 denied attempts per second are recorded for the appliance. Above that, during a
  flood or a scan, attempts are counted but not recorded, and the firewall keeps blocking
  them at full speed.
- **Policy › Defaults** shows how many attempts were recorded and how many the limit held back.
- Allowed connections are always in the connection log. Logging on an allow rule changes
  nothing yet.

**Limiting bandwidth.** Under **Policy › Objects › Bandwidth**, **Add bandwidth profile** with a
download limit, an upload limit (Mbit/s; leave one empty for no limit) and what it **applies
to**:

- *All connections of the rule together*: one budget the rule's connections share, for example
  50 Mbit/s for the guest network in total.
- *Each user*: every user logged in through RADIUS (*Rules for users and groups* above) gets
  the full limit, whatever the number of devices; an address without a login counts as its own
  user.
- *Each client*: every client that opens connections gets the full limit. An IPv6 device on
  one of the appliance's networks is one client, by its MAC address, whatever addresses it
  uses; any other client is one per address.

Then select the profile as the rule's **Bandwidth**. Upload is the direction from the side that
opened the connection; for a rule from *lan* to *wan* that is what the LAN clients send. To
limit an application, give a rule with that application group the profile, above the general
rule, as for blocking. The tab shows, per profile, the packets the limits dropped in each
direction and how many per-user or per-client budgets are in use.

- Packets above the limit are dropped. TCP adapts to that, so a single download settles
  somewhat below the limit (85–99% in our tests); the limit itself is not exceeded.
- Limits and DSCP marking need application recognition (DPI), which is on by default, and
  apply to IPv4 and IPv6 connections. A *per user* limit knows users by their IPv4 logins: a
  user's IPv6 connections are limited per address, and the commit warns about such a rule.
- **DSCP marking** sets the rule's packets to that DSCP value in both directions, for
  equipment downstream that prioritises by it (46 is the usual value for voice). On shaped
  interfaces the appliance also queues by it (next paragraph).

**Queues: a limit for every client.** For "every client gets 10 Mbit/s", or "this PC gets 2",
use **Policy › Queues** rather than rules. A queue limits clients whatever rule lets their
traffic through. **Add queue** with:

- **Covers**: either *Every client of zones*, such as **lan**, which covers the zones'
  subnets and the networks routed behind them; or *Addresses and users*, which covers address
  objects (single addresses, networks, ranges, or groups of them) and users or groups logged
  in through RADIUS (*Rules for users and groups* above).
- **Download** and **Upload** limits in Mbit/s. Download is what the client receives.
- **Applies to**: *Each client* (the usual choice), *Each user* (all of a user's devices
  together) or *Shared by everything it covers* (one budget, such as a department's share).
  A device on one of the appliance's own networks is one client over IPv4 and IPv6: the
  appliance knows it by its MAC address, so its temporary IPv6 addresses do not each get a
  limit. A client behind a router on the LAN is known by its address, one limit per address.

A connection gets the **most specific** queue that covers the client that opened it:

1. a logged-in user's queue;
2. otherwise, a device's queue (an address object of type *Device*, 7.2);
3. otherwise, the queue for the narrowest network or address.

So a queue for one PC overrides the queue for its LAN, whatever the order of the list. Two
queues that name exactly the same network are refused when you commit, because neither would
be more specific. Two queues for the same device or user never fail a commit: the first in the list
wins.

The table shows each queue's clients now, with their total speed and the packets dropped;
**Clients** lists them. A client's page (9.4) shows its queue.

- A rule's bandwidth profile still applies on top of the queue: the lower of the two holds.
  Use rules for applications ("video at 5 Mbit/s") and queues for clients.
- Like profiles, queues drop what exceeds the limit (TCP settles at 90–99% of it) and need
  DPI. They limit IPv4 and IPv6 clients. A device's queue holds whatever addresses the device
  uses, IPv6 ones included, together with its IPv4 address. A queue on the Internet zone would
  cover every Internet host that connects in; the commit warns about that.

**Priority on a full Internet link.** When the line is full, packets wait in a queue. Without
shaping that queue is in the modem or at the ISP, where voice waits behind downloads. **Network ›
Interfaces › Shaping** moves the queue into the appliance, where it is ordered:

1. **Shape an interface**, usually the WAN (or the PPPoE interface), with **Upload** and
   **Download** at 85–95% of what the line really delivers. Measure the line with nothing else
   running; the advertised rate is often higher than what it delivers. If the rate is set
   above the line's, the queue stays in the modem and priorities have no effect.
2. **Link overhead** is what the line adds to each packet: 38 bytes on Ethernet (the default),
   46 on PPPoE (the default for a PPPoE interface). DSL and cable lines add more; when small
   packets (voice) still suffer, raise it.
3. Traffic falls in four classes, by its DSCP value or by the rule's **Priority**:

   | Class | DSCP | Share |
   | --- | --- | --- |
   | Voice | 46 (EF), 44, 40, 32, 48, 56 | first, up to 25% |
   | Video | 34–38 (AF4x), 26–30 (AF3x), 24, 18–22 (AF2x), 16 | next, up to 50% |
   | Best effort | 0 and everything else | the rest |
   | Bulk | 8 (CS1), 1 (LE) | 6.25%, then what others leave |

   - A class gets its share first, in the order of the table. Beyond its share it competes
     with the others for the rest.
   - Inside each class, every connection gets an equal part, so one large download cannot
     crowd out the other connections.
   - Packets that wait too long (more than 5 ms for 100 ms) are dropped, so TCP slows down
     before the queue grows. Packets of connections that support ECN (Explicit Congestion
     Notification, RFC 3168; most current operating systems accept it, and many ask for it) are
     marked instead of dropped. The sender slows down just the same, but nothing is lost.
4. A rule's **Priority** puts its connections in a class without changing their DSCP, for
   example *Voice* for the rule that allows the SIP and RTP ports of the phone system, or
   *Bulk* for the backup server's rule. Like limits, it needs DPI; it applies to IPv4 and
   IPv6 connections.

The card shows per class the packets sent, dropped and ECN-marked, and the longest time a
packet waited.
On a full link, voice should wait a few milliseconds; if best effort waits more than about
100 ms, the rate is set above the line's.

### 7.4 NAT

**Policy › NAT** has the translation rules:

- **Source NAT (masquerade)**: LAN clients go out behind the WAN address. The installer creates
  this rule.
- **Destination NAT (port forward)**: publish an internal server, for example WAN TCP 443 to
  192.168.10.20:443. You also need a firewall rule *from wan to lan* allowing that traffic.
- **Reaching a port forward from inside (hairpin NAT).** A LAN client can reach a forwarded
  server by the public address, for example when the server's public name resolves to the WAN
  address everywhere.
  - The firewall decides such a connection like the connection it becomes. A client in *lan*
    reaching 192.168.10.20:443 needs a rule *from lan to* the server's zone that allows it,
    not only the *wan* rule.
  - The server sees the WAN address as the source, not the client's address.
  - Application recognition, IPS inspection and bandwidth limits treat the two directions of
    such a connection separately, so they are partial for it. Internal DNS that gives inside
    clients the internal address avoids the detour and keeps them complete.
  - IPv4 TCP and UDP only.
- **Static 1:1**: give one inside host a public address of its own, for every port and
  protocol, both ways. Its own connections leave with that address. Either name the host as
  the source and the public address under *Public address* (the destination zone is the public
  side), or name the public address as the destination and the host as the internal address
  (the source zone is the public side).
  - Use an address no interface has, for example an extra address the ISP gave you in the WAN
    subnet or a block it routes to you. The appliance answers ARP for it by itself.
  - As for port forwards, the firewall rules decide on the inside host: allow *from wan to* its
    zone what may reach it.
  - Inside clients cannot reach a 1:1 host by its public address. Use internal DNS.
- **Extra public addresses for port forwards and pools.** A port forward may use a public
  address no interface has, as 1:1 does, and a source NAT pool may hold such addresses.
- **Several source NAT rules**, for example one per Internet link: each rule translates the
  traffic leaving its *to* zone's interfaces, one rule per interface. With more than one rule:
  - each rule's addresses must be addresses of its own interfaces (masquerade, or a pool or
    address the interface has);
  - masquerade then needs a static address, unless the interface is a multi-WAN link (6.2).

  A connection leaves with the address of the link it takes. Different addresses for different
  LAN subnets on the same link are not possible.
- **NAT session limit** (Policy › Defaults): the most translated connections per data-plane
  thread. Empty means the table size, 262,144. When the table is full, new connections that need
  NAT are dropped and existing ones go on.
- **NAT64 with DNS64**: lets the IPv6-only clients of a zone reach IPv4 servers.
  1. **Add NAT rule** of type *NAT64*: the *from* zone holds the IPv6 clients, the *to* zone
     the IPv4 side. Keep the well-known prefix 64:ff9b::/96 or choose your own, and give an
     IPv4 pool of addresses of its own (source NAT on the same interface leaves them alone).
  2. Turn on **DNS64 for NAT64 clients** under Network › DNS resolver. It answers IPv6 clients
     with addresses in the NAT64 prefix for names that have only IPv4 addresses.
  3. A firewall rule *from* the client zone *to* the IPv4 zone decides which connections are
     allowed, as for any IPv6 connection.

  The outside interface keeps its source NAT, VPN and management traffic. Dual-stack clients
  that use DNS64 may also reach IPv4-only sites through NAT64. NAT64 needs firewall engine v1
  for now (7.7).

![NAT rules](img/10-nat.png)

#### Carrier-grade NAT (CGNAT)

For an ISP or campus that puts many subscribers behind few public addresses, a **CGNAT** rule
gives each subscriber one public address and a fixed block of ports on it (deterministic NAT,
RFC 7422, ADR-0140).

**What it needs:**

- an address object of type *prefix* holding one IPv4 prefix for the subscribers, usually from
  the shared address space 100.64.0.0/10 (RFC 6598);
- one for the outside pool;
- the subscriber zone as *From zone*;
- the outside zone as *To zone*. The outside zone must have exactly one interface, and the
  ISP must route the pool to the appliance on it.

**Block size.** The block follows from the two prefixes:

- 2^(pool bits − subscriber bits) subscribers share one pool address;
- each subscriber gets 64,512 ports divided by that number, from port 1024.

The dialog shows the result. *Ports per subscriber* is an optional check: the commit fails if
the prefixes give a different block, and names the pool size that would give the one you
entered.

**Sessions per subscriber.** At most 1000 concurrent sessions, the data plane's own limit.

- A lower value (`session_limit` on the rule) is held by the NAT itself, per subscriber of the
  rule's mapping (ADR-0144). It counts the translations that hold the subscriber's ports,
  including connections that never got a reply, until they expire.
- A subscriber at the limit gets "host unreachable" for new connections. When NAT logging is
  on, the NAT log records a "quota exceeded" event with the limit.
- Lowering the limit does not end connections a subscriber already holds above it: they
  expire as usual.

**No connection log is needed.** The mapping itself tells who used an address and port.

- **Policy › NAT › CGNAT lookup** answers *address:port → subscriber* and *subscriber →
  address and ports* (API `GET /api/v1/nat/cgnat`; `?blocks=true` exports the whole table).
- Every lookup is audited.
- Every change of a mapping writes an audit entry, `nat.cgnat_mapping_added` or
  `nat.cgnat_mapping_removed`, with all its parameters (10.4). It is forwarded to syslog when
  forwarding is on.
- **Clients › NAT log** answers for a past time too. Search for the public address and port
  with the time: the *CGNAT subscriber* card names the subscriber, worked out from the mappings
  in force then. The mapping changes in the audit log are undone back to that time. It works
  without the connection history (ClickHouse).
- Keep the audit log for as long as you must answer such requests. When it no longer reaches
  back to the searched time, the card warns that the history may be incomplete.

**Constraints:**

- A CGNAT interface cannot also carry source NAT, port forwards or 1:1 NAT. Subscribers cannot
  reach port forwards by their public address (hairpinning).
- Traffic from other sources, traffic to the appliance itself, and traffic leaving by other
  interfaces passes untranslated. Another source NAT rule on those other interfaces still
  applies.
- IPv4 only.

**Sizing:**

| Subscribers | Example prefixes | Pool addresses | Ports each | Data-plane memory |
| --- | --- | --- | --- | --- |
| 1,024 | 100.64.0.0/22 onto a /26 | 64 | 4,032 | about 24 MB |
| 4,096 | 100.64.0.0/20 onto a /25 | 128 | 2,016 | about 94 MB |
| 10,000 | 100.64.0.0/18 onto a /22 | 1,024 | 4,032 | about 375 MB |
| 16,384 (most) | 100.64.0.0/18 onto a /24 | 256 | 1,008 | about 375 MB |

Above 4,096 subscribers, the commit warns about memory. The data plane's 2 GB heap also holds
the NAT, firewall and DPI tables.

### 7.5 Network access control and the captive portal

With network access control, a device in a chosen zone (guest Wi-Fi, a staff LAN) gets no
network access until an administrator approves it or its user signs in at the appliance's
sign-in page. Until then it can still get an address, use the appliance's DNS resolver and
open the sign-in page; nothing else.

**Turning it on.** In **Policy › Users › Network access control**, choose **Turn on**, then set:

- **Controlled zones**: usually the guest or Wi-Fi zone. The DNS resolver (6.3) must listen on
  those interfaces. Phones and laptops then open the sign-in page by themselves when they join;
  without it, users browse to the appliance's address (for example `http://10.0.2.1`).
- **How devices get in**:
  - *Approval by an administrator*: the page tells the user to wait, and shows the device's
    MAC address to read to you. The page refreshes itself and lets them in once you approve.
  - *Sign-in at the portal*: users sign in with a user name and password.
  - *Approval or sign-in* (the default): either.
- **Never restricted**: address objects (7.2) for devices that cannot sign in, such as
  printers, cameras and servers. A MAC object follows the device to new addresses.
- For sign-in:
  - **Page title** and **Message**;
  - **Terms of use**: when set, the user must accept them;
  - **Sign-in lasts**: 8 hours by default.
- **Who may sign in**:
  - **Network user groups**: the network users (7.3) of those groups, whose services include
    the portal;
  - a **RADIUS server**, such as the company's NPS or FreeRADIUS. The appliance asks it with
    PAP over the management network.

  The RADIUS server must send a Message-Authenticator in its answers. FreeRADIUS 3.2.5 and
  later, and current Windows NPS, do (unverified for NPS).

Commit. Devices already connected lose their access at once unless they are approved or
exempt, so approve the important ones first (see below), or exempt them.

**Approving devices.** **Clients › Network access** lists every device seen in the controlled
zones, with its addresses and status:

- *Waiting*: it is restricted. **Approve** it with a name, until revoked or for a day, a week
  or 30 days;
- *Approved*;
- *Signed in*: with the user and when the sign-in ends;
- *Exempt*.

An approval or sign-in takes effect within a second or two, without a commit. **Revoke** takes
the access away; **Sign out** ends a sign-in. Either also ends the device's open connections
within about a second, as does an expiry. Its connections with the appliance itself continue.
This needs DPI, which is on unless you turned it off. Approvals are not part of the configuration, so a
configuration restored from a backup or pushed from Central keeps them.

**Users and reports.** A signed-in user becomes the device's user, as with RADIUS accounting:

- rules with **Users or groups** apply to them;
- flows, the client pages and the reports show their name.

Disabling or deleting a network user ends their sign-in within 30 seconds. Sign-ins,
failures and sign-outs are in the audit log (10.4), with the user and the device's address.
After 5 failed attempts in a minute from one device, or 10 for one user name, sign-in is paused
for a minute.

**Security notes.** The sign-in page is plain HTTP, as on most guest networks: the appliance
has no certificate that phones would trust for it.

- For staff, prefer WPA2/3-Enterprise on the Wi-Fi, or the VPN.
- Approval works by MAC address. A device that copies an approved device's MAC address and
  address on the same network gets in too, as with every MAC-based access control. Address
  conflict alerts (8.5) report such copies.

### 7.6 TLS inspection: decrypting HTTPS

Without TLS inspection, the appliance knows an HTTPS connection by the site's name (from the
TLS handshake and from DNS). That is enough for application and web-category rules (7.2,
7.3). With TLS inspection, the appliance decrypts the HTTPS of the clients you list. It then
knows and logs each page's full address, and the decrypted requests can be checked. It is off
by default.

**How it works.** The appliance answers the client with a certificate it makes for the site,
signed by its own inspection certificate authority (CA). It connects to the real site itself
and checks that site's certificate as a browser would. A site whose certificate is not valid
gets a block page, and the client never reaches it. The client must therefore trust the
inspection CA. Otherwise every decrypted site shows a certificate error.

**Before you turn it on:**

1. **Tell the users.** Decrypting HTTPS shows what people read and type on websites. In many
   countries the law requires notice or consent. The appliance does not let you turn it on
   until you confirm that users are informed.
2. **Install the CA on the clients.** In **Policy › TLS inspection**, under **Inspection
   certificate authority**, choose **Download certificate**. Install it as a trusted root:
   - Windows: by Group Policy, under *Trusted Root Certification Authorities*;
   - macOS and iOS: with a configuration profile;
   - Android: as a user CA (many Android apps do not trust user CAs: exclude such devices);
   - Firefox: in its own certificate settings, unless it is set to use the system's.

   Compare the SHA-256 fingerprint shown on the page with the one on the client.

   If your company has its own PKI, choose **Import enterprise CA** instead. Give a sub-CA
   that may sign certificates, with its private key (PEM, not encrypted). Put the
   certificates above the sub-CA after it. Clients that already trust your root then need
   nothing new.

**Turning it on.** In **Policy › TLS inspection**, choose **Set up**, then set:

- **Inspected clients**: the addresses or networks whose HTTPS is decrypted;
- **Never inspected clients**: addresses inside those that are left alone, such as servers,
  printers and devices that only accept their vendor's certificates;
- **Categories never decrypted**: web categories (7.2). Empty means *bank* and *financial*.
  The category lists have no health or government category: list such sites as domains;
- **Domains never decrypted**, with their subdomains: for example `nhs.uk`. Sites that ask the
  browser for a client certificate (some banks, some government services) cannot be decrypted
  and must be listed here;
- **While the proxy is down**: the inspected clients' HTTPS passes uninspected (the default),
  or is dropped;
- **QUIC (HTTP/3)**: blocked by default for inspected clients, so that browsers use HTTPS over
  TCP, which can be inspected. If you allow it, those connections are not inspected;
- **Log full URLs**: by default only the site's address (`https://site.example/`) is logged.
  Full URLs can contain personal data, such as search terms and session tokens.

Commit. Connections that are already open stay as they are; new ones are inspected.

**What is never decrypted:**

- connections without a site name;
- connections to a listed domain or category;
- clients outside the inspected list.

An app that refuses the appliance's certificate (certificate pinning) is let through
undecrypted for an hour, so it keeps working.

**Changing the CA.** **Make a new CA** replaces it at once: every inspected client must install
the new certificate. Until then, decrypted sites show certificate errors on that client. The CA
made by the appliance lasts five years. Its private key never leaves the appliance; it is not
part of the configuration or of Central's copy of it.

**Logs.** Each connection and each decrypted request is recorded: the client, the site, what
was done and why, and for requests the method, address, status and size. They are kept as
long as the web data set (9.7).

**The IDS/IPS sees inside.** When an allow rule with an IPS profile (8.1) has the inspected
clients' zone as its source, each decrypted request and its response also go to Suricata.
Its HTTP rules and file hashes then work on HTTPS as on plain HTTP. The copy is inspected
just after the exchange, not before it:

- an alert is recorded with the connection's real addresses and port 443, with the action
  *allowed*, and tagged `gencore_source: tls-inspection` in its details;
- blocking on alerts (8.3) applies as usual: it ends the connection, and blocks the address
  when the profile says so;
- a *drop* rule ends the connection, whatever the profile's blocking settings. The request
  that matched has already been answered; what follows on that connection is not;
- each body is passed up to its first 256 KiB, more than Suricata inspects (100 KiB);
- the Web log (above) keeps the requests; Suricata's own HTTP records of them are not stored.
  When full URLs are not logged, the alerts and file records of decrypted traffic keep only
  the site's name too.

**Limits:**

- Encrypted Client Hello (ECH) hides the site's name: such connections are not decrypted.
- IPv4 and IPv6 clients are both inspected. The appliance uses the IPv6 network
  `fd67:6374:6c73::/126` internally for this; do not number your own network from it.
- Decrypted connections are not carried over to the standby node of an HA pair. After a
  failover the browser reconnects.
- With the memif IPS transport (`dataplane.ips.transport: memif` in the agent's
  configuration), the decrypted traffic does not go to the IDS/IPS. The default transport
  passes it.
- Throughput depends on the appliance's CPU. On a 2-vCPU virtual machine in the lab (not
  a hardware figure), with the IDS/IPS inspecting the decrypted traffic: about 3.2 Gbit/s
  decrypted, against 4.9 to 6 Gbit/s without inspection, and about 470 new decrypted
  connections a second.
- HTTPS over IPv6 is slower: the appliance's own connections to IPv6 servers count against
  control-plane protection (7.1, Policy › Defaults). Raise its rate if inspected IPv6 traffic is
  heavy.
- Without source NAT on the Internet link, the same holds for IPv4. Inspection needs source
  NAT for full speed; most Internet links have it.

### 7.7 The firewall engine: v1 and the session firewall v2

The appliance has two firewall engines. **v1**, the default, is the one every release so far
has used. **v2**, Gencore's session firewall, judges each connection once, when it starts, by
its source and destination zone and the rules of that zone pair, and then follows the
connection's state. It is what carries connections and their NAT over to the other node of an
HA pair (6.5), and it brings the FTP and TFTP gateways below. Choose the engine under
**Policy › Defaults › Session firewall v2 › Engine**, then commit:

- **v1: the current firewall only.**
- **v2 shadow: v2 judges alongside, v1 enforces.** Traffic is unchanged. The card shows how many
  connections v2 judged, allowed and *would deny*, and the latest connections it would deny with
  the rule or zone default behind each. Run it for a few days of normal traffic.
- **v2: the session firewall v2 enforces alone.** Switch only when shadow mode would deny nothing
  that should pass. v2 passes the same firewall conformance tests as v1. If the data plane has no
  v2, v1 keeps enforcing.

With engine v2:

- a rule's and the default action's **log** settings work as with v1, and connection records
  carry the rule that allowed them;
- **Policy › Connections** lists every live connection, with its zones, the rule that allowed it
  and its state, and can close it;
- on a NAT outside interface v2 judges after NAT, so replies, port forwards and 1:1 mappings are
  seen as the connections they belong to.

**Application gateways (ALGs)** (Policy › Defaults): v2 reads FTP control connections (PORT,
EPRT, PASV, EPSV) and TFTP requests, and lets through the data connection they announce, even
where the zone default would deny it. A PORT naming another host is refused. Both are on by
default; untick one to turn it off. In shadow mode they show as *alg* verdicts.

The engine's counters are on the metrics endpoint (10.1) as `gencore_gfw_v2_*`. NAT64 (7.4)
needs engine v1 for now.

## 8. Intrusion detection and prevention

Suricata inspects the traffic of every **allow rule that has an IPS profile**, and only that
traffic.

### 8.1 Profiles and rule feeds

**Policy › Profiles**:

- **IPS profiles.** Mode **Detect** raises alerts and lets the traffic pass. Mode **Prevent** also
  blocks traffic that a *drop* rule matches. A profile can also:
  - limit the rule categories;
  - turn alerts of a severity into drops (*Also drop alerts by severity*: 1 = critical only).
    Rules that only mark a connection for other rules (marked "noalert") are left as they are;
    to drop one of them, name it by its SID;
  - disable or force individual rules by their signature ID (SID);
  - suppress noisy rules;
  - **stop inspecting large or trusted connections** (*bypass*). Set *Stop inspecting a
    connection after (MiB)*: a connection that has carried that much is no longer sent to Suricata.
    Set *Do not inspect these applications* to the applications you trust (for example
    `YouTube`, `Netflix`, `cat:SoftwareUpdate`): once DPI identifies a connection as one of them,
    it is no longer sent either. Most of a busy link's volume is in a few large downloads,
    videos and backups, so this frees most of the inspection capacity. The cost is that the rest
    of those connections is not inspected. Suricata reads only the first 1 MiB of each TCP
    direction for most rules anyway, so a threshold of a few MiB loses little. Both are off by
    default and need DPI. **Threats** shows how many connections were bypassed per profile.
- **Rule feeds.** The rule sets the appliance downloads daily. **Add rule feed** offers ET Open,
  the free ruleset of about 53,000 rules. The table shows how many rules were installed and how
  many were turned into drops. Most ET Open rules are under the BSD licence; about 2,000 are
  derived from the old Snort GPL rules and stay under GPL-2.0, and the table shows how many. The
  appliance records each feed's rules and licences in
  `/var/lib/gencore/suricata/rules/NOTICE`, with the licence texts the feed ships in
  `licenses/` beside it.
  - Leave the URL empty for a feed that comes signed with Gencore's updates (Central or the
    update server) instead: for an appliance without Internet access, or to have every
    appliance run the same rules. The update server's operator publishes it with
    `gencore-release rulesets --ruleset <name>=<url>`; until it arrives, the state says which
    target is missing.
- **Custom rules.** Your own Suricata rules, one per line, typed in or added from a `.rules`
  file. They are installed with the feeds as written: their actions (alert, drop, reject, pass)
  are kept, and the profiles' categories and SID overrides do not apply to them. Each rule needs
  a unique `sid`; use 1000000-1999999, the range for local rules. A rule this Suricata cannot
  load (a keyword it does not know) is left out; the card says how many, and the agent log
  names them. Custom rules are part of the configuration: they are committed, rolled back and
  backed up with it.
- **When inspection fails.**
  - If Suricata stops, traffic of Prevent rules passes uninspected (*fail-open*, the default)
    or is blocked (*fail-closed*).
  - If inspection is overloaded, traffic is dropped by default; *busy fail-open* lets it pass
    instead.

![IPS profiles and rule feeds](img/11-profiles.png)

**Recommended way in:**

1. Run with **Detect** for a week or two and look at **Threats**.
2. Disable the rules that raise false alerts for your traffic (*Disabled rules (SIDs)*).
3. Switch the profile to **Prevent** with *Also drop alerts by severity: 1*.
4. Watch **Threats** and the client complaints. Add *Alert-only rules (SIDs)* for any rule that
   blocks legitimate traffic.

### 8.2 The Threats page

**Threats** lists the alerts, newest first, with filters for severity, address and text. The
**Inspection** box shows whether Suricata is passing traffic, which interfaces are inspected,
and how many packets were inspected and dropped. A red box means Suricata is down; traffic then
follows the *fail-open* or *fail-closed* setting.

![Threats and the state of inspection](img/15b-threats-inspection.png)

Click an alert for its details: the signature, the connection, the payload that matched, and a
link to the sessions to that destination.

**Noisiest signatures** lists the signatures with the most alerts in the window, with how many
sources and destinations they came from. When one is a false positive, click **Suppress…**
(also in an alert's details):

- **Everywhere**: the signature never raises an alert.
- **When these addresses are the source / destination / either**: it is silenced only for that
  traffic, for example your vulnerability scanner or a build server. It keeps alerting for
  everyone else.

Add a note saying why, save and commit. **Policy › Profiles › Suppressed signatures** lists the
suppressions and removes them. A suppressed signature raises no alert, so alert-driven blocking
does not act on it either. In Prevent mode its drop rules still drop. To stop those, list the
signature under the profile's **Alert-only rules (SIDs)** or **Disabled rules (SIDs)**.

![Threats with alerts](img/15-threats.png)

### 8.3 Blocking on alerts

In **Detect** mode Suricata sees a copy of the traffic, so an alert alone cannot stop an attack.
A profile can still block it: **Block on alerts** drops the rest of the connection in the data
plane when an alert of that severity or higher is raised on it.

In the profile's dialog (**Policy › Profiles › Edit**):

- **Block on alerts**: *Severity 1 to n* blocks the connection on alerts of that severity or
  higher; *No* turns blocking off.
- **Only these alert categories block**: optional, the categories as the alerts show them, for
  example `A Network Trojan was detected`. Empty: every category.
- **Also block an address**: the alert's *source*, *destination* or *both*. All traffic to and
  from that address through inspected interfaces is then dropped, new connections included.
- **Address blocked for (minutes)**: 60 by default, at most 7 days. The block then ends by itself.

**Never block** (under *When inspection fails*) lists addresses and networks that alerts never
block, neither their connections nor the addresses themselves: put your servers' and partners'
networks there. The appliance's own addresses are never blocked.

**Threats › Blocked by alerts** lists the blocked addresses, until when, and the connections
blocked recently. **Unblock** ends an address block at once and lets its traffic pass again.
Every block, expiry and unblock is recorded in the audit log (**System › Audit**).

Good to know:

- The packets up to the alert have passed; that is the nature of copy mode. Prevent mode drops
  the matching packet itself.
- A blocked connection's packets are dropped, not reset: the two ends notice when they time out.
  A connection blocked by an alert stays blocked until it has been idle for two minutes, even if
  it is retried from the same port.
- Only traffic (IPv4 or IPv6) through interfaces the appliance inspects can be blocked.
- At most 20 blocks a second are applied, so a flood of alerts cannot slow the data plane down.
  Alerts beyond that wait their turn; the counters on the Threats page show any that were not
  considered.
- Address blocks survive a restart of the appliance's services and of the data plane.

### 8.4 Keeping the packets: capture profiles

A capture profile keeps the packets of the connections a rule allows, to download later as a
`.pcap` file for Wireshark. This is how you investigate an alert after the fact: what was sent,
and what came back.

1. **Policy › Profiles › Capture profiles › Add capture profile**:
   - **Name**: letters, digits, `-` and `_`.
   - **Only when an IDS alert names the connection**: the appliance holds each connection's
     recent packets in memory and keeps them only when an alert is raised on the connection,
     together with the next 10,000 packets. Without it, every connection of the rule is kept.
   - **Bytes per packet**: 1600 (the default) keeps whole packets; 128 keeps the headers and the
     start of the contents, and makes the files ten times smaller.
   - **Most MB a day**: an upper limit for the profile; packets beyond it that day are not kept.
2. In the rule (**Policy › Firewall rules › Edit**), choose the profile under **Capture
   profile**. Only *allow* rules capture.
3. Commit.

**Diagnostics › Captured sessions** lists what was kept, most recent first: when, the
connection, packets, bytes and why (*Rule* or *IDS alert*). **Download pcap** saves one
connection's packets. On the **Threats** page, an alert's details offer **Download the packets**
when its connection was captured.

How much is kept:

- Captures are deleted after the capture retention days (7 by default, section 9.7).
- They may use at most a share of the disk: **Disk share for captures** under the capture
  profiles, 20% by default. Beyond it, the oldest are deleted first.
- How far back the memory for *Only when an IDS alert* reaches depends on the traffic: it holds
  the last 16 MB of such connections per data-plane CPU. On a busy link that can be seconds;
  the download shows where it starts.

Good to know:

- Captures hold the contents of traffic, passwords in unencrypted protocols included. Only
  operators and administrators can see and download them, and every download is recorded in the
  audit log (**System › Audit**). Auditors cannot.
- **Encrypt captures at rest** (under the capture profiles, then commit) encrypts the capture
  files on the disk with the appliance's key (section 4.6). Downloads work as before: the
  appliance decrypts them for the users who may read captures. It applies to the files written
  from then on; older files keep their form until retention removes them. If the key cannot be
  used, packets are not kept rather than kept unencrypted, and **Captured sessions** shows the
  error. The capture writer itself holds no key that decrypts the files. Addresses, ports and
  times of captured connections (the list of captured sessions) are not encrypted: they are
  the same as in the connection log.
- The data plane never waits for the disk: when the writer falls behind, packets are not kept
  and **Captured sessions** says how many.
- Only traffic (IPv4 or IPv6) through interfaces with application identification (DPI) is
  captured.
- A capture profile on a busy rule fills the disk quickly: at 100 Mbit/s, about 750 MB a minute
  at 1600 bytes per packet. Prefer *Only when an IDS alert*, a small number of bytes per packet,
  or a daily limit.

### 8.5 ARP spoofing and loops

The appliance watches its networks for attacks and faults below IP, from what its data plane
already sees. **Threats › ARP spoofing and loops** lists:

| Alert | Severity | What it means |
| --- | --- | --- |
| Address changed MAC | warning | an address now answers from another device: a replaced PC, or someone poisoning the appliance's ARP cache |
| Two MACs answer for one address | critical | the address went back to the MAC it had minutes before: two devices claim it, by attack (arpspoof) or by a duplicate address |
| Gateway changed MAC | critical | the gateway of a static route or Internet link, or a protected server, changed MAC |
| Address conflicts with its DHCP lease | warning | a device uses an address that DHCP gave to another one |
| A host claims the appliance's address | critical | someone sends ARP with the appliance's address, the gateway of its LAN: a man-in-the-middle attempt |
| Broadcast storm | critical | a port receives more broadcast than the threshold, usually a loop |
| MAC flapping (bridge loop) | critical | the same MACs keep moving between bridge ports: a loop |

An ongoing alert is repeated every 5 minutes. Critical alerts are also sent to syslog and, if
you select the *ARP spoofing…* event under **System › Notifications**, by mail.

Settings, under **Policy › Profiles › ARP spoofing and loops**:

- the broadcast storm threshold, 2000 packets a second by default;
- the MAC-flapping threshold, 20 moves a second by default;
- **Protected addresses**: servers whose MAC change is critical. Gateways always are.

The alerts are on by default. They never block anything. To block a device, add its MAC to a
MAC object and a deny rule (section 6).

Good to know:

- The appliance sees only the ARP that reaches it. A spoofer that targets one PC without ever
  talking to the appliance shows up only once the appliance's own entries change. Switches
  with dynamic ARP inspection close that gap.
- Broadcast is counted on the LAN-side ports, not on the Internet side.

### 8.6 Network logs: the Zeek sensor

Suricata looks for known attacks. Zeek, an optional second sensor, keeps a record of what
happened on the network instead: every connection, DNS query, HTTP request, TLS handshake and
file transfer, plus its own notices and protocol oddities ("weirds"). You use these records to
investigate an alert or a suspicious client after the fact. Zeek only watches; it never blocks.

The sensor is **off** by default. To turn it on:

1. **Threats › Network logs (Zeek)**, in the **Zeek network sensor** box.
2. Tick **Run the Zeek sensor**.
3. Under **Monitored zones**, tick the zones to watch. Leave them all unticked to watch every
   zone.
4. **Save to candidate**, then commit.

The data plane then sends Zeek a copy of the traffic of those zones' interfaces. If Suricata
inspects the same interfaces in Detect mode, both get their own copy. Interfaces that do
outbound NAT (the Internet side) are never copied, so each connection is seen once, with the
client's real address.

The status line shows the state of the sensor: *active* when it runs, which interfaces it
watches, and how many records were stored since the agent started. *not-installed* means this
bundle was built without the Zeek package. The **zeek** check on **System › Health** turns red
when the sensor should run and does not.

Below the box, pick a **Log**:

| Log | Holds |
| --- | --- |
| Connections | every connection: protocol, service, state, duration, bytes and packets |
| DNS | queries and answers |
| HTTP | method, host, URI, status and user agent |
| TLS | version, server name, certificate validation |
| Files | files seen in HTTP, mail and other protocols, with their type and hashes |
| Notices | what Zeek's own detection scripts flag, such as a self-signed certificate |
| Weirds | protocol violations and oddities, for example a malformed DNS packet |

Filter by time window, address, port or text (a query, host, URI, server name, note or hash).
Every record of one connection carries the same **Connection** ID. Click it to see all of that
connection's records across the logs. Click a record's time for all its fields.

To get the packets of a record's connection, click **Find packet capture** in its details. If
the appliance captured that connection, either because a rule's capture profile selected it or
because an IDS alert named it (section 8.4), **pcap** downloads it for Wireshark. Zeek itself
keeps no packets. You need the permission to read captures.

Good to know:

- Zeek runs as an unprivileged, sandboxed service with at most 1 GB of memory and a low CPU
  priority. On a busy link it may miss packets before the firewall does; the firewall itself is
  not slowed down. How much traffic it keeps up with on your hardware is not yet measured
  (unverified).
- Records reach the history within about two minutes: Zeek writes a file a minute and the
  appliance reads it in.
- If the history database is unavailable, Zeek's files wait on disk, up to 512 MB, and are read
  in later. Beyond that the oldest are dropped.
- Zeek's records are kept 30 days by default (section 9.7, *Zeek network logs*).
- Your own Zeek scripts and a cluster of Zeek workers are not supported.

## 9. Tracking connections

The connection history is filled from the data plane's flow records. A connection appears in the
history **about one minute after its last packet**. Long connections are reported every 30
seconds while they last.

### 9.1 Dashboard

The **Dashboard** summarises a time window (15 minutes to 7 days):

- throughput and data volume;
- number of connections (flows) and active clients;
- traffic by zone;
- the top applications and top clients;
- **Top countries**: traffic by the country of the far end, for flows with a public address the
  GeoIP data places in a country;
- **Sessions**: the number of sessions started in the period;
- the most recent alerts.

**Active clients** on the dashboard lists the clients using the network now, updated every
second: download, upload and open connections of each, and the totals. It shows clients on the
appliance's own networks; choose a zone, or **All** to include Internet hosts reaching a port
forward, and search by address, host name, MAC or user. Click a client to open its page.

![Dashboard](img/02-dashboard.png)

### 9.2 Applications

**Applications** lists every application recognised in the traffic of the chosen window: data
volume, share, number of connections and number of clients, with the five largest over time.
Click an application to see its sessions (who used it, when, to which servers). Encrypted
tunnels passing through (VPN to elsewhere) and unclassified traffic count as *Not recognised*.

**Right now**, at the top, shows the ten busiest applications of the last 2 seconds. It also
shows each one's new connections per second and its traffic since the data plane started. It
comes straight from the data plane, so it works without the history database. It counts the
traffic of blocked applications too, and restarts at zero when the data plane restarts.

![Applications](img/31-applications.png)

### 9.3 Live connections

**Policy › Connections** lists the connections through NAT **right now**, refreshed every five
seconds. For each one: the inside client address and port, the **translated** (public) address
and port, the remote address, packets, bytes and idle time. **Close** ends a connection at once.
Use the search box to find a client, a port or a destination.

A connection stays in the list until it has been idle for its timeout. A ping stops being
listed 60 s after the last reply. A finished TCP connection is removed 4 minutes after it
closes, a UDP flow after 2 minutes idle. An open but idle TCP connection is removed after
2 h 4 min. The NAT log records the connection's end at the same moment. These defaults are the
minimums the NAT standards require (RFC 5382, 4787, 5508). Lower values remove connections
sooner, but applications that keep an idle connection open (SSH, databases, some VPNs) may
lose it. A download that has finished in the browser is often
still listed: browsers keep HTTPS connections open for reuse, and they really are open. Set
the timeouts under **Policy › Defaults › Connection timeouts**. They apply to the firewall's
connections as well as to NAT, also on an appliance without NAT. The firewall has one timeout for
UDP and ICMP together, the longer of the two. It checks for idle connections every half
timeout, so a silent connection is removed between one and one and a half timeouts after its
last packet.

![Live connections with their NAT translation](img/12-connections.png)

### 9.4 Clients

**Clients › Live** shows who is using the Internet right now: each client's download and
upload over the last second, updated every second, with its host name, MAC, user and open
connections. Pick a client to follow it on a 2-minute graph; the host name opens its detail. The
dashboard's **Active clients** shows them too. The client of a connection is the side
that opened it, so a server reached through a port forward appears as its visitors. Only traffic
that passes is counted: a client held by a bandwidth limit shows the limit, not what it asked
for. A device that uses IPv4 and IPv6 is one row: its IPv4 address, with **+n** for its IPv6
addresses (hover to see them), and its rates over both. Live rates need the data plane with
DPI.

**Clients** lists every address seen in the selected period, with:

- its host name and MAC (from DHCP; for devices with a fixed address or an IPv6 address they
  configured themselves, the MAC from the appliance's neighbour tables);
- the user logged in at it, when an identity source reports logins (**Policy › Users**);
- data volume and number of connections;
- applications used, the top application, and the last activity;
- the **device**: its type (phone, computer, printer, IP phone, network device and so on) and
  operating system, where its DHCP request or its name tells them. A client without a host
  name from the leases shows the name its DHCP request gave; point at a host name to see the
  DHCP request's name when the two differ. Search finds clients by that name too.

![Clients](img/13-clients.png)

**Details** on a client (or a click on it on the dashboard) shows:

- **Now**: its download, upload and connections this second, with the last 2 minutes;
- its **open connections**, each with **Close**, and **Close all**. A closed connection is gone,
  but the client can open new ones at once; to stop it, block it (below);
- its download, upload and total for the period you choose: from 15 minutes to 12 months, or
  everything kept (2 years);
- its upload and download over time, and **usage by month** for the last 24 months;
- its **latest sessions**, with a link to all of them (Clients › Sessions, as far back as
  sessions are kept);
- its applications and destinations (with the TLS server name);
- the risks nDPI flagged (for example `NUMERIC_IP_HOST` or `POSSIBLE_EXPLOIT`);
- its **fingerprints**: the JA4 of its TLS connections, a short code that identifies the TLS
  software (browser, app or library) and that threat-intelligence feeds publish for malware,
  and the browsers' user agents;
- its alerts;
- **what the device is**: phone, tablet, computer, TV, game console, printer or smart device,
  with its operating system and maker where they are known. The appliance infers them from the
  device's name, its DHCP request, the browsers and applications it uses, and its MAC
  address; **certain**,
  **likely** or **a guess** says how sure. Point at it to see the reasons. **Private MAC**
  means the device uses a random MAC address for this network, as phones and recent laptops do.
  **MAC address maker** is the organisation IEEE registered the address's first half to: the
  device's maker, or often the maker of its network chip (Intel, Espressif). It counts as the
  device's maker only for makers of whole devices, and any other sign outweighs it. The
  register is updated with each release, so a very new device may show none;
- its **DHCP** identity, when the appliance saw the device's DHCP requests: the host name, the
  vendor class (for example `MSFT 5.0` or `android-dhcp-14`), the fingerprint (the options the
  device asks for, in order, such as `1,121,3,6,15,108,114,119,252`; each DHCP client
  software asks in its own order, so it names the operating system even when the MAC is
  private and the name generic), the last address DHCP gave it, and when the MAC was first and
  last seen;
- its **web activity**: the sites it visited, newest first, with their web categories (7.2),
  first and last visit, volume, and how many connections the policy blocked. Search by name or
  pick a category. Sites are known by the name the browser connected to: for HTTPS the page
  addresses (URLs) are not visible. A site gets the categories downloaded at the time: those
  that application groups name and those added for reports (7.2, *Categories for reports*);
- its **e-mail**: messages it sent over unencrypted SMTP, newest first: sender and recipients
  (the SMTP envelope), subject, attachment names and the mail server. Search by sender,
  recipient or subject. The intrusion detection reads them, so the client's zone needs an IDS
  or IPS profile. Most mail today is encrypted (STARTTLS, SMTPS, webmail); such messages are
  not listed, and their connections show only the server;
- its **files**: files it downloaded or sent in clear text (HTTP, e-mail attachments, FTP,
  SMB), newest first: direction, name, type, size, the server, and the SHA-256 of a complete
  file, to look up in threat intelligence. Search by name or host, or by the start of a hash.
  The intrusion detection tracks them, so the client's zone needs an IDS or IPS profile. No
  file content is kept. HTTP bodies are tracked up to 100 KiB: a larger download is listed as
  truncated, without a hash. Files in HTTPS and other encrypted connections are not listed.

For periods longer than 30 days, destinations, risks, fingerprints and web activity cover the last 30 days
(connection details are kept that long); the traffic figures cover the whole period.

The DHCP and DNS details come from the data plane's DPI (needs the data plane with DPI), which
reads every DHCP request, DHCP acknowledgement and DNS answer (to A and AAAA questions, over
UDP) that passes the firewall's interfaces, wherever the DHCP or DNS server is. They are kept
like the other web events (**System › Data retention**, *Web*: 30 days by default); each
device's DHCP identity is kept a year after it was last seen (*Statistics*). Host names and MAC
addresses are personal data: set those retentions shorter where policy requires. Nothing is sent
outside the appliance (and Central, if it is managed). The API lists them at
`GET /api/v1/analytics/dhcp-devices` and `GET /api/v1/analytics/dns-answers`; DNS answers will
feed address objects by name in a later release. The device rules are Gencore's own and not yet
checked against many real devices: a wrong or missing type is worth reporting with the
fingerprint and vendor class shown.

**Block** on a client's page cuts it off at once: every connection of the address through the
firewall is dropped, open ones included, whatever the firewall rules allow. Choose how long (1
hour to 30 days, or until unblocked) and a reason. **Clients › Blocked** lists the blocked
clients and users, blocks a client address or a **user** (every address the user is logged in
at, followed within 30 seconds as the user logs in elsewhere), and unblocks. Blocks stay after a
restart and are recorded in the audit log. Traffic between two devices on the same switch does
not pass the firewall and is not blocked.

![Client details](img/22-client-detail.png)

**Clients › Web** shows the web activity of all clients together: the sites with the most
traffic over 24 hours to 12 months, each with its web categories, how many clients and users
visited it, volume, connections and blocked connections, and the totals per web category. Search
by site name, or narrow to a category, a zone or a user. Click a site to see the clients that
visited it, with the user signed in on each, linking to the client's page; click a category to
show only its sites. The figures are counted per hour, so a period starts on the hour, and they
are kept as long as the hourly summaries (**System › Data retention**, *Summaries*). Sites are
named as on a client's page (the name the browser connected to). Categories are those of
application groups and those added for reports (7.2). The API is `GET /api/v1/analytics/web`.

**Clients › Users** lists the users seen in the period's traffic, with their data volume,
connections, the addresses they used and their top application. Click a user for their page:
their traffic over time and by month for the period you choose (up to 12 months), their
applications, and every address they used, each linking to that client's details; **Sessions**
lists their sessions.

A connection carries the user who was logged in at its client address **when it started**, as
reported by RADIUS accounting from your Wi-Fi controller, VPN or 802.1X switches (**Policy ›
Users**). When the address later passes to someone else, earlier connections keep their user.
Traffic of addresses where nobody is logged in has no user and is not listed here.

### 9.5 Sessions: the connection log

**Clients › Sessions** is the searchable log of connections. Each row is one connection:

- start time, protocol, client and port, server and port;
- the **public** address the connection used on the Internet (after NAT);
- the server name the client asked for (TLS SNI or HTTP host);
- the application, the zones;
- the verdict (allow, or deny when an application rule blocked it);
- an alert marker, and the bytes in each direction;
- whether it is still **open**, or how it ended: **closed** (both sides closed it), **reset**,
  **blocked** (application control), **idle** (no traffic for 2 minutes), or **ended** (no
  traffic for 5 minutes, when the data plane did not report the end). A closed connection
  shows up within about 15 seconds;
- the firewall **rule** that allowed it;
- the **user** logged in at the client when it started.

Filters:

| Filter | Example |
| --- | --- |
| Window | 15 minutes, 1 hour, 6 hours, 24 hours, 7 days |
| Address | 192.168.10.25 (client or server) |
| Port | 443 |
| Application | YouTube |
| User | alice (exact name) |
| Verdict | deny |
| Search | a server name, host name or user: `teams.microsoft.com` |

**Records** on a session opens **Clients › Flow records**, the raw records the session was
built from: each direction of the connection per export interval, with:

- the interfaces, the TCP flags seen (S SYN, A ACK, F FIN, R RST, P PSH, U URG);
- packets and bytes, the verdict and rule;
- the application, server name and JA4.

Search there by server name or JA4. Records are kept 30 days.

**Saved views**: in Sessions and Flow records, **Save view** keeps the current filters under a
name. Pick it from **Saved views** to apply it again. Saved views are kept on the appliance for
each administrator, so they are there in any browser you sign in from. Views an earlier release
kept in a browser move to the appliance the first time you open the explorer there.

Typical questions it answers:

- **"What did this PC do today?"** Window = 24 hours, Address = the PC; the list is newest
  first, with the time of each connection.
- **"Who used Netflix this week?"** Application = NetFlix, window = 7 days.
- **"Who connected to this server?"** Address = the server's address.
- **"What did Alice do yesterday?"** User = alice, window = 24 hours.
- **"Which connections were blocked?"** Verdict = deny.

![Sessions](img/14-sessions.png)

![Sessions with the public address and the rule](img/14b-sessions-public.png)

### 9.6 IPDR: who used a public address

All LAN clients reach the Internet behind the firewall's public address. When someone outside
reports an incident, they can only name that public address, a port and a time: an abuse report,
a CERT notice, a request from the authorities. **IPDR** (Internet Protocol Detail Records)
answers which subscriber or device it was, and keeps the request, the searches and the signed
answer together.

The firewall records every address translation (when it was created and removed, the inside
address and port, the public address and port, the user), every login (PPPoE, RADIUS, VPN,
captive portal) and every DHCP lease.

#### Who can use it

- **Administrators** find it in the main menu: **IPDR**.
- **People who only answer such requests** get the role *ipdr* (**System › Users**). They sign in
  at `https://<appliance>/ipdr/login` and see only the IPDR pages, nothing else of the appliance.
  They see the cases they opened or were assigned.
- *Operators* and *auditors* cannot look up subscribers.

#### Answering a request

1. **Cases › New case**: a title, who asks, their reference, the legal basis and the due date. A
   case is optional; without one, write a **reason**. Every search needs one of the two and is
   recorded: who, when, what was asked, what was answered.
2. **Search › One question**: enter the public address, the public port and the time, in the time
   zone shown. If the request names the server that was contacted, enter it too: it confirms the
   answer.
3. Or **Search › Paste a request**: paste the whole message. The questions in it are read out;
   compare them with the request, then search for all of them at once.
4. Read the answer:

| Result | Meaning |
| --- | --- |
| One subscriber | One login fits |
| Several fit | More than one fits, usually because the port or an exact time is missing. All are listed; do not pick one |
| Address only | The inside address is known, but no login or lease names its user |
| No record | Nothing was recorded; the notes say why this may be, for example that the time is before the oldest record |

   Each answer says how sure it is (*covers the time*, *near the time*, *likely*) and carries
   notes, for example that records may be missing at that time.
5. **Report (PDF)** or **Signed evidence** (a file that proves the report was made here and not
   changed). **Verify a report** checks such a file later; the public key on that page lets others
   check it themselves.
6. **Close the case** with its outcome. Nothing of a case is deleted.

#### The other pages

- **Subscribers**: find a subscriber by name, address or MAC address, or list who is online; see
  their logins, public addresses and connections.
- **Search log**: who looked up what, when and why.
- **Capacity**: how many ports of each public address are in use, and a calculator for the disk a
  NAT log needs.
- **Settings** (administrators): organisation, logo, colour and closing text of the portal and
  reports, time zone, reminders before a case is due, the customer list (CSV import, so that
  answers show names), and the **archive**.

Notes:

- **Back up the archive** (IPDR › Settings): the configuration backup does not contain the cases,
  searches and customers.
- The report's wording is not legal advice: have the closing text checked by your lawyer, and
  answer only requests you are obliged or allowed to answer.
- **Overview › Interruptions** lists periods in which records may be missing.
- In a **high-availability pair** each node holds the records of the time it was active: search
  on both, or use Gencore Central.
- An appliance that sends its telemetry to Gencore Central keeps no records itself: use the
  portal of Central (10.16).
- The **NAT log** (Clients › NAT log, administrators only) still lists raw translations. To send
  it to your SIEM as well, tick *Also forward the NAT log* in **System › Remote logging** (10.4).

### 9.7 Retention

**System › Data retention** sets how long each kind of record is kept, up to two years:

| Data set | Installed | Holds |
| --- | --- | --- |
| Flow records | 30 days | each connection's record, and session ends |
| Sessions | 90 days | correlated sessions |
| Web activity | 30 days | DNS queries, TLS handshakes, HTTP requests, unencrypted e-mail (sender, recipients, subject) |
| Alerts | 180 days | IDS/IPS and layer-2 alerts |
| NAT log | 180 days | address translations |
| Logins | 365 days | logins, DHCP leases, port blocks and fixed port mappings |
| Per-minute statistics | 365 days | traffic by client, application and user, per minute |
| Hourly client traffic | 730 days | upload and download per client and application |
| Usage summaries | 730 days | usage and sites per hour; reports and yearly views read these |
| Appliance health | 90 days | CPU, memory, disk, data plane |
| Zeek network logs | 30 days | the Zeek sensor's records (section 8.6) |

The page shows what each data set holds now and since when. As you type, it shows the size the
new retention will reach, estimated from what is held. It refuses a change the free disk
cannot hold, and warns when a shorter retention will delete records.

Leave a field empty to keep the installed value. The installer's `FLOW_RETENTION_DAYS`,
`SESSION_RETENTION_DAYS` and `NAT_RETENTION_DAYS` set the installed values for flows, sessions
and the NAT log.

Set the NAT log to what local law requires of you; ask your legal advisor. The IPDR minimum
(*IPDR retention*) keeps the NAT log, sessions and logins at least that long: a shorter value for
one of them is then refused.

A change takes effect when it is committed: records older than a shortened retention are
deleted at once, a day at a time. Captured packets have their own setting (section 8.4).

Disk use depends on the traffic. As a rough guide, 100 clients produce a few hundred megabytes
of history per day (unverified). After the first week the page's estimates are based on your
own traffic.

### 9.8 Reports

**Reports** (main menu) makes PDF and CSV reports of a day, a week (Monday to Sunday) or a
month, in the appliance's time zone. You can download them, or have them mailed on a schedule.

**New report** saves a template:

- **Sections:** bandwidth (a chart by hour or day), top clients, top users, top applications,
  web categories, top sites, blocked traffic, threats, and VPN users (users of zones that hold
  a WireGuard or IPsec remote-access interface). Leave them all unticked for every section.
- **Only these clients, users or zones:** narrow every section, for example to the guest
  network or to one department's users. Threats are filtered by client and zone only.
- **Rows in each top list:** 10 by default.
- **Schedule:**
  - on demand, or mailed every day, week or month an hour after the period ends;
  - recipients default to those of **System › Notifications**, and the mail goes through its
    mail server, which must be set first;
  - attach the PDF, the CSV files (one per section, numbers unformatted for spreadsheets), or
    both;
  - **Paused** keeps the template and mails nothing.

Commit the change. The first scheduled mail is the next complete period.

**Download…** generates any day, week or month: pick the period and a date inside it, or leave
the date empty for the last complete one. **Send now** mails the last complete period at once.
The list shows when each scheduled report was last sent, when the next is due, and why one
failed. A failed mail is retried every 15 minutes.

Reports read the hourly summaries (section 9.7), so they reach back as far as those are kept,
two years by default. Threats reach back as far as alerts are kept.

## 10. Day-to-day operation

### 10.1 Health

**System › Overview** shows the running configuration version and the readiness checks:

| Check | Meaning when not OK |
| --- | --- |
| config | the last commit failed; see System › Configuration |
| dataplane | the data plane rejected a change; see the message |
| disk | a filesystem the appliance writes to is at least 90 % full: shorten the history retention (section 9.7) or add disk space |
| inspection | Suricata passes no traffic: inline traffic is unprotected or blocked |
| telemetry | the history database cannot be reached; records are buffered on disk |
| vpp | the data plane is not running |

The **Resources** card shows uptime, load, memory and free disk space. The data plane polls its
CPU cores continuously, so the load always includes them (a 4-core appliance with 2 data-plane
workers shows a load of about 2 when idle), and VPP's reserved memory (hugepages) counts as used.

**Monitoring systems (SNMP).** For LibreNMS, Zabbix, PRTG or another SNMP monitoring system, turn
on **System › SNMP**:

- **SNMPv3 users** (recommended): a user name, an authentication password and a privacy
  password, each of 8 characters or more. Use authentication SHA-256 and privacy AES (AES-128)
  in the monitoring system. Users are reachable from the management networks under
  **System › Management access** (from every address when that list is empty).
- **SNMPv2c communities**: a community string with the addresses of the monitoring systems.
  The community travels in clear text, so each one answers only its listed sources.

SNMP is read-only and listens on UDP 161 of the management address. The interface tables
(IF-MIB) show the data ports, VLANs, bonds and tunnels under their names here, with the data
plane's real traffic counters (64-bit counters included), and the management port. An
interface keeps its index across reboots and updates, so graphs stay attached to it. CPU,
memory, disk and load come from the system's standard tables. There are no traps yet. Every
packet is counted as unicast, and policy drops are not interface discards: the firewall's logs
show those.

**Metrics for Prometheus.** The agent serves `/metrics` in the Prometheus format on the
appliance itself, at `http://127.0.0.1:9090/metrics`. It is not reachable from the network:
scrape it through an SSH tunnel or a local collector. Among others:

- `gencore_vpp_*`: the data plane's interface counters and its error counters
  (`gencore_vpp_errors_total`), such as "nDPI memory budget used up";
- `gencore_gfw_v2_*`: the session firewall v2's mode, its verdicts by kind (allowed by rule or
  default, denied by rule, default or state), packets passed unjudged, ALG events and HA
  connection-sync events (7.7).

### 10.2 E-mail notifications

**System › Notifications** makes the appliance mail you when something needs attention:

- a readiness check fails or recovers (data plane, inspection, history database, …);
- an IPsec connection goes down or comes back;
- a data port loses its link (a cable or the switch port) or a BGP session goes down, and when
  they recover;
- critical intrusion alerts (severity 1 by default);
- the licence is about to expire, has expired, or its evaluation ends (10.9).

Enter your mail server (for example `smtp.office365.com`, port 587, STARTTLS), a user and
password if the server needs them, the sender address and the recipients. Click **Send test
mail**, check that it arrives, then save and commit.

A change must last 30 seconds before it is mailed, events are collected into one mail per minute,
and at most 12 mails are sent an hour, so a flapping link does not flood your mailbox.

![E-mail notifications](img/33-notifications.png)

### 10.3 Backups

**System › Backup & restore** downloads a backup of the configuration. Options: include every
stored version, include the accounts and secrets, and encrypt the file with a passphrase (always
do so when secrets are included). Keep a copy off the appliance, and take one before every major
change. A restore loads the backup into the candidate (to review before committing) or commits it
at once.

A backup with secrets is also how you recover when the appliance's key cannot be unsealed
(section 4.6): the secrets in it are protected by its passphrase, not by the appliance's key,
so it restores onto a new installation.

The connection history (ClickHouse) is not in this backup. If you need to keep it, back up
`/var/lib/clickhouse` with your usual tools, or use ClickHouse's `BACKUP` command.

![Backup and restore](img/19-backup.png)

### 10.4 Audit log

**System › Audit log** records every login, change and command, with the person and the time.
The log is tamper-evident (each entry is chained to the previous one).

![Audit log](img/18-audit.png)

**System › Remote logging** sends the appliance's events to syslog servers or a SIEM: firewall
events, intrusion alerts, system messages and the audit log.

- **Destination:** each one is `host:port`. Write an IPv6 address in brackets, for example
  `[2001:db8::1]:514`.
- **Transport:** UDP (port 514) can lose messages and is not encrypted. TCP (514) is reliable.
  TLS (6514) is reliable and encrypted; use it across untrusted networks.
- **Format:** Syslog (RFC 5424), CEF for SIEMs such as ArcSight, or JSON.

### 10.5 Updating

Gencore delivers a new bundle. Plan a maintenance window: traffic stops for about a minute while
the data plane restarts, and for two to three minutes if the update has to be undone.

1. Take a backup (10.3) and keep it off the appliance.
2. Copy the new bundle and its `.sig` file to the server, side by side, and run:

   ```sh
   sudo gencore-upgrade gencore-ngfw-<version>.tar.gz
   ```

   It checks the signature with the release keys of the installed release before it unpacks
   anything, then the bundle's checksums, then runs the new installer. A bundle that is not
   signed by Gencore is refused and nothing changes.

   **Upgrading from a release before 0.0.3**, which has no `gencore-upgrade` yet: check the
   bundle as in section 3.2, unpack it, and in its directory run `sudo ./install.sh --upgrade`.

   **From 0.0.1 only:** 0.0.1 did not keep its settings, so name its `install.conf` once, and
   the unpacked 0.0.1 bundle, so an undo can restore its packages too:

   ```sh
   sudo ./install.sh --upgrade ../gencore-ngfw-v0.0.1/install.conf --previous ../gencore-ngfw-v0.0.1
   ```

The update does not ask for the admin password and does not change the configuration, the
accounts or the history. It first saves the installed release in `/var/lib/gencore/upgrade/`,
then installs the new one and waits up to five minutes for it to become ready (data plane,
configuration, inspection, history). If anything fails, it **puts the previous release back by
itself** and ends with an error that names the saved copy:

```text
[gencore] upgraded to v0.0.2; the configuration of v0.0.1 is running unchanged (snapshot: /var/lib/gencore/upgrade/…)
```

If it asks for a reboot (a new release can change the CPU or memory layout), reboot.

To undo an update later, for a problem found after it, run `sudo gencore-rollback`. It restores
the release, the configuration and the accounts as they were just before the update: changes
made since are lost. The two most recent updates can be undone; `gencore-rollback <directory>`
picks an older one from `/var/lib/gencore/upgrade/`. The state of the release that was undone is
kept in `/var/lib/gencore-agent.failed-<time>` for support.

**An appliance installed from the image (section 3.6)** is updated in **System › Updates ›
GencoreOS**, not with `gencore-upgrade`:

1. Take a backup (10.3).
2. Choose the update file `gencoreos-<version>.raucb` from Gencore and click **Install**.
   - The appliance checks the file's signature before it writes anything, and refuses a file
     that is not from Gencore.
   - It then writes the new release into the standby slot. That takes a few minutes, and the
     firewall keeps running.
3. Click **Reboot now** in a maintenance window. Traffic stops until the appliance is back,
   usually within a few minutes.

**If the new release does not become healthy** within 15 minutes of its start, the appliance
returns to the previous release by itself. It also returns if the release fails to start three
times. The page then says that the update was rolled back. The configuration, accounts and
history are shared by both slots and stay as they were.

**Updates from an update server.** An image-installed appliance that Gencore Central does not
manage can fetch updates by itself. Set it up in **System › Updates › Update server › Edit**:

- **Server:** the address Gencore gives you, or your own mirror.
  - It must start with `https://`. `http://` is accepted only for a private address on an
    isolated site.
- **Channel:** *Stable*, or *Beta* to receive beta releases too.

Then **Commit** the change. After that, the appliance:

- checks the server 5 minutes after it starts, then every 6 hours; **Check now** checks at once;
- installs **GeoIP data** by itself;
- lists a newer **GencoreOS** release under *Available updates*. Nothing is installed until you
  click **Install**. Then click **Reboot now** in a maintenance window, as with an uploaded
  file.

Everything from the server is checked against the appliance's own signed update root, so a
server or mirror cannot change what is installed. When the appliance is enrolled in Central,
Central's rollouts decide instead and this setting is not used.

**Where Central keeps release files.** By default they are in the directory
`GENCORE_CENTRAL_RELEASE_DIR`, which every Central replica must share. They can be kept in an
S3-compatible bucket instead (AWS S3, Ceph, MinIO and others; ADR-0163): set
`GENCORE_CENTRAL_RELEASE_S3_BUCKET` and `GENCORE_CENTRAL_RELEASE_S3_ENDPOINT` (for example
`https://s3.eu-west-1.amazonaws.com`), and optionally `_PREFIX` and `_REGION`. Give the
credentials as `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, or use the machine's IAM role.
In Helm these are `release.s3.*`. Central checks that the bucket exists when it starts.
Appliances still download through Central, so they never need to reach the bucket.

**Running your own mirror** (sites without Internet access): Gencore Central writes one with
`gencore-central export-mirror -dir /srv/gencore-mirror` (with the release store and database
settings of the service).

- Serve the directory with any web server, and set **Server** to its URL, for example
  `https://mirror.example.com/gencore-mirror`.
- Run the export **every hour** from a timer: the signed index expires after a day, and
  appliances refuse an expired one.
- Add `-copy` when the web server cannot read Central's files; the release files are then
  copied instead of linked.

**Debian's security updates (installs from a bundle on Debian).** A Gencore bundle updates
Gencore's own packages: the data plane, Suricata, nDPI and the agent. The rest of the server is
Debian 13, and Debian's fixes arrive through Debian's own updates. Install them at least monthly
and whenever Debian announces a security update (DSA) for a package on the server, in a
maintenance window:

```sh
sudo apt update && sudo apt upgrade
```

If `/run/reboot-required` exists afterwards, reboot. The firewall's engines restart with their
packages. GencoreOS appliances do not use `apt`: their packages come with each GencoreOS update,
whose packages are checked for known vulnerabilities before release.

### 10.6 Support bundle

**System › Support bundle** downloads a file with versions, health, logs, the configuration
(passwords removed), the licence state and the management agent's memory profile, for Gencore
support.

When the web page cannot be opened, take the bundle from the console:

```sh
sudo gencore-agent support-bundle -config /etc/gencore/agent.json
# support bundle written to /var/tmp/gencore-support-<host>-<time>.tar.gz
```

`-out <file>` writes it elsewhere. The command works while the agent runs, and it is recorded
in the audit log. How to send a bundle, the severities and the response times are in the
support process (`docs/plan/13-support-processes.md`).

### 10.7 Diagnostics: ping, traceroute, packet capture

**Diagnostics** (left menu) has the tools for "it does not work":

- **Ping** and **Traceroute** from the appliance to a host. They test the networks behind the
  LAN, WAN and DMZ interfaces, not the management port. Networks behind VPN tunnels are not
  reachable from these tools; use a client on the LAN instead.
- **Packet capture** records the packets passing an interface for 1–60 seconds, optionally only
  those from or to one address, and downloads them as a `.pcap` file for Wireshark. It needs the
  operator or admin role. Captures contain traffic, so each one is recorded in the audit log.
- **Captured sessions** lists the connections capture profiles kept (section 8.4).

![Diagnostics: ping and packet capture](img/32-diagnostics.png)

### 10.8 About: version and third-party licences

**System › About** shows the release and build, and opens the third-party notices: the licence
and notice of every open-source component in the appliance, and how to get the source code of
its GPL and LGPL parts (Suricata, nDPI). The same file is in the bundle
(`THIRD-PARTY-NOTICES.txt`) and on the appliance in `/usr/share/doc/gencore/`. IP geolocation
data is by DB-IP, under CC BY 4.0.

### 10.9 Licence

Gencore issues each appliance a **licence file** (`.lic`). It names the customer, the tier,
the subscription term and the subscription services:

- IDS/IPS ruleset updates;
- threat feeds and URL categories;
- GeoIP updates;
- management by Gencore Central;
- Gencore support.

The appliance checks the file's signature itself, against Gencore's key. Nothing is sent
anywhere, so this works without Internet access.

**System › Licence** shows:

- the state: Valid, Expiring (60 days or fewer left), Grace period, Expired, Not yet valid or
  No licence;
- the term and the days left;
- each subscription service and whether it is entitled;
- this appliance's **device id**. Give it to Gencore if the licence should be bound to this
  appliance.

To install or renew, an admin pastes the file, or chooses it, and selects **Install
licence**. A file that was changed, is for another appliance, has already passed its grace
period, or is a fleet licence (those are installed in Central) is refused with the reason.
**Remove local licence** deletes it.

What expiry does:

- **Traffic is never stopped.** Forwarding, the firewall, NAT, VPN, routing and IDS/IPS with
  the rules already installed keep working, with or without a licence.
- From 60 days before expiry, the page, the API and the agent's log warn every day.
- After expiry, a **grace period** (normally 30 days) keeps everything as before.
- After the grace period, the appliance stops installing ruleset, threat feed, URL category
  and GeoIP updates from Gencore's update service. Central's rollout shows them as
  "rejected: licence …". Renewing starts them again with the next offer.
- GencoreOS updates are not stopped, so security fixes always arrive.
- Feeds you configure with your own URL are not affected.
- Without any licence, the appliance has a **30-day evaluation** with every subscription
  service, counted from the first time it ran without one. System › Licence shows when it
  ends. Afterwards it behaves like an expired licence: subscription updates stop, traffic and
  GencoreOS updates do not. A licence ends the evaluation at once; removing a licence later
  does not start another one (ADR-0173).
  - The evaluation applies once Gencore's production signing key is in the release. Until then,
    nothing is withheld without a licence, and the page says "No licence".

**Reminders.** With e-mail notifications set up (10.2), the **Licence** event mails the
administrators:

- 60, 30, 14, 7 and 1 days before the licence expires;
- when it enters the grace period, and 7 and 1 days before the grace period ends;
- when subscription updates stop;
- 14, 7 and 1 days before an evaluation ends, and when it ends.

Each reminder is sent once, even across restarts. In Gencore Central, an alert rule of the
kind **Licence expiring** (`{"days": 30}`) raises an alert for each appliance whose assigned
licence expires within that many days or has expired, through the rule's channels. The alert
is resolved when a renewed licence is assigned.

**With Gencore Central**, upload the licences under **Licences** in Central and assign them to
appliances there:

- an appliance licence goes to one appliance; a fleet licence to as many as it covers;
- the appliance receives the licence with its next heartbeat and checks it itself;
- while assigned, it replaces a licence installed on the appliance;
- a fleet licence also sets how many appliances Central may manage. When they are used up,
  or the licence is past its grace period, new appliances cannot enrol. Those already
  managed are not affected.

Licences are not bound to the hardware or the VM. Cloning, restoring a snapshot or moving a VM
to another host does not affect them.

### 10.10 Gencore Central for several customers: tenants

A service provider can run one Central for several customers. Each customer is a **tenant**.
A tenant has its own appliances, groups, policy objects, templates, secrets, alert rules,
reports, rollouts, flow sources, licences, users, API tokens and audit log. One tenant cannot
see or change another tenant's data. Central checks this itself, and the database refuses it
too (ADR-0136).

**Upgrading from a single-customer Central.** Everything you already have is placed in the
**default tenant**. Existing users and API tokens become **provider accounts**, which can work
in every tenant. Nothing changes until you create a second tenant.

**Two kinds of accounts:**

- **Provider accounts** belong to the provider running Central. They manage tenants and the
  installation-wide settings: sign-in security, identity providers (OIDC, SAML), security-key
  rules, audit forwarding and release keys. Users who sign in through OIDC or SAML are
  provider accounts.
- **Tenant accounts** belong to one tenant. They only ever see that tenant.
  - Roles are the same as before: auditor, operator, admin, for all of the tenant's groups or
    for one group.
  - A tenant admin manages the tenant's own users and API tokens.

**Managing tenants** (provider accounts):

- **Tenants** lists each tenant with how many appliances and users it has. An admin can create,
  rename and delete tenants, and can disable them.
  - Disabling a tenant stops its users and API tokens from signing in. Its appliances stay
    managed and keep their policy.
  - A tenant can only be deleted when it has no appliances left. The default tenant cannot be
    deleted.
- The **Tenant** selector in the page header chooses the tenant you work in. Every page then
  shows that tenant: Devices, Groups, Alerts, Reports, Licences and so on. **Work in this
  tenant** on the Tenants page does the same.
- **Users** and **Audit log** have a selector for the provider's own accounts or audit chain,
  and the current tenant's.

**Enrolling a customer's appliances:**

1. Choose the tenant in the selector.
2. Create the enrolment token there.

An appliance that enrols with that token belongs to the tenant. One appliance can belong to
only one tenant.

**Audit.** Each tenant has its own hash chain, and the provider has one of its own. Each
chain verifies on its own.

- A tenant's chain records what happened in that tenant, including what provider accounts did
  there.
- The provider's chain records tenant management, installation-wide settings, and sign-ins
  that matched no account.

**API and command line:**

- **Choosing the tenant:** API clients using a provider token choose the tenant with the
  `X-Gencore-Tenant: <tenant id>` header. Without it they work in the default tenant.
- **Provider-only routes:** provider users, tokens and audit are under `/api/v1/provider/…`,
  and tenants are under `/api/v1/tenants`.
- **Errors:**
  - a tenant token that names another tenant gets `403 tenant.forbidden`;
  - a tenant token calling a provider route gets `403 auth.provider_only`;
  - an unknown tenant id gets `404 tenant.not_found`.
- **Command line:** `gencore-central create-token -tenant <id> …` and
  `create-user -tenant <id> …` create tenant accounts. Without `-tenant` they create provider
  accounts.

**Database role.** Central keeps tenants apart in its own code, and also with PostgreSQL
row-level security. Row-level security only applies when Central connects as an ordinary
database role. A superuser, or a role with `BYPASSRLS`, skips it. Central logs a warning at
start-up when its role does. Create a dedicated role for Central:

```sql
CREATE ROLE gencore_central LOGIN PASSWORD '…' NOSUPERUSER NOBYPASSRLS;
GRANT ALL ON DATABASE gencore TO gencore_central;
ALTER DATABASE gencore OWNER TO gencore_central;
```

Connect Central with that role (`-db-url`).

**Current limits:**

- Telemetry in ClickHouse is filtered by the tenant's appliances and flow sources.
- A flow exporter address can belong to only one tenant.
- Identity providers and sign-in security settings apply to the whole installation.
  Per-tenant identity providers are planned.

### 10.11 Staged rollouts of a group's configuration

A group deploy gives every device in the group the new configuration at once. A **staged
rollout** gives it to a share of the devices first, and to the rest only when they took it well
(ADR-0160). Start one on the group's page with **Start staged rollout**:

- **Stages**: the share of the group's devices each stage reaches, and how long to wait
  (soak) after the stage's devices applied the change. The default is a 10% canary with a
  30-minute soak, then everyone. The same devices are in the first stage if you raise its
  share.
- **Failures allowed**: how many devices may fail before the rollout pauses. A device fails
  when applying the version fails, when it rolls the change back because it lost Central
  (commit-confirmed), or when its configuration does not validate.

Each stage waits until all its devices have reported. A device that is offline holds its
stage. The page shows the stage, each device's outcome and the reason for a pause. **Pause**,
**Resume** and **Cancel rollout** act at once. Devices that already got the new version keep
it; to undo it, deploy the previous version again. While a rollout is active, group deploys to
that group are refused.

### 10.12 Object libraries shared by policy packages

Objects that several policy packages need, such as the corporate DNS servers, the management
networks or the internal applications, can be kept once in an **object library**
(**Configuration → Object libraries**, ADR-0161). A library holds `address_objects`,
`service_objects`, `app_objects` and `schedules` in the same format as a package. Tick the
libraries a package uses in the package editor; its rules can then name their objects.

- An object the package defines itself takes precedence over a library object with the same
  name.
- Two libraries that define the same name cannot be used by one package: Central refuses to
  save it and names both.
- An edit to a library is checked against every package that uses it. If a rule would lose
  its object, the edit is refused and the package is named.
- Library changes reach the devices at their next deploy or staged rollout, like package
  changes.
- A library that a package uses cannot be deleted.

### 10.13 Editing a policy package with forms

**Configuration → Policy packages → Edit policy** opens a package in the same rule, zone,
object, NAT and WAN route pages as the appliance (ADR-0162). Pick the template whose
interfaces and WAN links the zone and route editors should offer. Each save stores a new
revision of the package and is validated with its object libraries. If someone else saved
the package after you opened it, your save is refused: reload the page and make the change
again. Deploy the group, or start a staged rollout, to send the change to the devices.

### 10.14 Confirming your identity for sensitive changes

Some changes in Central need a recent sign-in (ADR-0159):

- a rollout that allows a **downgrade** (`allow_downgrade`);
- creating an **API token**;
- adding, changing or removing an **identity provider** (OIDC or SAML).

If you signed in more than five minutes ago, Central asks you to confirm it's you, then makes
the change:

- **A local account** enters its password, and its authenticator code if it has one. It can
  use a security key or a passkey instead.
- **An account of an identity provider** chooses **Sign in again**, signs in at the provider
  and repeats the change. A sign-in that the provider completes on its own, without asking,
  does not count as a recent one.

Reading is never asked. **API tokens** are not asked either: a script with an administrator's
token works as before, and each use is in the audit log. API clients that use a browser session
get `403 auth.reauth_required`, with the methods in `reauth_methods`. They confirm with
`POST /api/v1/auth/reauth` and send the request again.

### 10.15 Gencore Central: fleet reports, alert rules, flow sources and sign-in

- **Fleet reports** (Central › Reports): the appliance reports of 9.8 for the whole fleet, a
  group or chosen appliances, with an *Appliances* section that compares sites. Download them as
  PDF or CSV for any day, week or month, or have them mailed on a schedule, in the report's
  time zone, through Central's email channels.
- **Alert rules** (Central › Alerts › Rules): build a condition from a form (measure, filters,
  time window and threshold), per appliance, per client or fleet-wide. For example: a client
  downloads more than 5 GB in an hour, a site has no traffic for 30 minutes, guests use
  BitTorrent, or the server network draws critical IDS alerts.
- **Unusual traffic** (an alert rule of that kind): alerts when a measure is far from what is
  usual at the same time of the week or day, for example a client downloading several times its
  usual amount, or a branch going quiet during working hours. Each window is compared with the
  same window in the last weeks or days, and the alert says what was usual. A subject needs
  history first: traffic in at least half of the windows compared (two of the default four
  weeks).
- **Flow sources** (Central › Flow sources): Central collects NetFlow v5/v9, IPFIX and sFlow from
  your routers and switches, scales sampled counters back up, and names interfaces from a table
  or over SNMP (v2c or v3). Each source shows its traffic per interface and its top
  conversations. Only registered sources are accepted; unknown senders are listed so you can add
  them with one click. Off until the collector ports are set on Central (`central/README.md`).
  Not yet tested with a real router.
- **Sign-in providers** (Central › Sign-in providers): Central's SAML key can be replaced in three
  steps without breaking sign-in. Administrators can admit only security keys that prove their
  model against the FIDO Alliance's metadata, optionally only listed models; keys of a model
  later reported compromised stop working.

### 10.16 Gencore Central: IPDR for a fleet and for other vendors' routers

Central has the same IPDR pages as the appliance (9.6), over all appliances and routers of the
tenant. Administrators find them under **IPDR**; users with the role *ipdr* sign in at
`https://<central>/ipdr/login`. The cases are kept in Central's database.

**IPDR › Routers** adds routers of other makers, whose records are then searched like an
appliance's:

1. **Add a router**: its name, the addresses it sends from, and what it provides.
2. **Configuration** shows what to enter on the router and on FreeRADIUS. Replace the marked
   passwords.
3. The list shows when the last translation and login arrived, and messages that could not be
   read. Senders that are not set up are listed at the bottom.

What each router can provide:

| Router | NAT log | Logins |
| --- | --- | --- |
| MikroTik | Firewall log over syslog (only the start of a connection), or IPFIX with NAT events | Read from the router every minute (PPP users, DHCP leases), or RADIUS accounting |
| Juniper | Syslog: sessions, port blocks, deterministic NAT | RADIUS accounting |
| Others | IPFIX or NetFlow v9 with NAT events (RFC 8158) | RADIUS accounting |

When one device logs the users in and another translates them, set **Translated by** on the
access server.

Notes:

- The receivers are off until their ports are set on Central (`central/README.md`). Syslog
  messages can be forged and, over UDP, lost: use TCP where the router can, and let only your
  routers reach the ports.
- Use the encrypted API (api-ssl) for MikroTik. Central remembers the router's certificate at
  the first contact and refuses another one until you accept it. RouterOS 6.43 or later.
- Logging every connection costs a MikroTik processor time: watch its load. IPFIX costs less.
- Records of a deleted router stay searchable.
- Tested with recorded message formats and simulated routers, **not yet with real ones**: check
  a few answers against a connection you made yourself before you rely on them.

## 11. Troubleshooting

| Symptom | Check |
| --- | --- |
| The installer stops at "VPP has no port 'lan'" | Wrong PCI address, or the IOMMU is off: enable VT-d in the BIOS, reboot, run the installer again. `dmesg \| grep -i vfio` |
| Clients have no Internet | Their gateway must be the firewall's LAN address. **System › Overview** all OK? **Policy › Firewall rules**: does "LAN to Internet" get hits? Ping the ISP gateway from the appliance: `sudo ip netns exec dataplane ping <gateway>` |
| The web page does not open | Use the management address; `sudo systemctl status gencore-agent`; port 443 open in any firewall between you and the appliance |
| No connections in Sessions | Wait two minutes after the traffic. **System › Overview**: telemetry OK? `systemctl status clickhouse-server` |
| Inspection shows "Suricata is not passing traffic" | `sudo systemctl status gencore-suricata`, `journalctl -u gencore-suricata` |
| The rule feed shows an error | The appliance needs HTTPS access to rules.emergingthreats.net. "not enough memory": select fewer categories in the profile, or add memory |
| A change broke access | Wait for commit-confirmed to roll back, or log in from the console and run `sudo gencore-agent` commands from section 13 |
| The agent logs "privd: ... denied" or "permission denied" | The agent runs as the user `gencore-agent` and asks `gencore-privd` for privileged steps; privd refuses anything outside its fixed lists. `journalctl -u gencore-privd`. To check whether privilege separation is the cause, set `AGENT_PRIVSEP=off` in `/etc/gencore/install.conf` and run `install.sh --upgrade` (the agent then runs as root), and report the messages to support |

Logs:

```sh
journalctl -u gencore-agent -f        # the agent
journalctl -u vpp                     # the data plane
journalctl -u gencore-suricata        # Suricata
journalctl -u gencore-capd            # the packet capture writer
journalctl -u gencore-privd           # the agent's privileged helper
sudo vppctl show interface            # data ports and counters
```

## 12. Current limits

Known limits of this release, with work planned:

- **The captive portal is plain HTTP** (7.5), and phones find it through their connectivity
  check, not through DHCP option 114. Both wait for the appliance to hold a publicly trusted
  certificate. Sign-ins end after their set length, not when a device goes quiet.

- **TLS inspection** (7.6) passes decrypted traffic to the IDS/IPS just after each exchange,
  not inline: a drop rule ends the connection after the request that matched. Not with the
  memif IPS transport. Its throughput was measured on a lab virtual machine only.

- **The rule shown for a connection is found by matching it against the firewall rules in force
  when its record arrived.** A connection that started just before a rule change can show the new
  rule. For rules with applications, the connection is shown under the rule that applies without
  the application condition.
- **NAT log**: connections in the first 20 seconds after the data plane starts may lack their
  translation, until the data plane has sent its record formats. The destination of a translation
  is filled in from the session history, so it appears about two minutes after the connection.
- **IPDR** (9.6): each node of a high-availability pair holds only its own records. Cases are not
  in the configuration backup but in the archive. Other vendors' routers (10.16) were tested with
  simulated routers only.
- **IPv6 inspection**: application identification, application and web-category blocking,
  bandwidth limits, attack inspection (IDS/IPS), alert blocks, capture, queues and live
  client rates cover IPv6. Multi-WAN covers IPv6 when the LANs' IPv6 prefix is set (6.2).
  The link prefixes are then static: if an ISP changes a delegated prefix, change it in the
  configuration. Health checks ping over IPv4, so a link whose IPv6 alone fails keeps
  carrying IPv6. An ICMPv6 error a LAN host sends to the Internet may leave by another link
  than the connection it is about. A queue for users, and a
  limit per user, know users by their IPv4 logins.
- **VPN**: IPsec site-to-site with pre-shared keys or certificates, without revocation checks
  (see 6.4 for its limits). IPsec remote access
  authenticates users by password (EAP-MSCHAPv2) against the users on the VPN page; RADIUS and
  certificates come later. WireGuard peers are entered as IP addresses, not DNS names.
  The OpenVPN server carries IPv4 only (a full tunnel blocks the clients' IPv6), runs one
  server per appliance, and has no client certificates or fixed addresses per user yet.
- **Bonds** (LACP, active-backup, static) are tested with the data plane but not yet against a
  physical switch. **Bridges** do not run the spanning tree protocol. Traffic between two ports
  of one bridge is filtered only on a filtering bridge, and is neither inspected nor recorded as
  flows.
- **Dynamic routing** (BGP, OSPF) runs in the default routing table only. A zone that learns
  more than 1000 networks is treated as owning every address no other zone has.
- **High availability** (6.5) is active/passive with two nodes. Connections and their NAT
  sessions are carried over with firewall engine v2 only (7.7). A pair was tested on lab
  virtual machines, not yet on VMware or on hardware.
- **Updates** of a server installed on Debian run from its command line (10.5); appliances
  installed from the GencoreOS image update from System › Updates.
- Packet capture (8.4) keeps connections of allow rules only.
- **NAT64** (7.4) needs firewall engine v1.
- **Application recognition** has a memory budget: an eighth of the machine's memory, at least
  256 MB and at most 4 GB. When a flood of new connections uses it up, new connections still pass
  but are not recognised, so application rules do not apply to them, until memory is freed. The
  data plane's error counter "nDPI memory budget used up" shows it (10.1).
- **Bandwidth limits** (7.3) drop what exceeds the limit rather than queueing it. Over the
  Internet a TCP connection reaches 90–97% of its limit; between local networks with very short
  round trips (about 1 ms or less), a single TCP connection may reach only half to two thirds of
  it. Shaping (7.3) on the Internet link queues instead of dropping.
- Throughput figures in 2.1 are from virtual machines; your hardware will differ.

## 13. Command reference

```sh
sudo systemctl status vpp gencore-agent gencore-suricata clickhouse-server
sudo systemctl restart gencore-agent        # the agent (traffic keeps flowing)
sudo systemctl restart vpp                  # the data plane (traffic stops for ~30 s)
sudo vppctl show interface                  # ports, counters
sudo vppctl show gsteer                     # inspection steering, counters
sudo vppctl show gdpi summary               # applications recognised
clickhouse-client -q "SELECT count() FROM gencore.sessions WHERE start_ts > now() - INTERVAL 1 HOUR"
clickhouse-client -q "SELECT ts, event, IPv6NumToString(src_addr), src_port FROM gencore.nat_events
  WHERE nat_src_addr = toIPv6('203.0.113.2') AND nat_src_port = 40000 ORDER BY ts"   # NAT log by hand
sudo gencore-agent backup -config /etc/gencore/agent.json -include-history -out /root/backup.tar.gz
sudo gencore-agent set-password -config /etc/gencore/agent.json admin   # reset a password
sudo gencore-agent support-bundle -config /etc/gencore/agent.json   # support bundle without the web UI (10.6)
sudo ./install.sh --upgrade                 # update, from the new bundle's directory (10.5)
sudo gencore-rollback                       # undo the last update (10.5)
cat /sys/devices/system/cpu/isolated        # the data plane's isolated worker CPUs
```

Files:

| Path | Contents |
| --- | --- |
| `/etc/gencore/agent.json` | agent settings (ports, database, certificates) |
| `/var/lib/gencore-agent/` | configuration history, accounts, keys |
| `/etc/vpp/startup.conf` | data plane settings (written by the installer) |
| `/etc/gencore/install.conf` | the installer's settings, kept for updates (no password) |
| `/var/lib/gencore/upgrade/` | the releases saved before the last two updates |
| `/etc/default/grub.d/90-gencore-isolation.cfg` | the CPU isolation's kernel arguments |
| `/var/lib/gencore/suricata/rules/local.rules` | your own Suricata rules |
| `/var/lib/clickhouse/` | the connection history |
