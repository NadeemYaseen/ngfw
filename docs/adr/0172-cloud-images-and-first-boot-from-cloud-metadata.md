# ADR-0172: Cloud images and first boot from cloud metadata

- Status: accepted
- Date: 2026-12-28
- Deciders: Gencore (product owner), Claude (implementation)

## Context

OS-09 asks for public-cloud images with a first-boot bootstrap. OPEN-Q11 asked only *when*
(GA or later). Industry practice settles that NGFWs ship cloud images:

- FortiGate-VM, PAN-OS VM-Series, Check Point CloudGuard and VyOS are on AWS, Azure and GCP.

GencoreOS already has one first boot for every machine (ADR-0063):

- it reads answers (`gencore/install.conf` on the ESP: the ISO installer's, ADR-0086), or it
  takes default port roles in PCI order;
- then it runs `install.sh --firstboot`.

A cloud machine has no ESP answers and no console operator. Its settings are in the cloud's
metadata service: user data, the instance's identity and each NIC's private address.

There are three differences from an on-premises VM:

1. **Port roles and addresses.** A cloud NIC has a fixed private address in its subnet, given
   by the cloud. The on-premises defaults (LAN 192.168.1.1/24) are wrong there. DHCP on every
   data port would give one default route per port: VPP's DHCP client installs one from each
   lease, so traffic would be shared between WAN and LAN.
2. **No safe first login.** On premises the first web login chooses the admin password. A
   cloud management address can be reachable from the Internet, so whoever logs in first
   would own the appliance.
3. **No IOMMU.** EC2 and GCE give no virtual IOMMU. vfio-pci then needs its no-IOMMU mode,
   which `install.sh` already uses when no IOMMU is active.

The drivers are in the build:

- the dpdk plugin built by CI has `net_ena` (AWS), `net_gve` (GCP's gVNIC), `net_virtio`
  (GCP's virtio-net) and `net_netvsc` (Azure);
- the Debian kernel has `ena`, `gve` and `virtio_net`;
- the initrd has NVMe (the root disk on EC2 Nitro).

## Decision

### 1. A Gencore bootstrap, not cloud-init

`gencore-agent cloud-answers -out <file>` (Go, standard library only) writes the same
`install.conf` answers the ISO installer writes. `gencore-firstboot` runs it when the ESP has
no answers. When it finds no cloud, the default roles apply as before.

cloud-init is not used:

- it is a generic Python agent that reconfigures the host on every boot;
- the GencoreOS root is read-only and configured by the agent;
- FortiGate and PAN-OS also read their own bootstrap from user data;
- one answer format keeps one first-boot path under test (ADR-0063).

### 2. Sources, in order

Each source is tried only when it is plausible, so an on-premises machine never waits on
metadata.

- **NoCloud seed.** A filesystem labelled `cidata` or `CIDATA` (vfat or ISO 9660) with
  `user-data` and `meta-data`. It is used by OpenStack, Proxmox, KVM and local tests.
  `meta-data`'s `instance-id` and `local-hostname` are read as plain `key: value` lines.
- **AWS.** Tried when the DMI system or board vendor is `Amazon EC2`, or `product_uuid`
  starts with `ec2`. It uses IMDSv2 only, with a session token:
  - the instance ID and local host name;
  - the user data;
  - each NIC's MAC, device number, first private IPv4 address and subnet CIDR.
- **GCP.** Tried when the DMI product is `Google Compute Engine`. It uses the
  `computeMetadata/v1` service with `Metadata-Flavor: Google`:
  - the instance ID and host name;
  - the `user-data` attribute;
  - the network interfaces: MAC, IP, subnet mask and gateway, in nic0, nic1… order.
- **Azure: not yet.** Its NICs are VMBus devices, not PCI: the data plane needs netvsc
  through `uio_hv_generic`, and the provisioning must report ready to the wire server. Both
  are open items of OS-09, and no Azure image is built. The bootstrap refuses an Azure machine
  with a message, rather than half-configuring it.

The metadata service is retried for up to 60 seconds, because the management lease can still
be on its way. A source that is plausible but fails stops first boot with the reason on the
console. It does not fall back to defaults that would be wrong for the cloud.

### 3. The answers

User data is `install.conf` lines: the keys of the ISO installer's `auto.conf`, for example
`ADMIN_PASSWORD`, `IPS_MODE` and `CLICKHOUSE`. It may be gzip-compressed (AWS allows that), and
at most 64 KiB is read. `#cloud-config` and other cloud-init formats are refused by name.
Keys given in the user data win over the derived ones below.

| Answer | AWS and GCP | NoCloud |
| --- | --- | --- |
| Management | device 0 (nic0), DHCP, stays with Linux | the first port in PCI order |
| WAN | device 1: its private address and subnet, static, with the subnet's router as `WAN_GATEWAY` (AWS: the subnet's base + 1; GCP: the metadata's gateway) | the second port, DHCP |
| LAN | device 2: its private address and subnet, static | the third port, the user data's `LAN_ADDRESS`, else 192.168.1.1/24 |
| DMZ | device 3 when there is one, static the same way | the fourth port, when present |
| `HOSTNAME_FW` | the metadata host name's first label, made valid | `local-hostname` |
| `NTP_SERVERS` | AWS 169.254.169.123, GCP metadata.google.internal | – |
| `ADMIN_PASSWORD` | the user data's, else the instance ID | the user data's, else the instance ID |

NICs are matched to PCI functions by MAC address, not by PCI order.

The instance ID as the first password follows FortiGate-VM practice. It is unique per machine,
not a universal default (ADR-0063, PSTI and SB-327 allow per-device passwords). Only someone
with access to the cloud account sees it. The guide tells the operator to change it at once.

### 4. Images

`os/export-image.sh --cloud` writes images of the same A/B disk:

- **AWS:** `gencoreos-<version>-aws.vmdk` (stream-optimised), for `aws ec2 import-snapshot`
  and `register-image --boot-mode uefi --ena-support`;
- **GCP:** `gencoreos-<version>-gcp.tar.gz` (`disk.raw`, GNU tar, sparse), for `gcloud compute
  images create` with the `UEFI_COMPATIBLE`, `GVNIC` and `MULTI_IP_SUBNET` guest OS features.

One image serves both clouds and on-premises machines: the kernel, the console on ttyS0 and
the drivers are already in it.

### 5. What the operator sets in the cloud (documented in the guide)

- At least three NICs, each in its own subnet. On GCP, each NIC is in its own VPC network.
- Source/destination checking off on the WAN and LAN NICs (AWS), or IP forwarding on (GCP).
- The LAN subnets' route tables point at the LAN NIC.

### 6. Data ports without an IOMMU: AF_XDP

AWS and GCP instances have no IOMMU that a guest can use, so vfio-pci cannot take their NICs.
vfio's no-IOMMU mode would, but Debian's kernel is built without it (`CONFIG_VFIO_NOIOMMU` is
not set). On such a machine VPP takes the data ports with **AF_XDP** instead. The NICs stay on
the kernel's driver (ena, gve, virtio_net). VPP reads and writes their queues through AF_XDP
sockets, with its own graph above them as before.

- `install.sh` chooses it when the machine is virtual and has no active IOMMU, although the
  kernel command line asks for one. `PORT_DRIVER=af_xdp` forces it; `PORT_DRIVER=dpdk` forbids
  it. A server without an IOMMU still stops with the advice to enable it.
- In AF_XDP mode the installer writes no `dpdk` section, disables the DPDK plugin and enables
  `af_xdp_plugin.so`. It gives a port bound to vfio-pci by an earlier installation back to its
  kernel driver.
- The agent's ports become `{"host": "<kernel interface>", "driver": "af_xdp"}`. The renderer
  creates them (`af_xdp_create_v4`, every receive queue, mode auto) and reads them back by
  their device class.
- A drop-in for `vpp.service` readies each kernel interface before VPP starts:
  - it detaches an XDP program a stopped VPP left behind;
  - it brings the link up;
  - it turns off the kernel's IPv6 on the port, which would otherwise speak with VPP's MAC.

  The agent runs without `CAP_NET_ADMIN` (ADR-0165), so it only checks this.
- The MTU is at most 1500: a frame is one VPP buffer. The renderer refuses a larger one
  (`dataplane.xdp_mtu`). AWS and GCP use 1500 or less between subnets and to the Internet
  anyway.
- VPP patch 0019: a failed AF_XDP create no longer crashes VPP. It used to roll back by
  deleting an interface registered in the same barrier.

The packet rate is below DPDK's. The kernel driver handles the interrupts and the queue rings,
and the copy mode some drivers fall back to costs one copy per packet. Our performance
commitments (`04-performance-targets.md`) are for DPDK on an IOMMU; a cloud instance gets no
number until it is measured.

## Alternatives considered

- **cloud-init.** Rejected for the reasons in §1. VyOS uses it, but VyOS's configuration is a
  file cloud-init can write; ours is the agent's committed document.
- **DHCP on every data port.** VPP's DHCP client always installs a default route from the
  lease, so the LAN lease would add a second one. Changing that needs a VPP patch. DHCP on the
  WAN alone would work on AWS, but GCP leases a /32 with a router outside it. The static
  addresses from the metadata are exact, and the cloud never changes a NIC's private address
  while the NIC exists.
- **No admin password until the first web login, as on premises.** Rejected: a management
  address reachable from the Internet would hand the appliance to whoever comes first.
- **Images per cloud, with different contents.** Rejected: one disk keeps one image under test.
- **Our own kernel with `CONFIG_VFIO_NOIOMMU`, then DPDK.** Rejected:
  - we would build, sign (Secure Boot) and patch a kernel of our own, instead of taking
    Debian's security updates;
  - no-IOMMU mode taints the kernel and lets the NIC write anywhere in memory.
- **DPDK's AF_XDP driver.** The same kernel path under one more layer. VPP's own plugin has
  an API the agent can drive per port.
- **af_packet.** Copies every packet through the kernel's socket layer; much slower than
  AF_XDP.
- **igb_uio or uio_pci_generic.** igb_uio is out of tree. uio_pci_generic has no MSI-X, which
  ENA and gVNIC need. Both give the device unchecked DMA, like no-IOMMU mode.

## Consequences

- `gencore-firstboot` calls `gencore-agent cloud-answers` when the ESP has no answers.
- Cloud first boot is tested on QEMU with an emulated EC2 metadata service (DMI vendor set,
  the service on 169.254.169.254) and with a NoCloud seed; its data ports run AF_XDP on
  virtio_net. Real AWS and GCP runs need accounts and stay unverified until then, as do
  AF_XDP on ENA and gVNIC and its packet rate there.
- The agent and the renderer handle AF_XDP ports. `TestLiveAFXDP` checks one on the dev VPP:
  traffic both ways, read-back and removal.
- Azure stays open (§2): netvsc binding, the ready report, and a fixed VHD image.
- OPEN-Q11 is answered by this ADR. Marketplace listings need the owner's accounts and stay
  with the owner.
