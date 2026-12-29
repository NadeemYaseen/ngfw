package hwprofile

import "sort"

// NIC support (OS-07, ADR-0179). The data plane takes its ports through DPDK. Most of DPDK's
// drivers need the port bound to vfio-pci. NVIDIA/Mellanox ConnectX ports are the exception:
// DPDK's mlx5 driver works beside the kernel's mlx5_core over the verbs interface, so the port
// stays on its kernel driver. A port whose card has no DPDK driver in the build can still run
// on its kernel driver through VPP's AF_XDP, at a lower packet rate.

// Binding says how a port is given to the data plane.
type Binding string

const (
	// BindVFIO: the installer binds the port to vfio-pci (needs an active IOMMU).
	BindVFIO Binding = "vfio-pci"
	// BindKernel: the port stays on its kernel driver; DPDK's driver shares it (mlx5).
	BindKernel Binding = "kernel"
	// BindAFXDP: no DPDK driver; VPP's AF_XDP on the kernel driver.
	BindAFXDP Binding = "af_xdp"
)

// Validation is how far Gencore has tested a NIC family.
type Validation string

const (
	// Validated: Gencore runs the product's tests on it (lab or CI).
	Validated Validation = "validated"
	// Supported: DPDK's driver is in the build; Gencore has not tested the card yet.
	Supported Validation = "supported"
	// Fallback: no DPDK driver; AF_XDP only.
	Fallback Validation = "fallback"
)

// NICFamily is one row of the NIC driver matrix, keyed by the kernel driver Linux binds the card
// to.
type NICFamily struct {
	KernelDriver string     `json:"kernel_driver"`
	Cards        string     `json:"cards"`
	DPDKDriver   string     `json:"dpdk_driver,omitempty"`
	Binding      Binding    `json:"binding"`
	Validation   Validation `json:"validation"`
	Notes        string     `json:"notes,omitempty"`
}

// nicMatrix lists the families whose DPDK driver is in the data plane's build (dataplane
// VERSIONS; checked in dpdk_plugin.so 2026-12-29). Validated means a Gencore test ran on it.
var nicMatrix = []NICFamily{
	{"ice", "Intel E810 (100/25/10G)", "net_ice", BindVFIO, Supported, "needs the card's DDP package; firmware per Intel's DPDK compatibility table"},
	{"i40e", "Intel X710, XL710, XXV710 (40/25/10G)", "net_i40e", BindVFIO, Supported, ""},
	{"ixgbe", "Intel 82599, X520, X540, X550 (10G)", "net_ixgbe", BindVFIO, Supported, ""},
	{"igb", "Intel I350, I210, 82576 (1G)", "net_e1000_igb", BindVFIO, Supported, ""},
	{"igc", "Intel I225, I226 (2.5G)", "net_igc", BindVFIO, Supported, ""},
	{"iavf", "Intel E810/X710 virtual functions (SR-IOV)", "net_iavf", BindVFIO, Supported, "the physical function stays with the host"},
	{"mlx5_core", "NVIDIA/Mellanox ConnectX-4 Lx to ConnectX-7, BlueField", "net_mlx5", BindKernel, Supported, "the port stays on mlx5_core; DPDK uses it through verbs (ib_uverbs, mlx5_ib); no IOMMU needed"},
	{"bnxt_en", "Broadcom NetXtreme-E (BCM573xx, BCM574xx)", "net_bnxt", BindVFIO, Supported, ""},
	{"ena", "AWS Elastic Network Adapter", "net_ena", BindVFIO, Supported, "AWS instances; without a virtual IOMMU the installer uses AF_XDP"},
	{"virtio-pci", "virtio-net (KVM, QEMU, Proxmox, GCP)", "net_virtio", BindVFIO, Validated, "CI live tests and the KVM lab; without a virtual IOMMU the installer uses AF_XDP"},
	{"vmxnet3", "VMware VMXNET3", "net_vmxnet3", BindVFIO, Validated, "the customer's VMware site and the lab's VMware profile (QA-04)"},
	{"hv_netvsc", "Microsoft Hyper-V and Azure synthetic NIC", "net_netvsc", BindKernel, Fallback, "a VMBus device, not PCI: not yet supported by the installer (OS-09)"},
}

// NICFamilies returns the matrix, sorted by kernel driver.
func NICFamilies() []NICFamily {
	out := append([]NICFamily(nil), nicMatrix...)
	sort.Slice(out, func(i, j int) bool { return out[i].KernelDriver < out[j].KernelDriver })
	return out
}

// NICSupport is what the matrix says about one detected port.
type NICSupport struct {
	Device NetDevice  `json:"device"`
	Family *NICFamily `json:"family,omitempty"`
	// Binding is how the installer gives the port to the data plane.
	Binding Binding `json:"binding"`
}

// LookupNIC finds the family of a detected port by its current kernel driver. A port already
// on vfio-pci (from an earlier installation) stays a vfio-pci port; its kernel driver is no
// longer visible, so its family is known only where its vendor has one (virtio, VMXNET3, ENA).
// A port the matrix does not know runs with AF_XDP.
func LookupNIC(d NetDevice) NICSupport {
	drv := d.Driver
	if drv == "vfio-pci" {
		drv = driverByVendor[d.Vendor]
	}
	for i := range nicMatrix {
		if nicMatrix[i].KernelDriver == drv {
			f := nicMatrix[i]
			return NICSupport{Device: d, Family: &f, Binding: f.Binding}
		}
	}
	if d.Driver == "vfio-pci" {
		return NICSupport{Device: d, Binding: BindVFIO}
	}
	return NICSupport{Device: d, Binding: BindAFXDP}
}

// driverByVendor names the usual kernel driver of a vendor whose port is already on vfio-pci,
// where one driver covers the vendor's data-plane cards.
var driverByVendor = map[string]string{
	vendorRedHat: "virtio-pci",
	vendorVMware: "vmxnet3",
	vendorAmazon: "ena",
}
