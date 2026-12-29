package hwprofile

import "testing"

func TestLookupNIC(t *testing.T) {
	for _, c := range []struct {
		dev     NetDevice
		binding Binding
		family  string
	}{
		{NetDevice{PCI: "0000:3b:00.0", Driver: "ice", Vendor: vendorIntel}, BindVFIO, "ice"},
		// ConnectX stays on its kernel driver: DPDK's mlx5 shares it.
		{NetDevice{PCI: "0000:af:00.0", Driver: "mlx5_core", Vendor: vendorMellanox}, BindKernel, "mlx5_core"},
		// Already on vfio-pci from an earlier installation: known by its vendor.
		{NetDevice{PCI: "0000:0b:00.0", Driver: "vfio-pci", Vendor: vendorVMware}, BindVFIO, "vmxnet3"},
		{NetDevice{PCI: "0000:00:03.0", Driver: "virtio-pci", Vendor: vendorRedHat}, BindVFIO, "virtio-pci"},
		// No DPDK driver in the build: AF_XDP on the kernel driver.
		{NetDevice{PCI: "0000:02:00.0", Driver: "tg3", Vendor: "14e4"}, BindAFXDP, ""},
		// On vfio-pci with a vendor of several families: still a vfio-pci port, family unknown.
		{NetDevice{PCI: "0000:04:00.0", Driver: "vfio-pci", Vendor: vendorIntel}, BindVFIO, ""},
	} {
		got := LookupNIC(c.dev)
		name := ""
		if got.Family != nil {
			name = got.Family.KernelDriver
		}
		if got.Binding != c.binding || name != c.family {
			t.Errorf("%s (%s): binding %s family %q, want %s %q", c.dev.PCI, c.dev.Driver, got.Binding, name, c.binding, c.family)
		}
	}
}

func TestNICMatrixConsistent(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range NICFamilies() {
		if seen[f.KernelDriver] {
			t.Errorf("%s twice", f.KernelDriver)
		}
		seen[f.KernelDriver] = true
		if f.Validation != Fallback && f.DPDKDriver == "" {
			t.Errorf("%s: a supported family needs its DPDK driver", f.KernelDriver)
		}
		if f.Binding == BindKernel && f.KernelDriver != "mlx5_core" && f.Validation != Fallback {
			t.Errorf("%s: only mlx5 shares a port with its kernel driver", f.KernelDriver)
		}
	}
}
