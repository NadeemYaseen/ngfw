package hwprofile

// Tier is the product tier (docs/plan/00-vision-and-scope.md).
type Tier string

const (
	TierEdge       Tier = "edge"       // 4–8 cores, 16 GB
	TierEnterprise Tier = "enterprise" // 16–32 cores, 64 GB
	TierDatacenter Tier = "datacenter" // 32+ cores, 128+ GB
	TierVirtual    Tier = "virtual"    // VM/cloud, NIC-bound
)

// CPU describes one logical CPU.
type CPU struct {
	ID      int
	Core    int // physical core id
	Socket  int // NUMA node / package
	Sibling bool
}

// NetDevice is a PCI network device candidate for the data plane.
type NetDevice struct {
	PCI       string // 0000:3b:00.0
	Driver    string // current kernel driver (ice, i40e, mlx5_core, virtio-pci...)
	Vendor    string // 8086, 15b3, 1af4
	DeviceID  string
	NUMANode  int
	IfName    string // kernel name if bound to a netdev
	MAC       string
	MaxQueues int // from channels (combined); 0 if unknown
}

// Inventory is what was detected on the box.
type Inventory struct {
	CPUs       []CPU
	MemoryMB   int
	HugepageKB int // size of hugepages the kernel supports best (1048576 or 2048)
	Devices    []NetDevice
	Virtual    bool // hypervisor detected
}

// Plan is the resulting resource split.
type Plan struct {
	Tier            Tier
	MainCore        int
	VPPWorkers      []int
	SuricataWorkers []int
	ServiceCores    []int
	HugepageMB      int // total hugepage memory to reserve for VPP
	HugepageSizeKB  int
	RunClickHouse   bool
	Devices         []DevicePlan
	Warnings        []string
}

// DevicePlan is one NIC with its queue counts (RSS queues == VPP workers unless capped).
type DevicePlan struct {
	PCI      string
	Driver   string // vpp driver choice: dpdk, rdma, af_xdp, virtio
	RxQueues int
	TxQueues int
}
