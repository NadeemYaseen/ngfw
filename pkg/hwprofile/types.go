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
	ID      int  `json:"id"`
	Core    int  `json:"core"`   // physical core id
	Socket  int  `json:"socket"` // physical package
	Node    int  `json:"node"`   // NUMA node (cpuN/nodeK in sysfs; the package when absent)
	Sibling bool `json:"sibling"`
}

// NetDevice is a PCI network device candidate for the data plane.
type NetDevice struct {
	PCI       string `json:"pci"`    // 0000:3b:00.0
	Driver    string `json:"driver"` // current kernel driver (ice, i40e, mlx5_core, virtio-pci...)
	Vendor    string `json:"vendor"` // 8086, 15b3, 1af4
	DeviceID  string `json:"device_id"`
	NUMANode  int    `json:"numa_node"`
	IfName    string `json:"if_name"` // kernel name if bound to a netdev
	MAC       string `json:"mac"`
	MaxQueues int    `json:"max_queues"` // from channels (combined); 0 if unknown
}

// Inventory is what was detected on the box.
type Inventory struct {
	CPUs       []CPU       `json:"cpus"`
	MemoryMB   int         `json:"memory_mb"`
	HugepageKB int         `json:"hugepage_kb"` // size of hugepages the kernel supports best (1048576 or 2048)
	Devices    []NetDevice `json:"devices"`
	Virtual    bool        `json:"virtual"` // hypervisor detected
}

// Plan is the resulting resource split.
type Plan struct {
	Tier            Tier  `json:"tier"`
	MainCore        int   `json:"main_core"`
	VPPWorkers      []int `json:"vpp_workers"`
	SuricataWorkers []int `json:"suricata_workers"`
	// SuricataShared: Suricata runs on the housekeeping CPUs, not pinned (IDS-01, ADR-0084).
	SuricataShared bool  `json:"suricata_shared"`
	ServiceCores   []int `json:"service_cores"`
	// Isolate and KernelArgs: the worker CPUs' isolation (ADR-0053); NUMANode: the ports' node.
	Isolate        bool         `json:"isolate"`
	KernelArgs     string       `json:"kernel_args,omitempty"`
	NUMANode       int          `json:"numa_node"`
	HugepageMB     int          `json:"hugepage_mb"` // total hugepage memory to reserve for VPP
	HugepageSizeKB int          `json:"hugepage_size_kb"`
	RunClickHouse  bool         `json:"run_clickhouse"`
	Devices        []DevicePlan `json:"devices"`
	Warnings       []string     `json:"warnings"`
}

// DevicePlan is one NIC with its queue counts (RSS queues == VPP workers unless capped).
type DevicePlan struct {
	PCI      string `json:"pci"`
	Driver   string `json:"driver"` // vpp driver choice: dpdk, rdma, af_xdp, virtio
	RxQueues int    `json:"rx_queues"`
	TxQueues int    `json:"tx_queues"`
}
