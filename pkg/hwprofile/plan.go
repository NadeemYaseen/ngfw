package hwprofile

import (
	"errors"
	"fmt"
	"slices"
	"sort"
)

// Known PCI vendor ids.
const (
	vendorIntel    = "8086"
	vendorMellanox = "15b3"
	vendorRedHat   = "1af4" // virtio
	vendorAmazon   = "1d0f" // ENA
	vendorVMware   = "15ad"
)

// ErrTooFewCPUs is returned when the box cannot host the data plane.
var ErrTooFewCPUs = errors.New("hwprofile: at least 2 logical CPUs are required")

// ChooseTier picks a tier from the inventory when the operator did not set one.
func ChooseTier(inv Inventory) Tier {
	switch {
	case inv.Virtual:
		return TierVirtual
	case len(inv.CPUs) >= 32 && inv.MemoryMB >= 120*1024:
		return TierDatacenter
	case len(inv.CPUs) >= 16 && inv.MemoryMB >= 48*1024:
		return TierEnterprise
	default:
		return TierEdge
	}
}

// tierDefaults are a tier's resource defaults (ADR-0084): the placement itself is
// EditionLayout's.
type tierDefaults struct {
	workerShare float64 // of the physical cores on the ports' node; 0: DefaultWorkers
	clickhouse  bool
}

func defaultsOf(t Tier) tierDefaults {
	switch t {
	case TierDatacenter:
		return tierDefaults{workerShare: 0.45, clickhouse: true}
	case TierEnterprise:
		return tierDefaults{workerShare: 0.40, clickhouse: true}
	default: // edge, virtual: the counts measured since 0.0.1
		return tierDefaults{}
	}
}

// maxDefaultWorkers caps the tier default until PERF-02 measures larger counts (ADR-0084).
const maxDefaultWorkers = 16

// minClickHouseMB is the memory below which ClickHouse does not run beside the data plane on a
// small tier (the installer warns at the same point).
const minClickHouseMB = 15000

// RunClickHouse reports whether a local ClickHouse fits on the machine: the tier's flag, or
// enough memory (ADR-0084; first boot's default, ADR-0087).
func RunClickHouse(inv Inventory, t Tier) bool {
	return defaultsOf(t).clickhouse || inv.MemoryMB >= minClickHouseMB
}

// TierWorkers is the worker count a tier places when the operator sets none: DefaultWorkers on
// edge and virtual, a share of the ports' node's physical cores on the larger tiers.
func TierWorkers(inv Inventory, tier Tier, ports []string) int {
	d := defaultsOf(tier)
	n := DefaultWorkers(len(inv.CPUs))
	if d.workerShare == 0 {
		return n
	}
	node := portsNode(inv, ports)
	physical := 0
	for _, c := range inv.CPUs {
		if c.Node == node && !c.Sibling {
			physical++
		}
	}
	if share := int(float64(physical) * d.workerShare); share > n {
		n = share
	}
	if n > maxDefaultWorkers {
		n = maxDefaultWorkers
	}
	return n
}

func portsNode(inv Inventory, ports []string) int {
	for _, p := range ports {
		for _, d := range inv.Devices {
			if d.PCI == p {
				return d.NUMANode
			}
		}
	}
	if len(inv.CPUs) > 0 {
		cpus := append([]CPU(nil), inv.CPUs...)
		sort.Slice(cpus, func(i, j int) bool { return cpus[i].ID < cpus[j].ID })
		return cpus[0].Node
	}
	return 0
}

// HugepagesMB is VPP's hugepage reservation in 2 MiB pages: 2 GB from 16 GB of memory, else
// 1 GB (the installer's sizing measured since 0.0.1; VPP's 64k buffers and DPDK's memory fit in
// either, and more workers do not need more pages at these buffer counts).
func HugepagesMB(memoryMB int) int {
	if memoryMB >= minClickHouseMB {
		return 2048
	}
	return 1024
}

// MakePlan is the appliance's resource plan (ADR-0084): EditionLayout places VPP's threads for
// the data ports (workers as given, else the tier's count), and the tier adds whether ClickHouse
// runs locally; hugepages follow the memory (HugepagesMB). Suricata runs on the housekeeping CPUs until IDS-01 pins
// it. ports may be empty (every detected NIC's node is then unknown: the first CPU's node).
func MakePlan(inv Inventory, tier Tier, ports []string, workers []int) (Plan, error) {
	if len(inv.CPUs) < 2 {
		return Plan{}, ErrTooFewCPUs
	}
	if tier == "" {
		tier = ChooseTier(inv)
	}
	count := 0
	if len(workers) == 0 {
		count = TierWorkers(inv, tier, ports)
	}
	l, err := EditionLayout(inv, ports, count, workers)
	if err != nil {
		return Plan{}, err
	}
	p := Plan{Tier: tier, MainCore: l.MainCore, VPPWorkers: l.Workers, ServiceCores: l.Housekeeping,
		SuricataWorkers: l.Housekeeping, SuricataShared: true, Isolate: l.Isolate, KernelArgs: l.KernelArgs,
		NUMANode: l.NUMANode, Warnings: l.Warnings}
	p.RunClickHouse = RunClickHouse(inv, tier)

	p.HugepageSizeKB = 2048
	p.HugepageMB = HugepagesMB(inv.MemoryMB)

	// Devices: the data ports (every detected NIC without them), one RSS queue per worker,
	// capped by what the NIC has.
	n := len(l.Workers)
	for _, dev := range inv.Devices {
		if len(ports) > 0 && !slices.Contains(ports, dev.PCI) {
			continue
		}
		dp := DevicePlan{PCI: dev.PCI, Driver: chooseDriver(dev), RxQueues: n, TxQueues: n}
		if dev.MaxQueues > 0 && dp.RxQueues > dev.MaxQueues {
			dp.RxQueues, dp.TxQueues = dev.MaxQueues, dev.MaxQueues
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s supports only %d queues; some VPP workers will share queues", dev.PCI, dev.MaxQueues))
		}
		p.Devices = append(p.Devices, dp)
	}
	if len(p.Devices) == 0 {
		p.Warnings = append(p.Warnings, "no data-plane NICs detected")
	}
	return p, nil
}

// chooseDriver maps a NIC to the VPP driver per ADR-0002 and ADR-0179: ConnectX ports go
// through DPDK's mlx5 driver, which shares the port with mlx5_core (VPP's native rdma driver is
// not used until a measurement on the cards favours it).
func chooseDriver(d NetDevice) string {
	switch d.Vendor {
	case vendorMellanox:
		return "dpdk"
	case vendorRedHat:
		return "virtio"
	case vendorIntel, vendorAmazon, vendorVMware:
		return "dpdk"
	default:
		return "af_xdp"
	}
}
