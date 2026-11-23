package hwprofile

import (
	"errors"
	"fmt"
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

// ErrTooFewCPUs is returned when the box cannot host the minimal split.
var ErrTooFewCPUs = errors.New("hwprofile: at least 4 logical CPUs are required")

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

// split holds the fraction of worker-eligible CPUs assigned to each consumer.
type split struct {
	vpp, suricata, service float64
	minService             int
	clickhouse             bool
	hugepagesPerWorkerMB   int
	hugepageBaseMB         int
}

func tierSplit(t Tier) split {
	switch t {
	case TierDatacenter:
		return split{vpp: 0.45, suricata: 0.35, service: 0.20, minService: 4, clickhouse: true, hugepagesPerWorkerMB: 1024, hugepageBaseMB: 4096}
	case TierEnterprise:
		return split{vpp: 0.40, suricata: 0.35, service: 0.25, minService: 3, clickhouse: true, hugepagesPerWorkerMB: 1024, hugepageBaseMB: 3072}
	case TierVirtual:
		return split{vpp: 0.50, suricata: 0.25, service: 0.25, minService: 1, clickhouse: false, hugepagesPerWorkerMB: 512, hugepageBaseMB: 2048}
	default: // edge
		return split{vpp: 0.40, suricata: 0.30, service: 0.30, minService: 1, clickhouse: false, hugepagesPerWorkerMB: 512, hugepageBaseMB: 2048}
	}
}

// MakePlan computes the resource split. Core 0 (and its SMT sibling) are left to the OS.
// Preference order for VPP workers: physical (non-sibling) CPUs on the NUMA node of the
// first data-plane NIC, then remaining physical CPUs, then siblings.
func MakePlan(inv Inventory, tier Tier) (Plan, error) {
	if len(inv.CPUs) < 4 {
		return Plan{}, ErrTooFewCPUs
	}
	if tier == "" {
		tier = ChooseTier(inv)
	}
	sp := tierSplit(tier)
	p := Plan{Tier: tier, RunClickHouse: sp.clickhouse}

	cpus := make([]CPU, len(inv.CPUs))
	copy(cpus, inv.CPUs)
	sort.Slice(cpus, func(i, j int) bool { return cpus[i].ID < cpus[j].ID })

	// Reserve CPU 0 and its sibling for the OS/housekeeping.
	osCore := cpus[0].Core
	var eligible []CPU
	for _, c := range cpus {
		if c.Core == osCore && c.Socket == cpus[0].Socket {
			continue
		}
		eligible = append(eligible, c)
	}
	if len(eligible) < 3 {
		return Plan{}, ErrTooFewCPUs
	}

	// Main (VPP main thread) takes the first eligible CPU; it is lightly loaded and
	// shares nothing with workers.
	p.MainCore = eligible[0].ID
	pool := eligible[1:]

	nicNUMA := 0
	if len(inv.Devices) > 0 {
		nicNUMA = inv.Devices[0].NUMANode
	}
	// Order pool: same NUMA physical first, other physical, then siblings.
	rank := func(c CPU) int {
		r := 0
		if c.Sibling {
			r += 2
		}
		if c.Socket != nicNUMA {
			r++
		}
		return r
	}
	sort.SliceStable(pool, func(i, j int) bool {
		ri, rj := rank(pool[i]), rank(pool[j])
		if ri != rj {
			return ri < rj
		}
		return pool[i].ID < pool[j].ID
	})

	n := len(pool)
	nService := maxInt(sp.minService, int(float64(n)*sp.service))
	nVPP := maxInt(1, int(float64(n)*sp.vpp))
	nSur := n - nVPP - nService
	if nSur < 1 {
		// Prefer keeping at least one Suricata worker; shrink service first, then VPP.
		nSur = 1
		if nService > sp.minService {
			nService--
		} else if nVPP > 1 {
			nVPP--
		}
		if nVPP+nSur+nService > n {
			p.Warnings = append(p.Warnings, "not enough CPUs for a dedicated Suricata worker; Suricata shares service cores")
			nSur = 0 // service cores are the remainder of the pool (below)
		}
	}
	ids := func(cs []CPU) []int {
		out := make([]int, len(cs))
		for i, c := range cs {
			out[i] = c.ID
		}
		sort.Ints(out)
		return out
	}
	p.VPPWorkers = ids(pool[:nVPP])
	p.SuricataWorkers = ids(pool[nVPP : nVPP+nSur])
	p.ServiceCores = ids(pool[nVPP+nSur:])
	if nSur == 0 {
		p.SuricataWorkers = append([]int(nil), p.ServiceCores...)
	}

	// Hugepages: base + per worker, capped at 40% of RAM.
	p.HugepageSizeKB = inv.HugepageKB
	if p.HugepageSizeKB == 0 {
		p.HugepageSizeKB = 2048
	}
	want := sp.hugepageBaseMB + sp.hugepagesPerWorkerMB*nVPP
	capMB := inv.MemoryMB * 40 / 100
	if want > capMB {
		p.Warnings = append(p.Warnings, fmt.Sprintf("hugepage request %d MB capped to %d MB (40%% of RAM)", want, capMB))
		want = capMB
	}
	// Round to hugepage size.
	hpMB := p.HugepageSizeKB / 1024
	if hpMB > 0 {
		want = (want / hpMB) * hpMB
	}
	p.HugepageMB = want

	// Devices: one RSS queue per VPP worker, capped by NIC capability.
	for _, d := range inv.Devices {
		dp := DevicePlan{PCI: d.PCI, Driver: chooseDriver(d), RxQueues: nVPP, TxQueues: nVPP}
		if d.MaxQueues > 0 && dp.RxQueues > d.MaxQueues {
			dp.RxQueues, dp.TxQueues = d.MaxQueues, d.MaxQueues
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s supports only %d queues; some VPP workers will share queues", d.PCI, d.MaxQueues))
		}
		if d.NUMANode != nicNUMA && d.NUMANode >= 0 {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s is on NUMA node %d, workers are on node %d", d.PCI, d.NUMANode, nicNUMA))
		}
		p.Devices = append(p.Devices, dp)
	}
	if len(p.Devices) == 0 {
		p.Warnings = append(p.Warnings, "no data-plane NICs detected")
	}
	return p, nil
}

// chooseDriver maps a NIC to the VPP driver per ADR-0002.
func chooseDriver(d NetDevice) string {
	switch d.Vendor {
	case vendorMellanox:
		return "rdma"
	case vendorRedHat:
		return "virtio"
	case vendorIntel, vendorAmazon, vendorVMware:
		return "dpdk"
	default:
		return "af_xdp"
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
