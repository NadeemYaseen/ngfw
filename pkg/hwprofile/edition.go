package hwprofile

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Layout is the CPU and memory layout of the software edition (OS-11, OS-02): the installer
// on a customer's Debian server applies it to VPP's startup.conf, the kernel command line and
// the hugepage reservation.
type Layout struct {
	MainCore     int      `json:"main_core"`    // VPP's main thread (on a housekeeping CPU of the ports' node)
	Workers      []int    `json:"workers"`      // VPP worker threads, one per CPU
	Housekeeping []int    `json:"housekeeping"` // everything else: Linux, IRQs, agent, Suricata, ClickHouse
	Isolate      bool     `json:"isolate"`      // isolate the worker CPUs from the scheduler, timer tick and RCU
	NUMANode     int      `json:"numa_node"`    // node of the data ports: workers and hugepages go there
	NUMANodes    int      `json:"numa_nodes"`   // nodes with CPUs
	KernelArgs   string   `json:"kernel_args"`  // boot parameters for the isolation ("" when not isolating)
	Warnings     []string `json:"warnings"`
}

// DefaultWorkers is the worker count of the software edition when the operator sets none:
// the counts measured since 0.0.1, by the number of logical CPUs.
func DefaultWorkers(ncpu int) int {
	switch {
	case ncpu >= 12:
		return 4
	case ncpu >= 8:
		return 3
	default:
		return 2
	}
}

// EditionLayout places VPP's threads for the given data ports, all on the ports' NUMA node
// (VPP allocates its main heap where the main thread runs and the buffers where the workers
// run). The main thread shares a housekeeping CPU: CPU 0, or the first CPU of the ports' node
// when that is another node. Workers take a physical core each before any SMT sibling, never
// the core of CPU 0 or of the main thread. With workers given (the operator's
// VPP_WORKERS) those CPUs are used as they are. The worker CPUs are isolated whenever two or
// more CPUs stay for everything else: VPP's workers poll, so their CPUs are lost to Linux
// either way, and isolation only keeps the kernel's own work off them.
func EditionLayout(inv Inventory, ports []string, count int, workers []int) (Layout, error) {
	l := Layout{}
	if len(inv.CPUs) < 2 {
		return l, fmt.Errorf("hwprofile: %d CPUs; the data plane needs at least 2", len(inv.CPUs))
	}
	cpus := append([]CPU(nil), inv.CPUs...)
	sort.Slice(cpus, func(i, j int) bool { return cpus[i].ID < cpus[j].ID })
	nodes := map[int]bool{}
	for _, c := range cpus {
		nodes[c.Node] = true
	}
	l.NUMANodes = len(nodes)
	l.NUMANode = cpus[0].Node
	portNodes := map[int]bool{}
	for _, p := range ports {
		for _, d := range inv.Devices {
			if d.PCI == p {
				portNodes[d.NUMANode] = true
				if len(portNodes) == 1 {
					l.NUMANode = d.NUMANode
				}
			}
		}
	}
	if len(portNodes) > 1 {
		l.Warnings = append(l.Warnings, fmt.Sprintf("the data ports are on %d NUMA nodes; workers and buffers are on node %d, traffic of the other ports crosses nodes", len(portNodes), l.NUMANode))
	}
	l.MainCore = cpus[0].ID
	if cpus[0].Node != l.NUMANode {
		for _, c := range cpus {
			if c.Node == l.NUMANode && !c.Sibling {
				l.MainCore = c.ID
				break
			}
		}
	}
	var mainCPU CPU
	for _, c := range cpus {
		if c.ID == l.MainCore {
			mainCPU = c
		}
	}
	reserved := func(c CPU) bool {
		return c.Socket == cpus[0].Socket && c.Core == cpus[0].Core || c.Socket == mainCPU.Socket && c.Core == mainCPU.Core
	}

	if len(workers) > 0 {
		known := map[int]CPU{}
		for _, c := range cpus {
			known[c.ID] = c
		}
		for _, w := range workers {
			c, ok := known[w]
			if !ok {
				return l, fmt.Errorf("hwprofile: worker CPU %d is not online", w)
			}
			if w == l.MainCore {
				return l, fmt.Errorf("hwprofile: worker CPU %d is VPP's main thread", w)
			}
			if c.Node != l.NUMANode {
				l.Warnings = append(l.Warnings, fmt.Sprintf("worker CPU %d is on NUMA node %d, the data ports on node %d", w, c.Node, l.NUMANode))
			}
		}
		l.Workers = append([]int(nil), workers...)
	} else {
		if count <= 0 {
			count = DefaultWorkers(len(cpus))
		}
		// Candidates: all but the cores of CPU 0 and the main thread, ranked by node, then
		// physical before sibling.
		var pool []CPU
		for _, c := range cpus {
			if reserved(c) {
				continue
			}
			pool = append(pool, c)
		}
		rank := func(c CPU) int {
			r := 0
			if c.Node != l.NUMANode {
				r += 2
			}
			if c.Sibling {
				r++
			}
			return r
		}
		sort.SliceStable(pool, func(i, j int) bool { return rank(pool[i]) < rank(pool[j]) })
		// One CPU besides the main thread's stays for everything else.
		if limit := len(cpus) - 2; count > limit {
			if limit < 1 {
				limit = 1
			}
			l.Warnings = append(l.Warnings, fmt.Sprintf("%d workers asked, %d CPUs: using %d", count, len(cpus), limit))
			count = limit
		}
		if count > len(pool) {
			count = len(pool)
		}
		for _, c := range pool[:count] {
			l.Workers = append(l.Workers, c.ID)
			if c.Node != l.NUMANode {
				l.Warnings = append(l.Warnings, fmt.Sprintf("not enough CPUs on NUMA node %d: worker CPU %d is on node %d", l.NUMANode, c.ID, c.Node))
			}
		}
	}
	sort.Ints(l.Workers)
	isWorker := map[int]bool{}
	for _, w := range l.Workers {
		isWorker[w] = true
	}
	for _, c := range cpus {
		if !isWorker[c.ID] {
			l.Housekeeping = append(l.Housekeeping, c.ID)
		}
	}
	l.Isolate = len(l.Housekeeping) >= 2
	if !l.Isolate {
		l.Warnings = append(l.Warnings, "fewer than two CPUs besides the workers: worker CPUs not isolated")
	}
	l.KernelArgs = IsolationArgs(l)
	return l, nil
}

// IsolationArgs returns the kernel parameters that isolate the layout's workers (OS-02):
// no scheduler balancing, managed IRQs or timer tick on them, RCU callbacks and unmanaged IRQs
// on the housekeeping CPUs. "" when the layout does not isolate.
func IsolationArgs(l Layout) string {
	if !l.Isolate || len(l.Workers) == 0 {
		return ""
	}
	w := CoreList(l.Workers)
	return strings.Join([]string{
		"isolcpus=managed_irq,domain," + w,
		"nohz_full=" + w,
		"rcu_nocbs=" + w,
		"irqaffinity=" + CoreList(l.Housekeeping),
	}, " ")
}

// ParseCoreList parses an operator's CPU list ("1-3,8"), refusing anything malformed.
func ParseCoreList(s string) ([]int, error) {
	var out []int
	seen := map[int]bool{}
	for _, part := range strings.Split(strings.TrimSpace(s), ",") {
		a, b, isRange := strings.Cut(strings.TrimSpace(part), "-")
		lo, err1 := strconv.Atoi(a)
		hi, err2 := lo, error(nil)
		if isRange {
			hi, err2 = strconv.Atoi(b)
		}
		if err1 != nil || err2 != nil || lo < 0 || hi < lo {
			return nil, fmt.Errorf("hwprofile: %q is not a CPU list (like 1-3,8)", s)
		}
		for n := lo; n <= hi; n++ {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	sort.Ints(out)
	return out, nil
}
