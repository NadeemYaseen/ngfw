package hwprofile

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// box builds an inventory: n CPUs per node over the given nodes, SMT siblings numbered after
// the physical CPUs (Linux's usual order), and the data ports on portNode.
func box(nodes, perNode int, smt bool, portNode int) Inventory {
	var inv Inventory
	total := nodes * perNode
	phys := total
	if smt {
		phys = total / 2
	}
	for id := 0; id < total; id++ {
		core := id % phys
		node := core / (phys / nodes)
		inv.CPUs = append(inv.CPUs, CPU{ID: id, Core: core, Socket: node, Node: node, Sibling: smt && id >= phys})
	}
	inv.Devices = []NetDevice{{PCI: "0000:02:00.0", NUMANode: portNode}, {PCI: "0000:03:00.0", NUMANode: portNode}}
	return inv
}

var ports = []string{"0000:02:00.0", "0000:03:00.0"}

func TestEditionLayout(t *testing.T) {
	cases := []struct {
		name         string
		inv          Inventory
		count        int
		workers      []int
		wantMain     int
		wantWorkers  []int
		wantIsolate  bool
		wantNode     int
		wantWarnings int
	}{
		// The lab appliance: 4 vCPUs, no SMT. Two workers, CPUs 0-1 for the rest.
		{name: "4 vCPU", inv: box(1, 4, false, 0), wantWorkers: []int{1, 2}, wantIsolate: true},
		// 8 threads on 4 cores: physical cores 1-3 before any sibling.
		{name: "4 cores SMT", inv: box(1, 8, true, 0), wantWorkers: []int{1, 2, 3}, wantIsolate: true},
		// Two nodes, ports on node 1: main thread on node 1's first CPU (8), workers from its
		// other physical cores.
		{name: "2 nodes, ports on node 1", inv: box(2, 16, true, 1), wantMain: 8, wantWorkers: []int{9, 10, 11, 12}, wantIsolate: true, wantNode: 1},
		// Only 2 CPUs: one worker, nothing to isolate.
		{name: "2 CPUs", inv: box(1, 2, false, 0), wantWorkers: []int{1}, wantIsolate: false, wantWarnings: 2},
		// 3 CPUs: two workers asked, one possible beside CPU 0 and one for the rest.
		{name: "3 CPUs", inv: box(1, 3, false, 0), wantWorkers: []int{1}, wantIsolate: true, wantWarnings: 1},
		// The operator's VPP_WORKERS is used as it is, with a warning for the remote node.
		{name: "operator's workers", inv: box(2, 8, false, 0), workers: []int{1, 9}, wantWorkers: []int{1, 9}, wantIsolate: true, wantWarnings: 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l, err := EditionLayout(c.inv, ports, c.count, c.workers)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(l.Workers, c.wantWorkers) || l.Isolate != c.wantIsolate || l.NUMANode != c.wantNode {
				t.Errorf("workers %v isolate %v node %d, want %v %v %d", l.Workers, l.Isolate, l.NUMANode, c.wantWorkers, c.wantIsolate, c.wantNode)
			}
			if len(l.Warnings) != c.wantWarnings {
				t.Errorf("warnings %q, want %d", l.Warnings, c.wantWarnings)
			}
			if l.MainCore != c.wantMain || len(l.Housekeeping)+len(l.Workers) != len(c.inv.CPUs) {
				t.Errorf("main %d housekeeping %v", l.MainCore, l.Housekeeping)
			}
			if c.wantIsolate != (l.KernelArgs != "") {
				t.Errorf("kernel args %q", l.KernelArgs)
			}
		})
	}
}

func TestEditionLayoutErrors(t *testing.T) {
	if _, err := EditionLayout(box(1, 4, false, 0), ports, 0, []int{0, 1}); err == nil {
		t.Error("CPU 0 accepted as a worker")
	}
	if _, err := EditionLayout(box(1, 4, false, 0), ports, 0, []int{7}); err == nil {
		t.Error("offline CPU accepted as a worker")
	}
	if _, err := EditionLayout(box(1, 1, false, 0), ports, 0, nil); err == nil {
		t.Error("one CPU accepted")
	}
}

func TestIsolationArgs(t *testing.T) {
	l, err := EditionLayout(box(1, 8, true, 0), ports, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "isolcpus=managed_irq,domain,1-3 nohz_full=1-3 rcu_nocbs=1-3 irqaffinity=0,4-7"
	if l.KernelArgs != want {
		t.Errorf("got %q, want %q", l.KernelArgs, want)
	}
}

func TestDetectCPUNode(t *testing.T) {
	root := writeFixture(t, 4, false, 4096, nil)
	for id, node := range []string{"node0", "node0", "node1", "node1"} {
		if err := os.Symlink("../../node/"+node, filepath.Join(root, "sys/devices/system/cpu", "cpu"+string(rune('0'+id)), node)); err != nil {
			t.Fatal(err)
		}
	}
	inv, err := Detect(root)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range inv.CPUs {
		got = append(got, string(rune('0'+c.Node)))
	}
	if strings.Join(got, "") != "0011" {
		t.Errorf("nodes %v", got)
	}
}

func TestParseCoreList(t *testing.T) {
	got, err := ParseCoreList("3-5, 1,4")
	if err != nil || !reflect.DeepEqual(got, []int{1, 3, 4, 5}) {
		t.Errorf("got %v %v", got, err)
	}
	for _, bad := range []string{"", "a", "3-1", "1,", "-2", "1-"} {
		if _, err := ParseCoreList(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
