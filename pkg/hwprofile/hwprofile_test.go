package hwprofile

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// writeFixture builds a fake sysfs/procfs tree: n logical CPUs over cores (SMT if smt),
// one NUMA node, memMB RAM, 1G hugepages, and the given PCI NICs.
func writeFixture(t *testing.T, n int, smt bool, memMB int, nics []NetDevice) string {
	t.Helper()
	root := t.TempDir()
	mk := func(p, content string) {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("sys/devices/system/cpu/online", "0-"+strconv.Itoa(n-1))
	cores := n
	if smt {
		cores = n / 2
	}
	for id := 0; id < n; id++ {
		core := id % cores
		base := "sys/devices/system/cpu/cpu" + strconv.Itoa(id) + "/topology/"
		mk(base+"core_id", strconv.Itoa(core))
		mk(base+"physical_package_id", "0")
		if smt {
			mk(base+"thread_siblings_list", strconv.Itoa(core)+","+strconv.Itoa(core+cores))
		} else {
			mk(base+"thread_siblings_list", strconv.Itoa(id))
		}
	}
	mk("proc/meminfo", "MemTotal:       "+strconv.Itoa(memMB*1024)+" kB\nMemFree: 1 kB")
	mk("sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages", "0")
	mk("sys/class/dmi/id/sys_vendor", "Supermicro")
	mk("sys/class/dmi/id/product_name", "X13")
	for _, d := range nics {
		dir := "sys/bus/pci/devices/" + d.PCI + "/"
		mk(dir+"class", "0x020000")
		mk(dir+"vendor", "0x"+d.Vendor)
		mk(dir+"device", "0x"+d.DeviceID)
		mk(dir+"numa_node", strconv.Itoa(d.NUMANode))
		if d.Driver != "" {
			if err := os.MkdirAll(filepath.Join(root, "sys/bus/pci/drivers", d.Driver), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(root, "sys/bus/pci/drivers", d.Driver), filepath.Join(root, dir, "driver")); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

func TestDetectEnterpriseBox(t *testing.T) {
	root := writeFixture(t, 48, true, 64*1024, []NetDevice{
		{PCI: "0000:3b:00.0", Vendor: "8086", DeviceID: "1592", NUMANode: 0, Driver: "ice"},
		{PCI: "0000:3b:00.1", Vendor: "8086", DeviceID: "1592", NUMANode: 0, Driver: "ice"},
	})
	inv, err := Detect(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.CPUs) != 48 || inv.MemoryMB != 65536 || inv.HugepageKB != 1048576 || len(inv.Devices) != 2 || inv.Virtual {
		t.Fatalf("unexpected inventory: %+v", inv)
	}
	if inv.Devices[0].Driver != "ice" {
		t.Fatalf("driver: %+v", inv.Devices[0])
	}
	siblings := 0
	for _, c := range inv.CPUs {
		if c.Sibling {
			siblings++
		}
	}
	if siblings != 24 {
		t.Fatalf("expected 24 SMT siblings, got %d", siblings)
	}
	if got := ChooseTier(inv); got != TierEnterprise {
		t.Fatalf("tier %s", got)
	}
}

// ADR-0084: the enterprise tier places a share of the ports' node's physical cores through
// EditionLayout; Suricata shares the housekeeping CPUs.
func TestPlanEnterprise(t *testing.T) {
	root := writeFixture(t, 48, true, 64*1024, []NetDevice{
		{PCI: "0000:3b:00.0", Vendor: "8086", DeviceID: "1592", NUMANode: 0, Driver: "ice"},
	})
	inv, _ := Detect(root)
	p, err := MakePlan(inv, "", []string{"0000:3b:00.0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Tier != TierEnterprise || len(p.VPPWorkers) != 9 { // 40% of 24 physical cores
		t.Fatalf("tier %s, %d workers: %+v", p.Tier, len(p.VPPWorkers), p)
	}
	if p.MainCore != 0 || contains(p.VPPWorkers, 0) || contains(p.VPPWorkers, 24) {
		t.Fatalf("workers on CPU 0's core: %+v", p)
	}
	for _, w := range p.VPPWorkers {
		if w >= 24 {
			t.Fatalf("vpp worker %d is an SMT sibling while physical cores remain", w)
		}
	}
	if len(p.VPPWorkers)+len(p.ServiceCores) != 48 || !overlapFree(p.VPPWorkers, p.ServiceCores) {
		t.Fatalf("workers and housekeeping must partition the CPUs: %+v", p)
	}
	if !p.SuricataShared || !reflect.DeepEqual(p.SuricataWorkers, p.ServiceCores) {
		t.Fatalf("suricata should share the housekeeping CPUs: %+v", p)
	}
	if !p.Isolate || !strings.Contains(p.KernelArgs, "isolcpus=managed_irq,domain,"+CoreList(p.VPPWorkers)) {
		t.Fatalf("isolation: %+v", p)
	}
	if !p.RunClickHouse || p.Devices[0].Driver != "dpdk" || p.Devices[0].RxQueues != len(p.VPPWorkers) {
		t.Fatalf("plan: %+v", p)
	}
	if p.HugepageSizeKB != 2048 || p.HugepageMB != 2048 || HugepagesMB(8*1024) != 1024 {
		t.Fatalf("hugepages: %+v", p)
	}
	if !strings.Contains(KernelCmdline(p), p.KernelArgs) {
		t.Fatalf("cmdline without the layout's isolation: %s", KernelCmdline(p))
	}
	// Applied workers (startup.conf) win over the tier's count.
	p, err = MakePlan(inv, "", []string{"0000:3b:00.0"}, []int{2, 3})
	if err != nil || !reflect.DeepEqual(p.VPPWorkers, []int{2, 3}) || p.Devices[0].RxQueues != 2 {
		t.Fatalf("applied workers: %+v %v", p, err)
	}
}

// Edge and virtual keep the counts measured since 0.0.1 (the customer's VM): DefaultWorkers.
func TestPlanEdgeAndVirtual(t *testing.T) {
	for _, c := range []struct {
		n     int
		tier  Tier
		want  int
		memMB int
	}{{4, TierEdge, 2, 8 * 1024}, {8, TierVirtual, 3, 16 * 1024}, {16, TierVirtual, 4, 32 * 1024}} {
		root := writeFixture(t, c.n, false, c.memMB, []NetDevice{
			{PCI: "0000:00:03.0", Vendor: "1af4", DeviceID: "1041", NUMANode: 0},
		})
		inv, _ := Detect(root)
		p, err := MakePlan(inv, c.tier, []string{"0000:00:03.0"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.VPPWorkers) != c.want || p.Devices[0].Driver != "virtio" {
			t.Fatalf("%d CPUs %s: %d workers, want %d: %+v", c.n, c.tier, len(p.VPPWorkers), c.want, p)
		}
		if p.HugepageMB != HugepagesMB(c.memMB) {
			t.Fatalf("hugepages: %+v", p)
		}
		// ClickHouse beside the data plane only with 16 GB or more.
		if p.RunClickHouse != (c.memMB >= 16*1024) {
			t.Fatalf("%d MB: clickhouse %v", c.memMB, p.RunClickHouse)
		}
	}
	if _, err := MakePlan(Inventory{CPUs: []CPU{{ID: 0}}}, TierEdge, nil, nil); err == nil {
		t.Fatal("expected ErrTooFewCPUs")
	}
}

// A two-node server with the ports on node 1: workers there, a 16-worker cap on datacenter.
func TestPlanNUMAAndCap(t *testing.T) {
	inv := box(2, 64, false, 1)
	inv.MemoryMB, inv.HugepageKB = 256*1024, 1048576
	inv.Devices[0].Vendor, inv.Devices[0].MaxQueues = "15b3", 4
	p, err := MakePlan(inv, TierDatacenter, ports, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.VPPWorkers) != maxDefaultWorkers || p.NUMANode != 1 {
		t.Fatalf("workers %d on node %d", len(p.VPPWorkers), p.NUMANode)
	}
	for _, w := range p.VPPWorkers {
		if w < 64 {
			t.Fatalf("worker %d not on the ports' node: %v", w, p.VPPWorkers)
		}
	}
	if p.Devices[0].Driver != "dpdk" || p.Devices[0].RxQueues != 4 || len(p.Devices) != 2 {
		t.Fatalf("devices: %+v", p.Devices)
	}
	if len(p.Warnings) == 0 {
		t.Fatal("expected the queue cap warning")
	}
	// The ports filter the devices: another NIC is not the data plane's.
	inv.Devices = append(inv.Devices, NetDevice{PCI: "0000:99:00.0", NUMANode: 0})
	if p, _ := MakePlan(inv, TierDatacenter, ports, nil); len(p.Devices) != 2 {
		t.Fatalf("non-data NIC planned: %+v", p.Devices)
	}
}

func TestCoreListAndCmdline(t *testing.T) {
	if got := CoreList([]int{2, 3, 4, 5, 8, 10, 11}); got != "2-5,8,10-11" {
		t.Fatalf("CoreList = %q", got)
	}
	if got := CoreList(nil); got != "" {
		t.Fatalf("CoreList(nil) = %q", got)
	}
	p := Plan{VPPWorkers: []int{2, 3}, HugepageMB: 4096, HugepageSizeKB: 1048576,
		KernelArgs: IsolationArgs(Layout{Isolate: true, Workers: []int{2, 3}, Housekeeping: []int{0, 1}})}
	c := KernelCmdline(p)
	if strings.Contains(KernelCmdline(Plan{VPPWorkers: []int{2, 3}}), "isolcpus") {
		t.Fatal("isolation without the layout deciding it")
	}
	for _, want := range []string{"hugepagesz=1G", "hugepages=4", "isolcpus=managed_irq,domain,2-3", "nohz_full=2-3", "iommu=pt"} {
		if !strings.Contains(c, want) {
			t.Fatalf("cmdline %q missing %q", c, want)
		}
	}
}

func TestRenderStartupFromRepoTemplate(t *testing.T) {
	tmpl := filepath.Join("..", "..", "dataplane", "startup.conf.tmpl")
	plugins, err := LoadPlugins(filepath.Join("..", "..", "dataplane", "plugins.allowlist"))
	if err != nil {
		t.Fatal(err)
	}
	p := Plan{MainCore: 1, VPPWorkers: []int{2, 3, 4, 5}, HugepageMB: 4096,
		Devices: []DevicePlan{{PCI: "0000:3b:00.0", Driver: "dpdk", RxQueues: 4, TxQueues: 4}, {PCI: "0000:af:00.0", Driver: "af_xdp", RxQueues: 4, TxQueues: 4}}}
	var buf bytes.Buffer
	if err := RenderStartup(&buf, tmpl, p, plugins); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"main-core 1", "corelist-workers 2-5", "dev 0000:3b:00.0 { num-rx-queues 4 num-tx-queues 4 }", "plugin acl_plugin.so { enable }", "plugin default { disable }"} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered startup.conf missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "0000:af:00.0") {
		t.Fatalf("an af_xdp device must not be in the dpdk stanza:\n%s", out)
	}
}

func contains(xs []int, v int) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func overlapFree(a, b []int) bool {
	for _, x := range a {
		if contains(b, x) {
			return false
		}
	}
	return true
}

func TestRunClickHouse(t *testing.T) {
	small, large := Inventory{MemoryMB: 8000}, Inventory{MemoryMB: 16000}
	if RunClickHouse(small, TierEdge) || RunClickHouse(small, TierVirtual) {
		t.Fatal("ClickHouse on an 8 GB edge/virtual machine")
	}
	if !RunClickHouse(large, TierVirtual) || !RunClickHouse(small, TierEnterprise) || !RunClickHouse(small, TierDatacenter) {
		t.Fatal("ClickHouse off where memory or the tier allow it")
	}
}
