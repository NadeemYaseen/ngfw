package hwprofile

import (
	"bytes"
	"os"
	"path/filepath"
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

func TestPlanEnterprise(t *testing.T) {
	root := writeFixture(t, 48, true, 64*1024, []NetDevice{
		{PCI: "0000:3b:00.0", Vendor: "8086", DeviceID: "1592", NUMANode: 0, Driver: "ice"},
	})
	inv, _ := Detect(root)
	p, err := MakePlan(inv, "")
	if err != nil {
		t.Fatal(err)
	}
	total := 1 + len(p.VPPWorkers) + len(p.SuricataWorkers) + len(p.ServiceCores)
	if total != 46 { // 48 minus CPU0 and its sibling
		t.Fatalf("cores accounted %d: %+v", total, p)
	}
	if p.MainCore == 0 || contains(p.VPPWorkers, 0) || contains(p.VPPWorkers, 24) {
		t.Fatalf("OS cores must not be used: %+v", p)
	}
	if len(p.VPPWorkers) < 16 || len(p.SuricataWorkers) < 12 || len(p.ServiceCores) < 3 {
		t.Fatalf("unbalanced split: vpp=%d sur=%d svc=%d", len(p.VPPWorkers), len(p.SuricataWorkers), len(p.ServiceCores))
	}
	// VPP workers should be physical cores (ids < 24) before siblings.
	for _, w := range p.VPPWorkers {
		if w >= 24 {
			t.Fatalf("vpp worker %d is an SMT sibling while physical cores remain", w)
		}
	}
	if !p.RunClickHouse || p.Devices[0].Driver != "dpdk" || p.Devices[0].RxQueues != len(p.VPPWorkers) {
		t.Fatalf("plan: %+v", p)
	}
	if p.HugepageSizeKB != 1048576 || p.HugepageMB%1024 != 0 || p.HugepageMB == 0 {
		t.Fatalf("hugepages: %+v", p)
	}
	if !overlapFree(p.VPPWorkers, p.SuricataWorkers) || !overlapFree(p.VPPWorkers, p.ServiceCores) {
		t.Fatalf("overlapping core sets: %+v", p)
	}
}

func TestPlanEdgeAndVirtual(t *testing.T) {
	root := writeFixture(t, 4, false, 8*1024, []NetDevice{
		{PCI: "0000:00:03.0", Vendor: "1af4", DeviceID: "1041", NUMANode: 0},
	})
	inv, _ := Detect(root)
	p, err := MakePlan(inv, TierEdge)
	if err != nil {
		t.Fatal(err)
	}
	if p.MainCore != 1 || len(p.VPPWorkers) != 1 || len(p.ServiceCores) < 1 {
		t.Fatalf("edge plan: %+v", p)
	}
	if p.Devices[0].Driver != "virtio" {
		t.Fatalf("virtio expected: %+v", p.Devices)
	}
	if p.HugepageMB > inv.MemoryMB*40/100 {
		t.Fatalf("hugepages exceed cap: %+v", p)
	}
	if _, err := MakePlan(Inventory{CPUs: []CPU{{ID: 0}, {ID: 1}}}, TierEdge); err == nil {
		t.Fatal("expected ErrTooFewCPUs")
	}
}

func TestMellanoxNUMAWarning(t *testing.T) {
	inv := Inventory{MemoryMB: 128 * 1024, HugepageKB: 1048576}
	for i := 0; i < 16; i++ {
		inv.CPUs = append(inv.CPUs, CPU{ID: i, Core: i, Socket: i / 8})
	}
	inv.Devices = []NetDevice{
		{PCI: "0000:af:00.0", Vendor: "15b3", NUMANode: 1, MaxQueues: 4},
		{PCI: "0000:18:00.0", Vendor: "8086", NUMANode: 0},
	}
	p, err := MakePlan(inv, TierEnterprise)
	if err != nil {
		t.Fatal(err)
	}
	if p.Devices[0].Driver != "rdma" || p.Devices[0].RxQueues != 4 {
		t.Fatalf("mellanox plan: %+v", p.Devices[0])
	}
	// Workers should prefer NUMA node 1 (first NIC) — all workers on socket 1 before socket 0.
	if p.VPPWorkers[0] < 8 {
		t.Fatalf("expected NUMA-local workers first: %+v", p)
	}
	if len(p.Warnings) < 2 {
		t.Fatalf("expected queue cap and NUMA warnings: %+v", p.Warnings)
	}
}

func TestCoreListAndCmdline(t *testing.T) {
	if got := CoreList([]int{2, 3, 4, 5, 8, 10, 11}); got != "2-5,8,10-11" {
		t.Fatalf("CoreList = %q", got)
	}
	if got := CoreList(nil); got != "" {
		t.Fatalf("CoreList(nil) = %q", got)
	}
	p := Plan{VPPWorkers: []int{2, 3}, HugepageMB: 4096, HugepageSizeKB: 1048576}
	c := KernelCmdline(p)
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
		Devices: []DevicePlan{{PCI: "0000:3b:00.0", Driver: "dpdk", RxQueues: 4, TxQueues: 4}, {PCI: "0000:af:00.0", Driver: "rdma", RxQueues: 4, TxQueues: 4}}}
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
		t.Fatalf("rdma device must not be in dpdk stanza:\n%s", out)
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
