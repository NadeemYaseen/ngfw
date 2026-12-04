package hwprofile

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Detect reads CPU topology, memory, hugepage support and PCI network devices from
// the given sysfs/procfs root ("/" in production, a fixture directory in tests).
func Detect(root string) (Inventory, error) {
	var inv Inventory
	cpus, err := detectCPUs(root)
	if err != nil {
		return inv, err
	}
	inv.CPUs = cpus
	inv.MemoryMB = detectMemoryMB(root)
	inv.HugepageKB = detectHugepageKB(root)
	inv.Devices = detectNetDevices(root)
	inv.Virtual = detectVirtual(root)
	return inv, nil
}

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func atoiDefault(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}

// parseList parses "0-3,8,10-11" into ints.
func parseList(s string) []int {
	var out []int
	for _, part := range strings.Split(strings.TrimSpace(s), ",") {
		if part == "" {
			continue
		}
		if i := strings.IndexByte(part, '-'); i >= 0 {
			a, err1 := strconv.Atoi(part[:i])
			b, err2 := strconv.Atoi(part[i+1:])
			if err1 != nil || err2 != nil {
				continue
			}
			for n := a; n <= b; n++ {
				out = append(out, n)
			}
			continue
		}
		if n, err := strconv.Atoi(part); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func detectCPUs(root string) ([]CPU, error) {
	online := parseList(readTrim(filepath.Join(root, "sys/devices/system/cpu/online")))
	if len(online) == 0 {
		return nil, os.ErrNotExist
	}
	var cpus []CPU
	for _, id := range online {
		base := filepath.Join(root, "sys/devices/system/cpu", "cpu"+strconv.Itoa(id), "topology")
		core := atoiDefault(readTrim(filepath.Join(base, "core_id")), id)
		sock := atoiDefault(readTrim(filepath.Join(base, "physical_package_id")), 0)
		sib := parseList(readTrim(filepath.Join(base, "thread_siblings_list")))
		isSibling := len(sib) > 1 && sib[0] != id
		node := sock
		if m, _ := filepath.Glob(filepath.Join(root, "sys/devices/system/cpu", "cpu"+strconv.Itoa(id), "node[0-9]*")); len(m) > 0 {
			node = atoiDefault(strings.TrimPrefix(filepath.Base(m[0]), "node"), sock)
		}
		cpus = append(cpus, CPU{ID: id, Core: core, Socket: sock, Node: node, Sibling: isSibling})
	}
	return cpus, nil
}

func detectMemoryMB(root string) int {
	f, err := os.Open(filepath.Join(root, "proc/meminfo"))
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "MemTotal:") {
			fields := strings.Fields(sc.Text())
			if len(fields) >= 2 {
				return atoiDefault(fields[1], 0) / 1024
			}
		}
	}
	return 0
}

func detectHugepageKB(root string) int {
	if _, err := os.Stat(filepath.Join(root, "sys/kernel/mm/hugepages/hugepages-1048576kB")); err == nil {
		return 1048576
	}
	if _, err := os.Stat(filepath.Join(root, "sys/kernel/mm/hugepages/hugepages-2048kB")); err == nil {
		return 2048
	}
	return 0
}

func detectVirtual(root string) bool {
	v := strings.ToLower(readTrim(filepath.Join(root, "sys/class/dmi/id/sys_vendor")))
	p := strings.ToLower(readTrim(filepath.Join(root, "sys/class/dmi/id/product_name")))
	for _, k := range []string{"qemu", "kvm", "vmware", "xen", "microsoft", "amazon", "google", "virtual"} {
		if strings.Contains(v, k) || strings.Contains(p, k) {
			return true
		}
	}
	return false
}

// detectNetDevices lists PCI devices of class 0x0200 (Ethernet controller).
func detectNetDevices(root string) []NetDevice {
	entries, err := os.ReadDir(filepath.Join(root, "sys/bus/pci/devices"))
	if err != nil {
		return nil
	}
	var devs []NetDevice
	for _, e := range entries {
		dir := filepath.Join(root, "sys/bus/pci/devices", e.Name())
		class := readTrim(filepath.Join(dir, "class"))
		if !strings.HasPrefix(class, "0x0200") {
			continue
		}
		d := NetDevice{
			PCI:      e.Name(),
			Vendor:   strings.TrimPrefix(readTrim(filepath.Join(dir, "vendor")), "0x"),
			DeviceID: strings.TrimPrefix(readTrim(filepath.Join(dir, "device")), "0x"),
			NUMANode: atoiDefault(readTrim(filepath.Join(dir, "numa_node")), -1),
		}
		if drv, err := os.Readlink(filepath.Join(dir, "driver")); err == nil {
			d.Driver = filepath.Base(drv)
		}
		if nets, err := os.ReadDir(filepath.Join(dir, "net")); err == nil && len(nets) > 0 {
			d.IfName = nets[0].Name()
			d.MAC = readTrim(filepath.Join(dir, "net", d.IfName, "address"))
		}
		if d.NUMANode < 0 {
			d.NUMANode = 0
		}
		devs = append(devs, d)
	}
	return devs
}
