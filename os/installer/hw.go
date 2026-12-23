package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Disk is a disk the system can be installed on.
type Disk struct {
	Name  string // sda, nvme0n1, vda
	Path  string // /dev/sda
	Model string
	Bytes int64
	// Removable is the kernel's removable flag (USB sticks, card readers).
	Removable bool
}

// MinDiskBytes is the smallest disk offered: the A/B image (about 9.5 GB) plus room for the data
// partition (ADR-0081 §1).
const MinDiskBytes = 16_000_000_000

// Disks lists whole disks under root's /sys/block that can hold GencoreOS, without the boot
// media's disk (exclude, a name such as sr0 or sdb) and without virtual or optical devices.
func Disks(root, exclude string) ([]Disk, error) {
	ents, err := os.ReadDir(filepath.Join(root, "sys/block"))
	if err != nil {
		return nil, err
	}
	var out []Disk
	for _, e := range ents {
		n := e.Name()
		if n == exclude || hasAnyPrefix(n, "loop", "ram", "zram", "dm-", "sr", "md", "nbd", "fd") {
			continue
		}
		dir := filepath.Join(root, "sys/block", n)
		sectors, err := strconv.ParseInt(readTrim(filepath.Join(dir, "size")), 10, 64)
		if err != nil || sectors == 0 {
			continue
		}
		model := strings.Join(strings.Fields(readTrim(filepath.Join(dir, "device/vendor"))+" "+readTrim(filepath.Join(dir, "device/model"))), " ")
		out = append(out, Disk{Name: n, Path: "/dev/" + n, Model: model, Bytes: sectors * 512, Removable: readTrim(filepath.Join(dir, "removable")) == "1"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// LargeEnough filters disks of at least MinDiskBytes.
func LargeEnough(ds []Disk) []Disk {
	var out []Disk
	for _, d := range ds {
		if d.Bytes >= MinDiskBytes {
			out = append(out, d)
		}
	}
	return out
}

// DiskOf returns the whole disk a block device belongs to (sdb for sdb1, sr0 for sr0).
func DiskOf(root, dev string) string {
	name := filepath.Base(dev)
	p, err := filepath.EvalSymlinks(filepath.Join(root, "sys/class/block", name))
	if err != nil {
		return name
	}
	if _, err := os.Stat(filepath.Join(p, "partition")); err == nil {
		return filepath.Base(filepath.Dir(p))
	}
	return name
}

// PartitionPath is the device of a disk's partition number n (sda → sda1, nvme0n1 → nvme0n1p1).
func PartitionPath(root string, d Disk, n int) (string, error) {
	ents, err := os.ReadDir(filepath.Join(root, "sys/block", d.Name))
	if err != nil {
		return "", err
	}
	for _, e := range ents {
		if readTrim(filepath.Join(root, "sys/block", d.Name, e.Name(), "partition")) == strconv.Itoa(n) {
			return "/dev/" + e.Name(), nil
		}
	}
	return "", fmt.Errorf("%s has no partition %d", d.Path, n)
}

// Port is an Ethernet controller on PCI (class 0x0200), found whether or not its driver is loaded:
// the installer's initrd has storage drivers, not every NIC's.
type Port struct {
	PCI    string // 0000:03:00.0
	Vendor string // 8086
	Device string // 1592
	NUMA   int
}

// VendorName names common NIC vendors for the port list.
func (p Port) VendorName() string {
	switch p.Vendor {
	case "8086":
		return "Intel"
	case "15b3":
		return "Mellanox/NVIDIA"
	case "1af4":
		return "virtio"
	case "15ad":
		return "VMware"
	case "14e4":
		return "Broadcom"
	case "10ec":
		return "Realtek"
	case "1077":
		return "QLogic"
	case "19a2", "10df":
		return "Emulex"
	case "1d0f":
		return "Amazon ENA"
	}
	return "vendor " + p.Vendor
}

// Ports lists the Ethernet controllers in PCI address order (first boot's order, ADR-0063).
func Ports(root string) ([]Port, error) {
	dir := filepath.Join(root, "sys/bus/pci/devices")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Port
	for _, e := range ents {
		d := filepath.Join(dir, e.Name())
		if !strings.HasPrefix(readTrim(filepath.Join(d, "class")), "0x0200") {
			continue
		}
		numa, err := strconv.Atoi(readTrim(filepath.Join(d, "numa_node")))
		if err != nil || numa < 0 {
			numa = 0
		}
		out = append(out, Port{PCI: e.Name(), Vendor: strings.TrimPrefix(readTrim(filepath.Join(d, "vendor")), "0x"),
			Device: strings.TrimPrefix(readTrim(filepath.Join(d, "device")), "0x"), NUMA: numa})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PCI < out[j].PCI })
	return out, nil
}

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func hasAnyPrefix(s string, ps ...string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// HumanBytes prints a disk size in decimal units, as vendors label disks.
func HumanBytes(n int64) string {
	switch {
	case n >= 1e12:
		return fmt.Sprintf("%.1f TB", float64(n)/1e12)
	default:
		return fmt.Sprintf("%.0f GB", float64(n)/1e9)
	}
}
