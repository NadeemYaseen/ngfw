// Package sysinfo reports the appliance host's resources (SYS-02): uptime, load, memory and the
// filesystems the appliance writes to, and provides the "disk" readiness check that fails when
// one of them is nearly full (the history database is the usual cause).
package sysinfo

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// Disk is the usage of one filesystem.
type Disk struct {
	Path       string  `json:"path"`
	TotalBytes uint64  `json:"total_bytes"`
	UsedBytes  uint64  `json:"used_bytes"`
	FreeBytes  uint64  `json:"free_bytes"`
	UsedPct    float64 `json:"used_pct"`
	// ReadOnly: mounted read-only (GencoreOS's verified root, ADR-0062): always "full" by its
	// numbers, and nothing writes to it, so the readiness check leaves it out.
	ReadOnly bool `json:"read_only,omitempty"`
}

// Resources is a snapshot of the host.
type Resources struct {
	UptimeSeconds  float64    `json:"uptime_seconds"`
	CPUs           int        `json:"cpus"`
	Load           [3]float64 `json:"load" jsonschema:"description=1, 5 and 15 minute load averages"`
	MemTotalBytes  uint64     `json:"mem_total_bytes"`
	MemAvailBytes  uint64     `json:"mem_available_bytes"`
	MemUsedPct     float64    `json:"mem_used_pct"`
	HugepagesTotal uint64     `json:"hugepages_total" jsonschema:"description=Reserved for the data plane"`
	Disks          []Disk     `json:"disks"`
}

// Options select what is read; Root prefixes /proc paths (tests).
type Options struct {
	Root string
	// Paths are the directories whose filesystems are reported (deduplicated by device).
	Paths []string
	// Threshold is the used percentage at which the disk check fails (default 90).
	Threshold float64
}

// Reader reads resources.
type Reader struct{ o Options }

// New creates a reader.
func New(o Options) *Reader {
	if o.Threshold <= 0 {
		o.Threshold = 90
	}
	return &Reader{o: o}
}

// Read returns the current resources.
func (r *Reader) Read() (*Resources, error) {
	out := &Resources{CPUs: onlineCPUs(r.o.Root), Disks: []Disk{}}
	if b, err := os.ReadFile(r.o.Root + "/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			out.UptimeSeconds, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	if b, err := os.ReadFile(r.o.Root + "/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		for i := 0; i < 3 && i < len(f); i++ {
			out.Load[i], _ = strconv.ParseFloat(f[i], 64)
		}
	}
	mem, err := meminfo(r.o.Root + "/proc/meminfo")
	if err != nil {
		return nil, err
	}
	out.MemTotalBytes, out.MemAvailBytes = mem["MemTotal"]*1024, mem["MemAvailable"]*1024
	if out.MemTotalBytes > 0 {
		out.MemUsedPct = 100 * float64(out.MemTotalBytes-out.MemAvailBytes) / float64(out.MemTotalBytes)
	}
	out.HugepagesTotal = mem["HugePages_Total"]
	seen := map[uint64]bool{}
	for _, p := range r.o.Paths {
		var st syscall.Statfs_t
		if err := syscall.Statfs(p, &st); err != nil {
			continue // not present on this appliance (no local history database)
		}
		var fi syscall.Stat_t
		if err := syscall.Stat(p, &fi); err == nil {
			if seen[fi.Dev] {
				continue
			}
			seen[fi.Dev] = true
		}
		total := st.Blocks * uint64(st.Bsize)
		free := st.Bavail * uint64(st.Bsize)
		used := total - st.Bfree*uint64(st.Bsize)
		d := Disk{Path: p, TotalBytes: total, UsedBytes: used, FreeBytes: free, ReadOnly: st.Flags&stRdonly != 0}
		if used+free > 0 {
			d.UsedPct = 100 * float64(used) / float64(used+free)
		}
		out.Disks = append(out.Disks, d)
	}
	sort.SliceStable(out.Disks, func(i, j int) bool { return out.Disks[i].Path < out.Disks[j].Path })
	return out, nil
}

func meminfo(path string) (map[string]uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]uint64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		if n, err := strconv.ParseUint(strings.Fields(v + " 0")[0], 10, 64); err == nil {
			out[k] = n
		}
	}
	return out, sc.Err()
}

// Check is the "disk" readiness check: it fails when a reported filesystem is used beyond the
// threshold.
func (r *Reader) Check(context.Context) error {
	res, err := r.Read()
	if err != nil {
		return err
	}
	if full := fullDisks(res.Disks, r.o.Threshold); len(full) > 0 {
		return fmt.Errorf("%s: shorten the history retention or add disk space", strings.Join(full, "; "))
	}
	return nil
}

// stRdonly is ST_RDONLY in statfs(2)'s f_flags.
const stRdonly = 0x1

// fullDisks lists the writable filesystems used at or beyond threshold percent.
func fullDisks(disks []Disk, threshold float64) []string {
	var full []string
	for _, d := range disks {
		if !d.ReadOnly && d.UsedPct >= threshold {
			full = append(full, fmt.Sprintf("%s is %.0f%% full", d.Path, d.UsedPct))
		}
	}
	return full
}

// onlineCPUs counts the host's online CPUs (/sys/devices/system/cpu/online, "0-3,6"). Go's
// runtime.NumCPU counts only the CPUs this process may run on, which excludes the data plane's
// isolated worker CPUs (isolcpus); it remains the fallback.
func onlineCPUs(root string) int {
	b, err := os.ReadFile(root + "/sys/devices/system/cpu/online")
	if err != nil {
		return runtime.NumCPU()
	}
	n := 0
	for _, part := range strings.Split(strings.TrimSpace(string(b)), ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, err1 := strconv.Atoi(lo)
		z := a
		var err2 error
		if isRange {
			z, err2 = strconv.Atoi(hi)
		}
		if err1 != nil || err2 != nil || z < a {
			return runtime.NumCPU()
		}
		n += z - a + 1
	}
	if n == 0 {
		return runtime.NumCPU()
	}
	return n
}
