package sysinfo

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
)

// SetGoMemoryLimit gives the Go runtime a soft memory limit of half the agent's cgroup limit
// (systemd MemoryMax, ADR-0058), so the collector works harder well before the kernel kills the
// agent; the other half is for the helpers the agent runs in its cgroup (suricata -T). It does
// nothing when GOMEMLIMIT is set or the cgroup has no limit. It returns the limit it set, or 0.
func SetGoMemoryLimit() int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return 0
	}
	max := cgroupMemoryMax("/proc/self/cgroup", "/sys/fs/cgroup")
	if max <= 0 {
		return 0
	}
	limit := max / 2
	debug.SetMemoryLimit(limit)
	return limit
}

// cgroupMemoryMax reads memory.max of the process's cgroup v2; 0 when unlimited or unknown.
func cgroupMemoryMax(selfCgroup, root string) int64 {
	f, err := os.Open(selfCgroup)
	if err != nil {
		return 0
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(f)
	for s.Scan() {
		rest, ok := strings.CutPrefix(s.Text(), "0::") // the cgroup v2 line
		if !ok {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.Clean("/"+rest), "memory.max"))
		if err != nil {
			return 0
		}
		v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		if err != nil { // "max"
			return 0
		}
		return v
	}
	return 0
}
