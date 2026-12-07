package sysinfo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCgroupMemoryMax(t *testing.T) {
	d := t.TempDir()
	self := filepath.Join(d, "cgroup")
	unit := filepath.Join(d, "fs", "system.slice", "gencore-agent.service")
	if err := os.MkdirAll(unit, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(self, []byte("0::/system.slice/gencore-agent.service\n"), 0o644)
	_ = os.WriteFile(filepath.Join(unit, "memory.max"), []byte("1610612736\n"), 0o644)
	if got := cgroupMemoryMax(self, filepath.Join(d, "fs")); got != 1610612736 {
		t.Fatalf("limit %d", got)
	}
	_ = os.WriteFile(filepath.Join(unit, "memory.max"), []byte("max\n"), 0o644)
	if got := cgroupMemoryMax(self, filepath.Join(d, "fs")); got != 0 {
		t.Fatalf("unlimited read as %d", got)
	}
	if got := cgroupMemoryMax(filepath.Join(d, "none"), d); got != 0 {
		t.Fatalf("no cgroup file: %d", got)
	}
}

// The agent can switch transparent huge pages off for itself.
func TestDisableTHP(t *testing.T) {
	if err := DisableTHP(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skip(err)
	}
	if strings.Contains(string(b), "THP_enabled:") && !strings.Contains(string(b), "THP_enabled:\t0") {
		t.Fatalf("THP still enabled: %s", b)
	}
}
