package sysinfo

import (
	"os"
	"path/filepath"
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
