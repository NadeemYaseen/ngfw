package sysinfo

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestRead(t *testing.T) {
	dir := t.TempDir()
	r := New(Options{Root: "testdata", Paths: []string{dir, dir + "/.", "/nonexistent-gencore"}})
	res, err := r.Read()
	if err != nil {
		t.Fatal(err)
	}
	if res.UptimeSeconds != 12345.67 || res.Load != [3]float64{0.5, 0.4, 0.3} || res.MemTotalBytes != 16000000*1024 ||
		res.MemAvailBytes != 4000000*1024 || res.MemUsedPct != 75 || res.HugepagesTotal != 1024 {
		t.Fatalf("resources = %+v", res)
	}
	if len(res.Disks) != 1 || res.Disks[0].TotalBytes == 0 {
		t.Fatalf("disks (same filesystem reported once, missing paths skipped) = %+v", res.Disks)
	}
	if err := New(Options{Root: "testdata", Paths: []string{dir}, Threshold: 100.1}).Check(context.Background()); err != nil {
		t.Fatalf("check below threshold: %v", err)
	}
	err = New(Options{Root: "testdata", Paths: []string{dir}, Threshold: 0.0001}).Check(context.Background())
	if err == nil || !strings.Contains(err.Error(), "full") {
		t.Fatalf("check above threshold: %v", err)
	}
}

func TestFullDisksSkipsReadOnly(t *testing.T) {
	disks := []Disk{
		{Path: "/", UsedPct: 100, ReadOnly: true},
		{Path: "/var", UsedPct: 95},
		{Path: "/var/log", UsedPct: 40},
	}
	got := fullDisks(disks, 90)
	if len(got) != 1 || got[0] != "/var is 95% full" {
		t.Fatalf("fullDisks = %q", got)
	}
}

func TestOnlineCPUs(t *testing.T) {
	for in, want := range map[string]int{"0-3\n": 4, "0-3,6\n": 5, "0,2,4-5\n": 4, "0\n": 1} {
		root := t.TempDir()
		if err := os.MkdirAll(root+"/sys/devices/system/cpu", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root+"/sys/devices/system/cpu/online", []byte(in), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := onlineCPUs(root); got != want {
			t.Errorf("onlineCPUs(%q) = %d, want %d", in, got, want)
		}
	}
	if got := onlineCPUs(t.TempDir()); got != runtime.NumCPU() {
		t.Errorf("without sysfs: %d, want runtime.NumCPU() %d", got, runtime.NumCPU())
	}
}
