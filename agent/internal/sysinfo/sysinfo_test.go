package sysinfo

import (
	"context"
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
