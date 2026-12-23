package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hwlayout prints the layout and the plan's hugepage default for the installer, and refuses an
// unknown GENCORE_TIER (ADR-0084). It reads this machine's sysfs.
func TestHWLayoutSubcommand(t *testing.T) {
	if _, err := os.Stat("/sys/devices/system/cpu/online"); err != nil {
		t.Skip("no sysfs")
	}
	run := func(args ...string) (int, string, string) {
		dir := t.TempDir()
		out, _ := os.Create(filepath.Join(dir, "out"))
		errf, _ := os.Create(filepath.Join(dir, "err"))
		code := runHWLayout(args, out, errf)
		_ = out.Close()
		_ = errf.Close()
		o, _ := os.ReadFile(filepath.Join(dir, "out"))
		e, _ := os.ReadFile(filepath.Join(dir, "err"))
		return code, string(o), string(e)
	}
	code, out, errs := run("-tier", "edge")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, k := range []string{"VPP_MAIN=", "VPP_WORKERS=", "ISOLATE=", "HUGEPAGES_DEFAULT=", "CLICKHOUSE_DEFAULT="} {
		if !strings.Contains(out, k) {
			t.Fatalf("%s missing:\n%s", k, out)
		}
	}
	if !strings.Contains(out, "HUGEPAGES_DEFAULT=512\n") && !strings.Contains(out, "HUGEPAGES_DEFAULT=1024\n") {
		t.Fatalf("hugepages:\n%s", out)
	}
	// Enterprise always runs a local ClickHouse (ADR-0084); an operator's worker list keeps the tier.
	if code, out, errs := run("-tier", "enterprise", "-workers", "1"); code != exitOK || !strings.Contains(out, "CLICKHOUSE_DEFAULT=local\n") {
		t.Fatalf("enterprise: %d %s %s", code, out, errs)
	}
	if code, _, errs := run("-tier", "huge"); code != exitConfig || !strings.Contains(errs, "unknown tier") {
		t.Fatalf("unknown tier accepted: %d %s", code, errs)
	}
}
