package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeNIC adds a PCI network device to a fake sysfs under root.
func fakeNIC(t *testing.T, root, pci, vendor, driver string) {
	t.Helper()
	dir := filepath.Join(root, "sys/bus/pci/devices", pci)
	drv := filepath.Join(root, "sys/bus/pci/drivers", driver)
	for _, d := range []string{dir, drv} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, v := range map[string]string{"class": "0x020000", "vendor": "0x" + vendor, "device": "0x1017", "numa_node": "0"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(drv, filepath.Join(dir, "driver")); err != nil {
		t.Fatal(err)
	}
}

// nics lists the cards against the matrix: a ConnectX stays on mlx5_core, an unknown card falls
// back to AF_XDP; -binding answers the installer for one port (OS-07, ADR-0179).
func TestNICsSubcommand(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sys/devices/system/cpu"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sys/devices/system/cpu/online"), []byte("0-3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeNIC(t, root, "0000:af:00.0", "15b3", "mlx5_core")
	fakeNIC(t, root, "0000:02:00.0", "14e4", "tg3")
	fakeNIC(t, root, "0000:3b:00.0", "8086", "ice")

	for pci, want := range map[string]string{"0000:af:00.0": "kernel", "0000:02:00.0": "af_xdp", "0000:3b:00.0": "vfio-pci"} {
		out, errf := captureFile(t), captureFile(t)
		if code := runNICs([]string{"-root", root, "-binding", pci}, out, errf); code != exitOK || strings.TrimSpace(readAll(t, out)) != want {
			t.Errorf("%s: exit %d binding %q, want %q (%s)", pci, code, readAll(t, out), want, readAll(t, errf))
		}
	}
	out, errf := captureFile(t), captureFile(t)
	if code := runNICs([]string{"-root", root, "-binding", "0000:99:00.0"}, out, errf); code != exitConfig {
		t.Errorf("an unknown address: exit %d", code)
	}

	out, errf = captureFile(t), captureFile(t)
	if code := runNICs([]string{"-root", root}, out, errf); code != exitOK {
		t.Fatalf("exit %d: %s", code, readAll(t, errf))
	}
	table := readAll(t, out)
	for _, want := range []string{"DPDK net_mlx5 (stays on mlx5_core)", "DPDK net_ice (vfio-pci)", "AF_XDP on the kernel driver", "fallback"} {
		if !strings.Contains(table, want) {
			t.Errorf("table lacks %q:\n%s", want, table)
		}
	}

	out = captureFile(t)
	if code := runNICs([]string{"-root", root, "-json"}, out, errf); code != exitOK {
		t.Fatalf("json: exit %d", code)
	}
	var rows []struct {
		Binding string `json:"binding"`
	}
	if err := json.Unmarshal([]byte(readAll(t, out)), &rows); err != nil || len(rows) != 3 {
		t.Fatalf("json: %v %d rows", err, len(rows))
	}
}
