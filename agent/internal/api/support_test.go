package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/pkg/hwprofile"
)

// sysfsFixture writes a minimal 16-CPU box with one NIC (layout as in pkg/hwprofile tests).
func sysfsFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	mk := func(p, content string) {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("sys/devices/system/cpu/online", "0-15")
	for id := 0; id < 16; id++ {
		base := "sys/devices/system/cpu/cpu" + strconv.Itoa(id) + "/topology/"
		mk(base+"core_id", strconv.Itoa(id))
		mk(base+"physical_package_id", "0")
		mk(base+"thread_siblings_list", strconv.Itoa(id))
	}
	mk("proc/meminfo", "MemTotal:       67108864 kB\nMemFree: 1 kB")
	mk("sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages", "0")
	dir := "sys/bus/pci/devices/0000:3b:00.0/"
	mk(dir+"class", "0x020000")
	mk(dir+"vendor", "0x8086")
	mk(dir+"device", "0x1592")
	mk(dir+"numa_node", "0")
	return root
}

type cmdRunner struct{}

func (cmdRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "vppctl" {
		return nil, errors.New("not found")
	}
	return []byte(name + " ok\n"), nil
}

func TestHardwareEndpoint(t *testing.T) {
	env := newEnv(t, true)
	env.srv.opts.HWRoot = sysfsFixture(t)
	aud := env.login("aud", audPW)
	hw := decode[HardwareInfo](t, aud.expect(http.MethodGet, "/api/v1/system/hardware", nil, 200))
	if len(hw.Inventory.CPUs) != 16 || hw.Inventory.MemoryMB != 65536 || len(hw.Inventory.Devices) != 1 || hw.Plan == nil || hw.Tier != hw.AutoTier {
		t.Fatalf("hardware = %+v", hw)
	}
	// The configuration override wins over detection.
	run, _ := env.store.Running()
	run.System.HWProfileOverride = "VIRT"
	if err := env.store.SetCandidate(run); err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.Commit(context.Background(), configstore.CommitOptions{Author: "t", Source: "cli"}); err != nil {
		t.Fatal(err)
	}
	hw = decode[HardwareInfo](t, aud.expect(http.MethodGet, "/api/v1/system/hardware", nil, 200))
	if hw.Override != "VIRT" || hw.Tier != hwprofile.TierVirtual {
		t.Fatalf("override = %+v", hw)
	}
	env.srv.opts.HWRoot = filepath.Join(t.TempDir(), "missing")
	if body := aud.expect(http.MethodGet, "/api/v1/system/hardware", nil, 503); errCode(t, body) != "hardware.unavailable" {
		t.Fatalf("broken sysfs: %s", body)
	}
}

func TestSupportBundleEndpoint(t *testing.T) {
	env := newEnv(t, true)
	env.srv.opts.HWRoot = sysfsFixture(t)
	env.srv.opts.Runner = cmdRunner{}
	env.srv.opts.DeviceID = "dev-1"
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "etc/frr"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/frr/frr.conf"), []byte(" neighbor 1.2.3.4 password topsecret\n"), 0o640)
	env.srv.opts.EngineRoot = root
	env.srv.opts.Dataplane = fakeDataplane{}
	env.login("op", opPW).expect(http.MethodPost, "/api/v1/system/support-bundle", nil, 403)
	admin := env.login("admin", adminPW)
	resp, body := admin.do(http.MethodPost, "/api/v1/system/support-bundle", nil, nil)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/gzip" || !strings.Contains(resp.Header.Get("Content-Disposition"), "gencore-support-gencore-") {
		t.Fatalf("bundle response: %d %v", resp.StatusCode, resp.Header)
	}
	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	files := map[string]string{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		files[h.Name[strings.Index(h.Name, "/")+1:]] = string(b)
	}
	for _, want := range []string{"manifest.json", "version.json", "health.json", "config/status.json", "config/running.json", "config/versions.json", "audit/tail.json", "hardware.json", "dataplane.json", "engines/frr.conf", "logs/gencore-agent.log"} {
		if _, ok := files[want]; !ok {
			t.Errorf("bundle lacks %s (have %d files)", want, len(files))
		}
	}
	if strings.Contains(files["engines/frr.conf"], "topsecret") {
		t.Fatal("frr password leaked")
	}
	// The aud user has an inline argon2 hash in the running config; it must be redacted.
	if strings.Contains(files["config/running.json"], "$argon2id$") || !strings.Contains(files["config/running.json"], "secret://admin-password") {
		t.Fatalf("running config not redacted:\n%s", files["config/running.json"])
	}
	if !strings.Contains(files["manifest.json"], `"device_id": "dev-1"`) || !strings.Contains(files["manifest.json"], "vpp/show-version.txt") {
		t.Fatalf("manifest = %s", files["manifest.json"])
	}
	entries, _ := env.audit.Tail(5, 0)
	found := false
	for _, e := range entries {
		if e.Action == "system.support_bundle" && e.Actor.Name == "admin" {
			found = true
		}
	}
	if !found {
		t.Fatal("support bundle download not audited")
	}
}
