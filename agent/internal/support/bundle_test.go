package support

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeRunner struct{}

func (fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "vppctl" {
		return nil, errors.New("executable file not found")
	}
	return []byte(name + " " + strings.Join(args, " ") + "\n"), nil
}

func untar(t *testing.T, b []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(tr)
		out[h.Name] = string(data)
	}
	return out
}

func TestBundle(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "etc/frr"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/frr/frr.conf"), []byte("router bgp 65010\n neighbor 203.0.113.1 password s3cr3t-md5\n password zebra\n"), 0o640)
	doc := map[string]any{
		"system": map[string]any{"admin_users": []any{
			map[string]any{"name": "admin", "password_hash": "secret://admin-password"},
			map[string]any{"name": "aud", "password_hash": "$argon2id$v=19$m=65536,t=3,p=4$abc$def"},
		}},
		"vpn": map[string]any{"ipsec": []any{map[string]any{"name": "hq", "psk": "inline-psk-value"}}},
	}
	redacted, err := RedactDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	items := []Item{
		JSONItem("config/running.json", func(context.Context) (any, error) { return redacted, nil }),
		JSONItem("broken.json", func(context.Context) (any, error) { return nil, errors.New("store closed") }),
	}
	items = append(items, EngineFiles(root)...)
	items = append(items, Commands(fakeRunner{})...)
	items = append(items, Item{Name: "big.txt", Data: func(context.Context) ([]byte, error) { return bytes.Repeat([]byte("x"), 5000), nil }})
	var buf bytes.Buffer
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	m, err := Write(context.Background(), &buf, Options{Hostname: "bo/fw 01", DeviceID: "dev-1", Version: "dev", Items: items, Now: func() time.Time { return now }, MaxItemBytes: 2000})
	if err != nil {
		t.Fatal(err)
	}
	files := untar(t, buf.Bytes())
	prefix := "gencore-support-bo_fw_01-20261116-120000/"
	cfg := files[prefix+"config/running.json"]
	if !strings.Contains(cfg, "secret://admin-password") || strings.Contains(cfg, "argon2id") || strings.Contains(cfg, "inline-psk-value") || strings.Count(cfg, Redacted) != 2 {
		t.Fatalf("config not redacted:\n%s", cfg)
	}
	frr := files[prefix+"engines/frr.conf"]
	if strings.Contains(frr, "s3cr3t") || strings.Contains(frr, "zebra") || !strings.Contains(frr, "neighbor 203.0.113.1 password "+Redacted) {
		t.Fatalf("frr not redacted:\n%s", frr)
	}
	if _, ok := files[prefix+"engines/kea-dhcp4.conf"]; ok {
		t.Fatal("missing file should not be in the bundle")
	}
	if !strings.HasSuffix(files[prefix+"big.txt"], "[truncated by support bundle]\n") {
		t.Fatal("large item not truncated")
	}
	if !strings.Contains(files[prefix+"logs/gencore-agent.log"], "journalctl -u gencore-agent") {
		t.Fatal("command output missing")
	}
	var mf Manifest
	if err := json.Unmarshal([]byte(files[prefix+"manifest.json"]), &mf); err != nil {
		t.Fatal(err)
	}
	if mf.Errors["broken.json"] != "store closed" || mf.Errors["vpp/show-version.txt"] == "" || mf.Errors["engines/kea-dhcp4.conf"] == "" || mf.DeviceID != "dev-1" {
		t.Fatalf("manifest = %+v", mf)
	}
	if len(m.Files) != len(mf.Files) {
		t.Fatal("manifest mismatch")
	}
}

func TestAgentRuntime(t *testing.T) {
	for _, it := range AgentRuntime() {
		b, err := it.Data(t.Context())
		if err != nil || len(b) == 0 {
			t.Fatalf("%s: %d bytes, %v", it.Name, len(b), err)
		}
	}
}
