package main

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The console support bundle (OS-08 open item, DOC-05) holds the redacted configuration, the
// licence state and a manifest, and is audited.
func TestSupportBundleSubcommand(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(cfgPath, []byte(`{"data_dir":"`+dir+`","api":{"disabled":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "bundle.tar.gz")
	stdout, stderr := captureFile(t), captureFile(t)
	if code := run([]string{"support-bundle", "-config", cfgPath, "-out", out}, stdout, stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, readAll(t, stderr))
	}
	if !strings.Contains(readAll(t, stdout), "support bundle written to "+out) {
		t.Fatalf("stdout: %s", readAll(t, stdout))
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	files := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		files[filepath.Base(h.Name)+"|"+h.Name] = string(b)
	}
	var have []string
	found := func(suffix string) string {
		for k, v := range files {
			if strings.HasSuffix(k, suffix) {
				return v
			}
		}
		return ""
	}
	for k := range files {
		have = append(have, k)
	}
	if found("manifest.json") == "" || !strings.Contains(found("license.json"), `"state": "unlicensed"`) || found("config/running.json") == "" {
		t.Fatalf("bundle files: %v", have)
	}
	if strings.Contains(found("config/running.json"), "$argon2") {
		t.Fatal("password hash in the bundle")
	}
	al := readAuditActions(t, filepath.Join(dir, "audit"))
	if !strings.Contains(al, "system.support_bundle") {
		t.Fatalf("not audited: %s", al)
	}
}

func readAuditActions(t *testing.T, dir string) string {
	t.Helper()
	var all strings.Builder
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		all.Write(b)
	}
	return all.String()
}
