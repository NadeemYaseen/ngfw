package install_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gencore/ngfw/pkg/chschema"
)

// TestInstallerSplitsMigrationsAsCentral runs the installer's schema step (the Python embedded
// in install.sh) against a fake ClickHouse and checks that it sends every migration as the same
// statements Central's migrator applies (pkg/chschema). A ';' in a trailing comment once split
// 013_dhcp_dns.sql mid-table and failed every fresh install (lab, 2026-12-25).
func TestInstallerSplitsMigrationsAsCentral(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	src, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)python3 - "\$f" "\$ch_url" <<'EOF'\n(.*?)\nEOF\n`).FindSubmatch(src)
	if m == nil {
		t.Fatal("schema step not found in install.sh")
	}
	script := filepath.Join(t.TempDir(), "schema.py")
	if err := os.WriteFile(script, m[1], 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(b))
		mu.Unlock()
	}))
	defer srv.Close()
	files, _ := filepath.Glob("../../central/migrations/clickhouse/*.sql")
	if len(files) == 0 {
		t.Fatal("no migrations")
	}
	for _, f := range files {
		mu.Lock()
		got = nil
		mu.Unlock()
		if out, err := exec.Command("python3", "-I", script, f, srv.URL).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", f, err, out)
		}
		sql, _ := os.ReadFile(f)
		want := chschema.Statements(string(sql))
		norm := func(s []string) []string {
			out := make([]string, len(s))
			for i, x := range s {
				out[i] = strings.TrimSpace(x)
			}
			return out
		}
		mu.Lock()
		sent := slices.Clone(got)
		mu.Unlock()
		if !slices.Equal(norm(sent), norm(want)) {
			t.Errorf("%s: the installer sends %d statements, Central %d; first difference:\n%s", filepath.Base(f), len(sent), len(want), firstDiff(norm(sent), norm(want)))
		}
	}
}

func firstDiff(a, b []string) string {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return "installer: " + a[i] + "\ncentral:   " + b[i]
		}
	}
	return "(one list is longer)"
}
