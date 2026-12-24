package urlcat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

func TestDNSPlanLimit(t *testing.T) {
	m := New(Options{Dir: t.TempDir()})
	m.cats = map[string]*category{
		"small": {name: "small", have: true, domains: 1000},
		"mid":   {name: "mid", have: true, domains: MaxDNSDomains - 1000},
		"big":   {name: "big", have: true, domains: 3_000_000},
		"new":   {name: "new"},
	}
	got := m.dnsPlan([]string{"big", "mid", "new", "small"})
	want := map[string]string{"small": DNSEnforced, "mid": DNSEnforced, "big": DNSTooLarge, "new": DNSPending}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %s, want %s", k, got[k], v)
		}
	}
}

func TestSyncZones(t *testing.T) {
	lists := map[string][]byte{"gambling": ut1Archive(t, "gambling", "bet.example", "casino.example")}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := lists[strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), ".tar.gz")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	cfg := &appconfig.Config{Policy: &policy.Policy{AppObjects: []policy.AppObject{{Name: "x", WebCategories: []string{"gambling", "adult"}}}}}
	cfg.Security.URLCategories.Source = srv.URL + "/"
	dir := t.TempDir()
	rpz := filepath.Join(dir, "rpz")
	m := New(Options{Dir: dir, RPZDir: rpz})
	m.Set(cfg)
	m.refreshDue(context.Background())

	if z := m.syncZones([]string{"adult", "gambling"}); strings.Join(z, ",") != "adult.cat.gencore.,gambling.cat.gencore." {
		t.Fatalf("written %v", z)
	}
	g, err := os.ReadFile(filepath.Join(rpz, "gambling.cat.gencore.zone"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"$ORIGIN gambling.cat.gencore.", "@ SOA ", "bet.example CNAME .", "*.casino.example CNAME ."} {
		if !strings.Contains(string(g), want) {
			t.Errorf("gambling zone lacks %q:\n%s", want, g)
		}
	}
	if a, _ := os.ReadFile(filepath.Join(rpz, "adult.cat.gencore.zone")); strings.Contains(string(a), "CNAME") {
		t.Errorf("adult has no list yet, its zone must be empty:\n%s", a)
	}
	if st, _ := os.Stat(filepath.Join(rpz, "gambling.cat.gencore.zone")); st.Mode().Perm() != 0o644 {
		t.Errorf("zone mode %v", st.Mode())
	}
	st, _ := m.Status()
	for _, c := range st {
		if want := map[string]string{"adult": DNSPending, "gambling": DNSEnforced}[c.Name]; c.DNS != want {
			t.Errorf("%s: dns %q, want %q", c.Name, c.DNS, want)
		}
	}
	// Nothing changed: nothing written.
	if z := m.syncZones([]string{"adult", "gambling"}); len(z) != 0 {
		t.Fatalf("rewritten %v", z)
	}
	// adult's list arrives; gambling is no longer blocked by DNS.
	lists["adult"] = ut1Archive(t, "adult", "xxx.example")
	m.mu.Lock()
	m.cats["adult"].next = m.cats["adult"].checked // due now
	m.mu.Unlock()
	m.refreshDue(context.Background())
	if z := m.syncZones([]string{"adult"}); strings.Join(z, ",") != "adult.cat.gencore." {
		t.Fatalf("written %v", z)
	}
	if _, err := os.Stat(filepath.Join(rpz, "gambling.cat.gencore.zone")); !os.IsNotExist(err) {
		t.Fatalf("gambling's zone kept: %v", err)
	}
	if a, _ := os.ReadFile(filepath.Join(rpz, "adult.cat.gencore.zone")); !strings.Contains(string(a), "xxx.example CNAME .") {
		t.Errorf("adult zone:\n%s", a)
	}
}
