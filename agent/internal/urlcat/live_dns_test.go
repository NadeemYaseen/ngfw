package urlcat

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

func ut1Archive(t *testing.T, cat string, domains ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte(strings.Join(domains, "\n") + "\n")
	if err := tw.WriteHeader(&tar.Header{Name: cat + "/domains", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

// TestLiveDNSCategories runs the rendered resolver with the zones the manager writes
// (DPI-09, ADR-0094) in a container with Debian's unbound and dig
// (GENCORE_UNBOUND_CONTAINER). The LAN is 127.0.1.0/24 on the resolver's listen address
// 127.0.1.1: gambling is denied to the LAN, adult to its upper half (127.0.1.128/25), and
// social networks to the LAN after an allow for a part of it, so not by DNS.
func TestLiveDNSCategories(t *testing.T) {
	ctr := os.Getenv("GENCORE_UNBOUND_CONTAINER")
	if ctr == "" {
		t.Skip("GENCORE_UNBOUND_CONTAINER not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	sh := func(script string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	must := func(script string) string {
		t.Helper()
		out, err := sh(script)
		if err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
		return out
	}
	stop := func() { _ = exec.Command("docker", "exec", ctr, "sh", "-c", "pkill -x unbound; true").Run() }
	t.Cleanup(stop)
	stop()

	lists := map[string][]byte{
		"gambling":        ut1Archive(t, "gambling", "example.org"),
		"adult":           ut1Archive(t, "adult", "example.net"),
		"social_networks": ut1Archive(t, "social_networks", "iana.org"),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := lists[strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), ".tar.gz")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()

	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{{Name: "lan0", IPConfig: appconfig.IPConfig{Addresses: []string{"127.0.1.1/24"}}}}
	cfg.Network.DNS.Resolver = &appconfig.Resolver{ListenInterfaces: []string{"lan0"}}
	cfg.Security.URLCategories.Source = srv.URL + "/"
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones:          []policy.Zone{{Name: "lan", Interfaces: []string{"lan0"}}, {Name: "wan", Interfaces: []string{"wan0"}}},
		AddressObjects: []policy.AddressObject{{Name: "upper", Type: policy.AddressPrefix, Values: []string{"127.0.1.128/25"}}, {Name: "staff", Type: policy.AddressPrefix, Values: []string{"127.0.1.0/28"}}},
		AppObjects: []policy.AppObject{{Name: "betting", WebCategories: []string{"gambling"}}, {Name: "porn", WebCategories: []string{"adult"}},
			{Name: "social", WebCategories: []string{"social_networks"}}},
		Rules: []policy.Rule{
			{ID: "1", Name: "staff social", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Src: []string{"staff"}, Apps: []string{"social"}, Action: policy.ActionAllow},
			{ID: "2", Name: "no betting", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"betting"}, Action: policy.ActionDeny},
			{ID: "3", Name: "no porn upper", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Src: []string{"upper"}, Apps: []string{"porn"}, Action: policy.ActionDeny},
			{ID: "4", Name: "no social", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Apps: []string{"social"}, Action: policy.ActionDeny},
		}}

	dir := t.TempDir()
	rpz := filepath.Join(dir, "rpz")
	m := New(Options{Dir: dir, RPZDir: rpz, Config: func() *appconfig.Config { return cfg }})
	m.Set(cfg)
	m.refreshDue(ctx)
	dns := render.DNSCategories(cfg)
	if strings.Join(dns, ",") != "adult,gambling" {
		t.Fatalf("DNS categories %v (social networks are shadowed by the staff allow)", dns)
	}
	if z := m.syncZones(dns); len(z) != 2 {
		t.Fatalf("zones written %v", z)
	}

	out, err := render.Unbound{RPZDir: "/var/lib/unbound/rpz"}.Render(&render.Context{Config: cfg, Net: render.NewNetInfo(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "unbound.conf")
	if err := os.WriteFile(conf, out.Files[0].Content, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("unbound.conf:\n%s", out.Files[0].Content)
	cp := func(local, remote string) {
		t.Helper()
		if b, err := exec.CommandContext(ctx, "docker", "cp", local, ctr+":"+remote).CombinedOutput(); err != nil {
			t.Fatalf("docker cp: %v %s", err, b)
		}
	}
	must("mkdir -p /var/lib/unbound/rpz && chown unbound:unbound /var/lib/unbound/rpz && chmod 0750 /var/lib/unbound/rpz")
	cp(conf, "/etc/unbound/unbound.conf")
	// adult's zone is missing at start: the resolver must start anyway.
	cp(render.CategoryZoneFile(rpz, "gambling"), render.CategoryZoneFile("/var/lib/unbound/rpz", "gambling"))
	_, _ = sh("rm -f " + render.CategoryZoneFile("/var/lib/unbound/rpz", "adult"))
	must("unbound-checkconf /etc/unbound/unbound.conf")
	must("unbound-control-setup >/dev/null 2>&1 || true; (unbound -c /etc/unbound/unbound.conf > /tmp/unbound.log 2>&1 &) ; sleep 2; pgrep -x unbound")

	status := func(client, name string) string {
		t.Helper()
		out, _ := sh("dig +time=3 +tries=1 @127.0.1.1 -b " + client + " " + name + " A | grep -o 'status: [A-Z]*'")
		return strings.TrimPrefix(out, "status: ")
	}
	expect := func(client, name string, blocked bool) {
		t.Helper()
		got := status(client, name)
		if blocked != (got == "NXDOMAIN") {
			log, _ := sh("tail -20 /tmp/unbound.log")
			t.Errorf("%s from %s: %s, blocked=%v\n%s", name, client, got, blocked, log)
		}
	}
	expect("127.0.1.10", "example.org", true)
	expect("127.0.1.10", "www.example.org", true) // subdomains too
	expect("127.0.1.200", "example.org", true)    // the narrower network keeps the LAN's tag
	expect("127.0.1.10", "example.net", false)    // adult is for the upper half only
	expect("127.0.1.200", "example.net", false)   // its zone is missing yet
	expect("127.0.1.5", "iana.org", false)        // shadowed: not by DNS
	expect("127.0.0.1", "example.org", false)     // not a LAN client
	// The zone arrives and is reloaded alone.
	cp(render.CategoryZoneFile(rpz, "adult"), render.CategoryZoneFile("/var/lib/unbound/rpz", "adult"))
	must("unbound-control -c /etc/unbound/unbound.conf auth_zone_reload adult.cat.gencore.")
	expect("127.0.1.200", "example.net", true)
	expect("127.0.1.10", "example.net", false)
}
