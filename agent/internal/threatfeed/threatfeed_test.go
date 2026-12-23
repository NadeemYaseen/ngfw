package threatfeed

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func pfx(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func eq(t *testing.T, got, want []netip.Prefix) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestSubtract(t *testing.T) {
	got := Subtract(pfx("10.0.0.0/30", "192.0.2.0/24", "2001:db8::/126"), pfx("10.0.0.1/32", "192.0.2.0/23", "2001:db8::/64"))
	eq(t, got, pfx("10.0.0.0/32", "10.0.0.2/31"))
	eq(t, Subtract(pfx("198.51.100.0/24"), nil), pfx("198.51.100.0/24"))
}

func cfgWith(feeds ...appconfig.Feed) *appconfig.Config {
	c := &appconfig.Config{}
	c.Security.Feeds = feeds
	return c
}

func TestFetchCacheAndFailure(t *testing.T) {
	var body atomic.Value
	body.Store("198.51.100.1\n198.51.100.2\n")
	var status atomic.Int32
	status.Store(200)
	var conditional atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v1"` && body.Load().(string) == "198.51.100.1\n198.51.100.2\n" {
			conditional.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if s := int(status.Load()); s != 200 {
			w.WriteHeader(s)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer srv.Close()

	dir := t.TempDir()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	changes := 0
	m := New(Options{Dir: dir, Client: srv.Client(), Now: func() time.Time { return now }, OnChange: func() { changes++ }})
	f := appconfig.Feed{Name: "c2", Type: "ip", URL: srv.URL + "/list.txt"}
	other := appconfig.Feed{Name: "rules", Type: "suricata-rules", URL: srv.URL}
	m.Set(cfgWith(f, other))
	if len(m.Status()) != 1 {
		t.Fatalf("status %+v", m.Status())
	}
	ctx := context.Background()
	m.refreshDue(ctx)
	eq(t, m.Networks("c2"), pfx("198.51.100.1/32", "198.51.100.2/32"))
	if changes != 1 {
		t.Fatalf("changes %d", changes)
	}
	// Not due yet; then due, unchanged (304).
	m.refreshDue(ctx)
	now = now.Add(time.Hour)
	m.refreshDue(ctx)
	if conditional.Load() != 1 || changes != 1 {
		t.Fatalf("conditional %d changes %d", conditional.Load(), changes)
	}
	// The exclusions take the appliance's own address out.
	if !m.SetExclusions(pfx("198.51.100.2/32")) {
		t.Fatal("exclusions not changed")
	}
	eq(t, m.Networks("c2"), pfx("198.51.100.1/32"))
	m.SetExclusions(nil)

	// A failing source keeps the last good list and reports the error.
	body.Store("<html>blocked</html>\n")
	now = now.Add(time.Hour)
	m.refreshDue(ctx)
	if st := m.Status()[0]; st.Error == "" || st.Networks != 2 {
		t.Fatalf("status after a bad body %+v", st)
	}
	status.Store(503)
	now = now.Add(time.Hour)
	m.refreshDue(ctx)
	if st := m.Status()[0]; !strings.Contains(st.Error, "503") || st.Networks != 2 {
		t.Fatalf("status after 503 %+v", st)
	}
	// A restarted agent starts from the cache, with no fetch.
	m2 := New(Options{Dir: dir, Client: srv.Client(), Now: func() time.Time { return now }})
	m2.Set(cfgWith(f))
	eq(t, m2.Networks("c2"), pfx("198.51.100.1/32", "198.51.100.2/32"))

	// A new list replaces it.
	status.Store(200)
	body.Store("203.0.113.5\n")
	now = now.Add(time.Hour)
	m.refreshDue(ctx)
	eq(t, m.Networks("c2"), pfx("203.0.113.5/32"))
	if changes != 2 {
		t.Fatalf("changes %d", changes)
	}
	// Removing the feed forgets it.
	if !m.Set(cfgWith()) || m.Networks("c2") != nil {
		t.Fatal("removed feed still resolves")
	}
}

func TestUpdateRepositoryFeed(t *testing.T) {
	dir := t.TempDir()
	m := New(Options{Dir: dir})
	m.Set(cfgWith(appconfig.Feed{Name: "central-c2", Type: "ip"}))
	if st := m.Status()[0]; st.Source != "update" || st.Error == "" || st.Networks != 0 {
		t.Fatalf("before installation %+v", st)
	}
	if err := os.MkdirAll(filepath.Join(dir, "update"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "update", "central-c2.txt"), []byte("192.0.2.1\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if !m.Installed("central-c2") {
		t.Fatal("installation not reported as a change")
	}
	if st := m.Status()[0]; st.Error != "" || st.Networks != 1 {
		t.Fatalf("after installation %+v", st)
	}
}
