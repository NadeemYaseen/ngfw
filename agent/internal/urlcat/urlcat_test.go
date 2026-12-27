package urlcat

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
	"github.com/gencore/ngfw/pkg/urlcat"
)

func archive(name, domains string) []byte {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: name + "/domains", Mode: 0o644, Size: int64(len(domains)), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte(domains))
	_ = tw.Close()
	_ = gz.Close()
	return b.Bytes()
}

type ut1 struct {
	mu       sync.Mutex
	lists    map[string][]byte
	modified map[string]string
	gets     map[string]int
}

func (u *ut1) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	defer u.mu.Unlock()
	name := r.URL.Path[len("/ut1/") : len(r.URL.Path)-len(".tar.gz")]
	u.gets[name]++
	body, ok := u.lists[name]
	if !ok {
		http.Error(w, "gone", http.StatusBadGateway)
		return
	}
	if r.Header.Get("If-Modified-Since") == u.modified[name] {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Last-Modified", u.modified[name])
	_, _ = w.Write(body)
}

func config(source string, cats ...string) *appconfig.Config {
	return &appconfig.Config{
		Security: appconfig.Security{URLCategories: appconfig.URLCategories{Source: source}},
		Policy:   &policy.Policy{AppObjects: []policy.AppObject{{Name: "web", WebCategories: cats}}},
	}
}

func lookup(t *testing.T, path, host string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	db, err := urlcat.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return db.Categories(db.Lookup(host))
}

func TestManager(t *testing.T) {
	u := &ut1{
		lists:    map[string][]byte{"gambling": archive("gambling", "casino.example\n"), "adult": archive("adult", "x.example\ncasino.example\n")},
		modified: map[string]string{"gambling": "Mon, 21 Dec 2026 10:00:00 GMT", "adult": "Mon, 21 Dec 2026 10:00:00 GMT"},
		gets:     map[string]int{},
	}
	srv := httptest.NewTLSServer(u)
	defer srv.Close()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	cfg := config(srv.URL+"/ut1/", "gambling", "adult", "gambling")
	changes := 0
	newM := func() *Manager {
		return New(Options{Dir: dir, Client: srv.Client(), Now: func() time.Time { return now }, Config: func() *appconfig.Config { return cfg }, OnChange: func() { changes++ }})
	}
	m := newM()
	step := func() {
		m.Set(cfg)
		m.refreshDue(context.Background())
		if m.rebuildIfDirty() && m.o.OnChange != nil {
			m.o.OnChange()
		}
	}
	if p, id := m.Current(); p != "" || id != 0 {
		t.Fatal("a database before any download")
	}
	step()
	path, id := m.Current()
	if id == 0 || changes != 1 {
		t.Fatalf("not built: %q %x %d", path, id, changes)
	}
	if got := lookup(t, path, "www.casino.example"); !slices.Equal(got, []string{"adult", "gambling"}) {
		t.Fatalf("lookup: %v", got)
	}
	if got := m.Categories("www.casino.example"); !slices.Equal(got, []string{"adult", "gambling"}) {
		t.Fatalf("Categories: %v", got)
	}
	// Not due: nothing fetched; due and unchanged: a conditional request, no rebuild.
	step()
	now = now.Add(25 * time.Hour)
	step()
	if u.gets["gambling"] != 2 || changes != 1 {
		t.Fatalf("gets %v changes %d", u.gets, changes)
	}
	// A failing source keeps the last good list and says so.
	u.mu.Lock()
	delete(u.lists, "adult")
	u.mu.Unlock()
	now = now.Add(25 * time.Hour)
	step()
	st, db := m.Status()
	if st[0].Name != "adult" || st[0].Error == "" || st[0].Domains != 2 || db.Domains != 2 || changes != 1 {
		t.Fatalf("failure: %+v %+v", st, db)
	}
	// A changed list rebuilds.
	u.mu.Lock()
	u.lists["gambling"], u.modified["gambling"] = archive("gambling", "casino.example\nbets.example\n"), "Wed, 23 Dec 2026 10:00:00 GMT"
	u.mu.Unlock()
	now = now.Add(25 * time.Hour)
	step()
	if _, id2 := m.Current(); id2 == id || changes != 2 || !slices.Equal(lookup(t, path, "bets.example"), []string{"gambling"}) {
		t.Fatalf("not rebuilt: %x %d", id2, changes)
	}
	// A restarted agent uses what is on disk without rebuilding or fetching early.
	_, id = m.Current()
	m = newM()
	before := u.gets["gambling"]
	step()
	if _, id2 := m.Current(); id2 != id || changes != 2 || u.gets["gambling"] != before {
		t.Fatalf("restart: id %x/%x changes %d gets %d/%d", id, id2, changes, u.gets["gambling"], before)
	}
	// Category no longer named: rebuilt without it; none at all: no database.
	cfg = config(srv.URL+"/ut1/", "gambling")
	step()
	if got := lookup(t, path, "x.example"); got != nil || changes != 3 {
		t.Fatalf("adult still in: %v", got)
	}
	cfg = config(srv.URL + "/ut1/")
	step()
	if p, id := m.Current(); p != "" || id != 0 || changes != 4 || m.Categories("casino.example") != nil {
		t.Fatalf("no categories: %q %x", p, id)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("database left")
	}
}

// TestManagerUpdateRepository: with source update-repository the lists are the copies the
// updater installed, taken when they change, and only used categories are wanted.
func TestManagerUpdateRepository(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	cfg := config(appconfig.URLCategorySourceUpdates, "gambling")
	changes := 0
	newM := func() *Manager {
		return New(Options{Dir: dir, Now: func() time.Time { return now }, Config: func() *appconfig.Config { return cfg }, OnChange: func() { changes++ }})
	}
	m := newM()
	step := func() {
		m.Set(cfg)
		m.refreshDue(context.Background())
		if m.rebuildIfDirty() {
			changes++
		}
	}
	step()
	st, _ := m.Status()
	if len(st) != 1 || !strings.Contains(st[0].Error, "feeds/urlcat/gambling.tar.gz") || changes != 0 {
		t.Fatalf("before the updater: %+v", st)
	}
	if !m.Wants("gambling") || m.Wants("adult") {
		t.Fatal("Wants")
	}
	install := func(domains string) {
		if err := os.MkdirAll(m.UpdateDir(), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(m.UpdateDir(), "gambling.tar.gz"), archive("gambling", domains), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	install("casino.example\n")
	now = now.Add(2 * time.Minute) // the retry after a missing copy
	step()
	if path, _ := m.Current(); changes != 1 || !slices.Equal(lookup(t, path, "casino.example"), []string{"gambling"}) {
		t.Fatalf("installed copy not used (%d changes)", changes)
	}
	// Unchanged: no rebuild; a new copy: taken at the next check, also after a restart.
	now = now.Add(2 * time.Minute)
	step()
	if changes != 1 {
		t.Fatalf("rebuilt without a change: %d", changes)
	}
	m = newM()
	step()
	if changes != 1 {
		t.Fatalf("restart rebuilt: %d", changes)
	}
	install("casino.example\nbet.example\n")
	m.Installed("gambling") // the updater's report: read now, not at the next minute
	step()
	if path, _ := m.Current(); changes != 2 || !slices.Equal(lookup(t, path, "bet.example"), []string{"gambling"}) {
		t.Fatalf("new copy not taken after restart (%d changes)", changes)
	}
	cfg.Security.URLCategories.Source = ""
	m.Set(cfg)
	if m.Wants("gambling") {
		t.Fatal("wanted with an Internet source")
	}
}

// TestManagerDomainFeed (ADR-0148): a domain feed's category is fetched from the feed's URL,
// parsed in the feed formats, built into the database beside a UT1 category and written as an
// RPZ zone; a changed URL fetches again; the update repository is not asked for it.
func TestManagerDomainFeed(t *testing.T) {
	u := &ut1{
		lists:    map[string][]byte{"gambling": archive("gambling", "casino.example\n")},
		modified: map[string]string{"gambling": "Mon, 21 Dec 2026 10:00:00 GMT"},
		gets:     map[string]int{},
	}
	var feedGets []string
	feedBody := "# malware domains\n0.0.0.0 c2.example\n||phish.example^\nplain.example\n"
	mux := http.NewServeMux()
	mux.Handle("/ut1/", u)
	mux.HandleFunc("/feeds/", func(w http.ResponseWriter, r *http.Request) {
		feedGets = append(feedGets, r.URL.Path)
		if r.Header.Get("If-Modified-Since") == "Tue, 22 Dec 2026 10:00:00 GMT" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Last-Modified", "Tue, 22 Dec 2026 10:00:00 GMT")
		_, _ = w.Write([]byte(feedBody))
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	dir, rpz := t.TempDir(), t.TempDir()
	cfg := config(srv.URL+"/ut1/", "gambling", "feed-malware")
	cfg.Security.Feeds = []appconfig.Feed{{Name: "malware", Type: "domain", URL: srv.URL + "/feeds/a.txt"}}
	m := New(Options{Dir: dir, Client: srv.Client(), RPZDir: rpz, Now: func() time.Time { return now }, Config: func() *appconfig.Config { return cfg }})
	step := func() {
		m.Set(cfg)
		m.refreshDue(context.Background())
		m.rebuildIfDirty()
		m.syncZones([]string{"feed-malware"})
	}
	step()
	path, id := m.Current()
	if id == 0 {
		t.Fatal("not built")
	}
	for host, want := range map[string][]string{
		"www.c2.example": {"feed-malware"}, "phish.example": {"feed-malware"}, "plain.example": {"feed-malware"},
		"casino.example": {"gambling"}, "other.example": nil,
	} {
		if got := lookup(t, path, host); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", host, got, want)
		}
	}
	if st, _ := m.Status(); len(st) != 2 || st[0].Name != "feed-malware" || st[0].Domains != 3 || st[0].Error != "" || st[0].DNS != DNSEnforced {
		t.Errorf("status: %+v", st)
	}
	zone, err := os.ReadFile(filepath.Join(rpz, "feed-malware.cat.gencore.zone"))
	if err != nil || !strings.Contains(string(zone), "c2.example CNAME .\n*.c2.example CNAME .\n") {
		t.Errorf("zone: %v\n%s", err, zone)
	}
	// The feed's own interval (1h by default), not the categories' 24h; unchanged: a
	// conditional request.
	now = now.Add(61 * time.Minute)
	step()
	if len(feedGets) != 2 || u.gets["gambling"] != 1 {
		t.Errorf("feed gets %v, UT1 gets %v", feedGets, u.gets)
	}
	// A new URL is fetched at once.
	cfg.Security.Feeds[0].URL = srv.URL + "/feeds/b.txt"
	step()
	if len(feedGets) != 3 || feedGets[2] != "/feeds/b.txt" {
		t.Errorf("feed gets after the URL change: %v", feedGets)
	}
	// The update repository is for UT1 lists only.
	if m.Wants("feed-malware") {
		t.Error("the updater is asked for a feed's list")
	}
}

// TestManagerDomainFeedFromUpdates (ADR-0148): a domain feed without a URL reads the copy the
// updater installed; until then it says which target it waits for; the updater is asked for it.
func TestManagerDomainFeedFromUpdates(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	cfg := config("", "feed-malware")
	cfg.Security.Feeds = []appconfig.Feed{{Name: "malware", Type: "domain"}}
	m := New(Options{Dir: dir, Now: func() time.Time { return now }, Config: func() *appconfig.Config { return cfg }})
	step := func() {
		m.Set(cfg)
		m.refreshDue(context.Background())
		m.rebuildIfDirty()
	}
	step()
	if st, _ := m.Status(); len(st) != 1 || !strings.Contains(st[0].Error, "feeds/domains/malware.txt") {
		t.Fatalf("before the updater: %+v", st)
	}
	if !m.Wants("feed-malware") || m.Wants("gambling") {
		t.Fatal("Wants")
	}
	if err := os.MkdirAll(m.UpdateDir(), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.UpdateDir(), "feed-malware.list"), []byte("c2.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.Installed("feed-malware")
	now = now.Add(time.Second)
	step()
	path, id := m.Current()
	if id == 0 || !slices.Equal(lookup(t, path, "x.c2.example"), []string{"feed-malware"}) {
		t.Fatalf("not built from the installed copy: %q %x", path, id)
	}
}

func TestWantedIncludesReport(t *testing.T) {
	cfg := &appconfig.Config{Policy: &policy.Policy{AppObjects: []policy.AppObject{{Name: "bad", WebCategories: []string{"gambling", "adult"}}}}}
	cfg.Security.URLCategories.Report = []string{"social_networks", "gambling"}
	if got := Wanted(cfg); !slices.Equal(got, []string{"adult", "gambling", "social_networks"}) {
		t.Fatalf("wanted %v", got)
	}
	cfg.Policy = nil
	if got := Wanted(cfg); !slices.Equal(got, []string{"gambling", "social_networks"}) {
		t.Fatalf("report only: %v", got)
	}
}
