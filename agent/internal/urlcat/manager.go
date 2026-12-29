// Package urlcat keeps the URL category lists that app objects name (DPI-09, ADR-0089): each a
// UT1 archive fetched from security.url_categories.source with a conditional request, kept as
// the last good copy in <data_dir>/urlcat, and built into one database that gdpi maps
// (pkg/urlcat has the layout).
package urlcat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/urlcat"
)

// DefaultInterval is the refresh interval when none is configured: UT1 changes daily.
const DefaultInterval = 24 * time.Hour

// DBName is the database file in Dir.
const DBName = "url-categories.db"

// Status is one category's state for the API and the UI.
type Status struct {
	Name    string    `json:"name"`
	Domains int       `json:"domains"`
	Updated time.Time `json:"updated,omitzero"` // when the list last changed
	Checked time.Time `json:"checked,omitzero"` // last successful fetch or check
	Error   string    `json:"error,omitempty"`  // the last failure; the last good list stays in use
	// DNS is how the resolver blocks the category (ADR-0094): enforced, pending (no list yet),
	// too_large (left to the data plane), or empty when no rule is enforced by DNS.
	DNS string `json:"dns,omitempty" jsonschema:"enum=enforced,enum=pending,enum=too_large"`
}

// DBStatus describes the built database.
type DBStatus struct {
	Domains    int       `json:"domains"`
	Categories []string  `json:"categories"`
	Built      time.Time `json:"built,omitzero"`
	Bytes      int64     `json:"bytes"`
	Error      string    `json:"error,omitempty"`
}

type category struct {
	name     string
	modified string // Last-Modified of the cached archive
	domains  int
	updated  time.Time
	checked  time.Time
	err      string
	next     time.Time
	have     bool // a cached archive exists
	// feed marks a domain feed's category (ADR-0148): its list comes from feedURL, every
	// feedEvery, instead of the category source; without a URL from the update repository
	// (feeds/domains/<name>.txt).
	feed      bool
	feedURL   string
	feedEvery time.Duration
}

// FeedInterval is a domain feed's refresh interval when it sets none, as for IP feeds.
const FeedInterval = time.Hour

// domainFeeds maps the categories of the enabled domain feeds to their feed.
func domainFeeds(cfg *appconfig.Config) map[string]appconfig.Feed {
	out := map[string]appconfig.Feed{}
	if cfg == nil {
		return out
	}
	for _, f := range cfg.Security.Feeds {
		if f.Type == "domain" && !f.Disabled && urlcat.FeedNameRe.MatchString(f.Name) {
			out[urlcat.FeedCategory(f.Name)] = f
		}
	}
	return out
}

// src is where a category's list comes from. m.mu is held.
func (m *Manager) src(c *category) string {
	switch {
	case c.feed && c.feedURL == "":
		return appconfig.URLCategorySourceUpdates
	case c.feed:
		return c.feedURL
	}
	return m.source
}

// DomainFeedTarget is a domain feed's target in the update repository (ADR-0148).
func DomainFeedTarget(feed string) string { return "feeds/domains/" + feed + ".txt" }

// scan reads the domains of a category's cached list.
func (m *Manager) scan(name string, feed bool, fn func(string)) error {
	if feed {
		f, err := os.Open(m.feedPath(name))
		if err != nil {
			return err
		}
		defer f.Close()
		return urlcat.ScanFeed(f, fn)
	}
	f, err := os.Open(m.archivePath(name))
	if err != nil {
		return err
	}
	defer f.Close()
	return urlcat.ScanUT1(f, fn)
}

// meta is kept beside each cached archive.
type meta struct {
	Source   string    `json:"source"`
	Modified string    `json:"modified,omitempty"`
	Domains  int       `json:"domains"`
	Updated  time.Time `json:"updated"`
	Checked  time.Time `json:"checked"`
}

// dbMeta is kept beside the database: what it was built from.
type dbMeta struct {
	ID         uint64            `json:"id"`
	Categories []string          `json:"categories"`
	Modified   map[string]string `json:"modified"` // per category: the archive it was built from
	Domains    int               `json:"domains"`
	Built      time.Time         `json:"built"`
}

// Options configure a Manager.
type Options struct {
	Dir    string // <data_dir>/urlcat
	Client *http.Client
	Logger *slog.Logger
	Now    func() time.Time
	// Config returns the running configuration: the categories its app objects name, and
	// security.url_categories.
	Config func() *appconfig.Config
	// OnChange is called (without locks held) when a new database was built, to load it.
	OnChange func()
	// RPZDir holds the zones of the categories the DNS resolver blocks (ADR-0094); empty: none.
	RPZDir string
	// DNSCategories returns the categories the resolver blocks for some client.
	DNSCategories func(*appconfig.Config) []string
	// OnZones is called (without locks held) with the zones written, to reload them.
	OnZones func(zones []string)
}

// Manager keeps the URL category lists and the database.
type Manager struct {
	o       Options
	mu      sync.Mutex
	source  string
	every   time.Duration
	cats    map[string]*category
	db      dbMeta
	dbErr   string
	dirty   bool // the database does not match the categories and their archives
	trigger chan struct{}
	// mapped is the database for Categories (flow records); swapped after a build.
	mapMu  sync.RWMutex
	mapped *urlcat.Mapped
	// dns is each DNS category's state; zones what each zone file was written from.
	dns   map[string]string
	zones map[string]string
}

// New creates a manager and reads the state left by the previous run.
func New(o Options) *Manager {
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 10 * time.Minute}
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	o.Logger = o.Logger.With("component", "urlcat")
	m := &Manager{o: o, cats: map[string]*category{}, trigger: make(chan struct{}, 1)}
	if b, err := os.ReadFile(filepath.Join(o.Dir, DBName+".json")); err == nil {
		_ = json.Unmarshal(b, &m.db)
	}
	if _, err := os.Stat(m.dbPath()); err != nil {
		m.db = dbMeta{}
	}
	m.remap()
	return m
}

// remap maps the current database for Categories, or unmaps it when there is none.
func (m *Manager) remap() {
	var nm *urlcat.Mapped
	m.mu.Lock()
	id := m.db.ID
	m.mu.Unlock()
	if id != 0 {
		var err error
		if nm, err = urlcat.Open(m.dbPath()); err != nil {
			m.o.Logger.Warn("URL category database not readable for flow records", "err", err)
		}
	}
	m.mapMu.Lock()
	old := m.mapped
	m.mapped = nm
	m.mapMu.Unlock()
	_ = old.Close()
}

// Categories returns the URL categories of a host name in the current database (flow records,
// TEL-14); nil when it has none or no database is built.
func (m *Manager) Categories(host string) []string {
	if host == "" {
		return nil
	}
	m.mapMu.RLock()
	defer m.mapMu.RUnlock()
	return m.mapped.Lookup(host)
}

func (m *Manager) dbPath() string              { return filepath.Join(m.o.Dir, DBName) }
func (m *Manager) archivePath(n string) string { return filepath.Join(m.o.Dir, n+".tar.gz") }
func (m *Manager) feedPath(n string) string    { return filepath.Join(m.o.Dir, n+".list") }
func (m *Manager) metaPath(n string) string    { return filepath.Join(m.o.Dir, n+".json") }

// Wanted returns the categories the configuration's app objects name, those it reports on
// (security.url_categories.report, TEL-14) and those TLS inspection never decrypts (ADR-0181),
// sorted.
func Wanted(cfg *appconfig.Config) []string {
	if cfg == nil {
		return nil
	}
	out := append([]string{}, cfg.Security.URLCategories.Report...)
	if t := cfg.Security.TLSInspection; t.Enabled {
		out = append(out, t.TLSBypassCategories()...)
	}
	if cfg.Policy != nil {
		for _, a := range cfg.Policy.AppObjects {
			out = append(out, a.WebCategories...)
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > urlcat.MaxCats {
		out = out[:urlcat.MaxCats] // validation refuses more
	}
	return out
}

// Set takes a configuration: new categories load their cached archive's state, removed ones
// are forgotten. A changed set of categories rebuilds the database.
func (m *Manager) Set(cfg *appconfig.Config) {
	want := Wanted(cfg)
	source, every := appconfig.DefaultURLCategorySource, DefaultInterval
	if cfg != nil {
		if s := cfg.Security.URLCategories.Source; s != "" {
			source = s
		}
		if d := cfg.Security.URLCategories.Interval.Std(); d >= time.Hour {
			every = d
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	feeds := domainFeeds(cfg)
	if source != m.source {
		// Another source: its archives are other files, fetch them again.
		for _, c := range m.cats {
			if !c.feed {
				c.next = time.Time{}
			}
		}
	}
	m.source, m.every = source, every
	for n, c := range m.cats {
		// A category no longer used, or a feed whose URL changed (or that is gone): forgotten,
		// and read again below from its own state.
		f, isFeed := feeds[n]
		if !slices.Contains(want, n) || c.feed != isFeed || c.feedURL != f.URL {
			delete(m.cats, n)
		}
	}
	for _, n := range want {
		if c := m.cats[n]; c != nil {
			if f, ok := feeds[n]; ok {
				c.feedEvery = feedEvery(f)
			}
			continue
		}
		c := &category{name: n}
		src, path, every := source, m.archivePath(n), every
		if f, ok := feeds[n]; ok {
			c.feed, c.feedURL, c.feedEvery = true, f.URL, feedEvery(f)
			src, path, every = m.src(c), m.feedPath(n), c.feedEvery
		}
		var md meta
		if b, err := os.ReadFile(m.metaPath(n)); err == nil && json.Unmarshal(b, &md) == nil {
			if _, err := os.Stat(path); err == nil {
				c.have, c.domains, c.updated, c.checked = true, md.Domains, md.Updated, md.Checked
				if md.Source == src {
					c.modified = md.Modified
					c.next = md.Checked.Add(every)
					if src == appconfig.URLCategorySourceUpdates {
						c.next = time.Time{} // only a stat of the installed copy
					}
				}
			}
		}
		m.cats[n] = c
	}
	if !slices.Equal(m.db.Categories, m.built()) {
		m.dirty = true
	}
	for _, n := range m.db.Categories {
		if c := m.cats[n]; c != nil && c.modified != m.db.Modified[n] {
			m.dirty = true // an archive newer than the database (stopped before it was built)
		}
	}
}

func feedEvery(f appconfig.Feed) time.Duration {
	if d := f.Interval.Std(); d >= 5*time.Minute {
		return d
	}
	return FeedInterval
}

// built lists the categories that have an archive, sorted: what the database should hold.
func (m *Manager) built() []string {
	var out []string
	for n, c := range m.cats {
		if c.have {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// Current returns the database to load: its path and build id; 0 when there is none (no
// category has a list yet).
func (m *Manager) Current() (string, uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.db.ID == 0 || len(m.db.Categories) == 0 {
		return "", 0
	}
	return m.dbPath(), m.db.ID
}

// Status lists the categories in use, by name, and the database.
func (m *Manager) Status() ([]Status, DBStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.cats))
	for _, c := range m.cats {
		out = append(out, Status{Name: c.name, Domains: c.domains, Updated: c.updated, Checked: c.checked, Error: c.err, DNS: m.dns[c.name]})
	}
	slices.SortFunc(out, func(a, b Status) int { return strings.Compare(a.Name, b.Name) })
	db := DBStatus{Domains: m.db.Domains, Categories: slices.Clone(m.db.Categories), Built: m.db.Built, Error: m.dbErr}
	if st, err := os.Stat(m.dbPath()); err == nil && m.db.ID != 0 {
		db.Bytes = st.Size()
	}
	return out, db
}

// Refresh asks Run to look at the configuration and the lists now.
func (m *Manager) Refresh() {
	select {
	case m.trigger <- struct{}{}:
	default:
	}
}

// Run fetches the lists when they are due and rebuilds the database until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		// No configuration applied yet (the agent is starting): nothing is known to be unused.
		if cfg := m.config(); cfg != nil {
			m.Set(cfg)
			m.refreshDue(ctx)
			if m.rebuildIfDirty() && m.o.OnChange != nil {
				m.o.OnChange()
			}
			if m.o.DNSCategories != nil {
				if zones := m.syncZones(m.o.DNSCategories(cfg)); len(zones) > 0 && m.o.OnZones != nil {
					m.o.OnZones(zones)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.trigger:
		}
	}
}

func (m *Manager) config() *appconfig.Config {
	if m.o.Config == nil {
		return nil
	}
	return m.o.Config()
}

func (m *Manager) refreshDue(ctx context.Context) {
	now := m.o.Now()
	var due []string
	m.mu.Lock()
	for n, c := range m.cats {
		if !now.Before(c.next) {
			due = append(due, n)
		}
	}
	m.mu.Unlock()
	slices.Sort(due)
	for _, n := range due {
		if ctx.Err() != nil {
			return
		}
		m.fetch(ctx, n)
	}
}

// fetch downloads one category's archive with a conditional request. A failure keeps the last
// good copy and retries after an hour.
func (m *Manager) fetch(ctx context.Context, name string) {
	m.mu.Lock()
	c := m.cats[name]
	if c == nil {
		m.mu.Unlock()
		return
	}
	source, every, modified, feed := m.src(c), m.every, c.modified, c.feed
	if feed {
		every = c.feedEvery
	}
	m.mu.Unlock()

	var body []byte
	var newModified string
	var notModified bool
	var err error
	local := source == appconfig.URLCategorySourceUpdates
	switch {
	case local:
		body, newModified, notModified, err = m.readUpdate(name, feed, modified)
	case feed:
		body, newModified, notModified, err = m.download(ctx, source, modified)
	default:
		body, newModified, notModified, err = m.download(ctx, source+name+".tar.gz", modified)
	}
	var domains int
	if err == nil && !notModified {
		count := func(string) { domains++ }
		path := m.archivePath(name)
		if feed {
			err, path = urlcat.ScanFeed(bytes.NewReader(body), count), m.feedPath(name)
		} else {
			err = urlcat.ScanUT1(bytes.NewReader(body), count)
		}
		if err == nil && domains == 0 {
			err = fmt.Errorf("the list has no domains")
		}
		if err == nil {
			err = writeAtomic(path, body)
		}
	}
	now := m.o.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cats[name] != c || m.src(c) != source {
		return // the configuration changed meanwhile
	}
	if err != nil {
		c.err = err.Error()
		c.next = now.Add(time.Hour)
		if local {
			c.next = now.Add(time.Minute)
		}
		m.o.Logger.Warn("URL category list not updated; the last good list stays in use", "category", name, "err", err)
		return
	}
	c.err, c.checked, c.next = "", now, now.Add(every)
	if local {
		c.next = now.Add(time.Minute) // a stat until the updater installs a new copy
	}
	if !notModified {
		c.have, c.modified, c.domains, c.updated = true, newModified, domains, now
		m.dirty = true
		m.o.Logger.Info("URL category list updated", "category", name, "domains", domains)
	}
	mb, _ := json.Marshal(meta{Source: source, Modified: c.modified, Domains: c.domains, Updated: c.updated, Checked: c.checked})
	_ = writeAtomic(m.metaPath(name), mb)
}

// Wants reports whether a category's list should come from the update repository: the
// appliance uses it and takes its lists from there (the updater's Wanter).
func (m *Manager) Wants(category string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.cats[category]
	return c != nil && m.src(c) == appconfig.URLCategorySourceUpdates
}

// Installed is the updater's report that a category's copy was replaced: it is read now.
func (m *Manager) Installed(category string) {
	m.mu.Lock()
	if c := m.cats[category]; c != nil {
		c.next = time.Time{}
	}
	m.mu.Unlock()
	m.Refresh()
}

// UpdateDir is where the updater installs lists from the update repository.
func (m *Manager) UpdateDir() string { return filepath.Join(m.o.Dir, "update") }

// readUpdate takes a category's list as the updater installed it; its modification time and
// size stand in for Last-Modified.
func (m *Manager) readUpdate(name string, feed bool, modified string) (body []byte, newModified string, notModified bool, err error) {
	p, target := filepath.Join(m.UpdateDir(), name+".tar.gz"), "feeds/urlcat/"+name+".tar.gz"
	if feed {
		f, _ := urlcat.FeedOf(name)
		p, target = filepath.Join(m.UpdateDir(), name+".list"), DomainFeedTarget(f)
	}
	st, err := os.Stat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", false, fmt.Errorf("not distributed by the update repository yet (target %s)", target)
	}
	if err != nil {
		return nil, "", false, err
	}
	key := fmt.Sprintf("%d-%d", st.ModTime().UnixNano(), st.Size())
	if key == modified {
		return nil, modified, true, nil
	}
	if st.Size() > urlcat.MaxArchive {
		return nil, "", false, fmt.Errorf("the archive is larger than %d MiB", urlcat.MaxArchive>>20)
	}
	body, err = os.ReadFile(p)
	return body, key, false, err
}

func (m *Manager) download(ctx context.Context, url, modified string) (body []byte, newModified string, notModified bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", false, err
	}
	req.Header.Set("User-Agent", "gencore-ngfw")
	if modified != "" {
		req.Header.Set("If-Modified-Since", modified)
	}
	resp, err := m.o.Client.Do(req)
	if err != nil {
		return nil, "", false, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified && modified != "":
		return nil, modified, true, nil
	case resp.StatusCode != http.StatusOK:
		return nil, "", false, fmt.Errorf("HTTP %s", resp.Status)
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, urlcat.MaxArchive+1))
	if err != nil {
		return nil, "", false, err
	}
	if len(body) > urlcat.MaxArchive {
		return nil, "", false, fmt.Errorf("the archive is larger than %d MiB", urlcat.MaxArchive>>20)
	}
	return body, resp.Header.Get("Last-Modified"), false, nil
}

// rebuildIfDirty builds the database from the cached archives when the categories or an
// archive changed, and reports whether a new one is in place. One category's broken archive is
// left out (and reported); the others still build.
func (m *Manager) rebuildIfDirty() bool {
	m.mu.Lock()
	if !m.dirty {
		m.mu.Unlock()
		return false
	}
	m.dirty = false
	names := m.built()
	mods := map[string]string{}
	feeds := map[string]bool{}
	for _, n := range names {
		mods[n] = m.cats[n].modified
		feeds[n] = m.cats[n].feed
	}
	m.mu.Unlock()

	var b urlcat.Builder
	var used, bad []string
	for _, n := range names {
		err := b.AddList(n, func(add func(string)) error {
			return m.scan(n, feeds[n], add)
		})
		if err != nil {
			bad = append(bad, n+": "+err.Error())
			continue
		}
		used = append(used, n)
	}
	var out dbMeta
	err := func() error {
		if len(used) == 0 {
			return os.Remove(m.dbPath())
		}
		tmp, err := os.CreateTemp(m.o.Dir, DBName+".*")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		h := sha256.New()
		n, err := b.Write(io.MultiWriter(tmp, h))
		if err == nil {
			err = tmp.Sync()
		}
		if cerr := tmp.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		// The new file replaces the old one; gdpi keeps its mapping of the old one until it loads
		// the new one.
		if err := os.Rename(tmp.Name(), m.dbPath()); err != nil {
			return err
		}
		out = dbMeta{ID: binary.BigEndian.Uint64(h.Sum(nil)) | 1, Categories: used, Modified: mods, Domains: n, Built: m.o.Now()}
		return nil
	}()
	if err != nil && !os.IsNotExist(err) {
		m.mu.Lock()
		m.dbErr = err.Error()
		m.mu.Unlock()
		m.o.Logger.Warn("URL category database not built", "err", err)
		return false
	}
	mb, _ := json.Marshal(out)
	_ = writeAtomic(filepath.Join(m.o.Dir, DBName+".json"), mb)
	m.mu.Lock()
	m.db, m.dbErr = out, strings.Join(bad, "; ")
	m.mu.Unlock()
	m.remap()
	m.o.Logger.Info("URL category database built", "categories", used, "domains", out.Domains)
	return true
}

func writeAtomic(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
