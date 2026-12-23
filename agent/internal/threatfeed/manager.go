// Package threatfeed keeps the threat-intelligence IP feeds of security.feeds (ENG-05,
// ADR-0088): fetched on their interval or installed from the signed update repository, parsed
// and normalised (pkg/feedlist), cached as the last good copy, and resolved by address objects
// of type feed.
package threatfeed

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/feedlist"
)

// DefaultInterval is a feed's refresh interval when it sets none.
const DefaultInterval = time.Hour

// Status is one feed's state for the API and the UI.
type Status struct {
	Name     string    `json:"name"`
	URL      string    `json:"url,omitempty"`
	Source   string    `json:"source"` // url, or update (signed update repository)
	Networks int       `json:"networks"`
	Updated  time.Time `json:"updated,omitzero"` // when the list last changed
	Checked  time.Time `json:"checked,omitzero"` // last successful fetch or check
	Error    string    `json:"error,omitempty"`  // the last failure; the last good list stays in use
}

type feed struct {
	cfg      appconfig.Feed
	nets     []netip.Prefix
	etag     string
	modified string
	updated  time.Time
	checked  time.Time
	err      string
	next     time.Time
}

// Options configure a Manager.
type Options struct {
	// Dir holds the last good copies (<data_dir>/feeds); the update repository's copies are
	// installed into Dir/update (Installer).
	Dir    string
	Client *http.Client
	Logger *slog.Logger
	Now    func() time.Time
	// OnChange is called (without locks held) when a feed's networks changed, to recompile the
	// firewall.
	OnChange func()
	// Config returns the running configuration: its IP feeds and block_exceptions.
	Config func() *appconfig.Config
	// Own returns the appliance's own addresses (VPP's interfaces); no feed blocks them, nor
	// security.block_exceptions (ADR-0088 §5). Asked in Run, never while compiling.
	Own func(ctx context.Context) ([]netip.Addr, error)
}

// Manager keeps the IP feeds of the running configuration.
type Manager struct {
	o       Options
	mu      sync.Mutex
	feeds   map[string]*feed
	exclude []netip.Prefix
	trigger chan struct{}
}

// New creates a manager and loads the cached lists.
func New(o Options) *Manager {
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 60 * time.Second}
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	o.Logger = o.Logger.With("component", "threatfeed")
	return &Manager{o: o, feeds: map[string]*feed{}, trigger: make(chan struct{}, 1)}
}

// meta is what is kept beside a cached list.
type meta struct {
	ETag     string    `json:"etag,omitempty"`
	Modified string    `json:"modified,omitempty"`
	Updated  time.Time `json:"updated"`
	Checked  time.Time `json:"checked"`
	URL      string    `json:"url,omitempty"`
}

func (m *Manager) cachePath(name string) string { return filepath.Join(m.o.Dir, name+".txt") }
func (m *Manager) metaPath(name string) string  { return filepath.Join(m.o.Dir, name+".json") }
func (m *Manager) updatePath(name string) string {
	return filepath.Join(m.o.Dir, "update", name+".txt")
}

// Set takes the IP feeds of a configuration: new feeds load their cache (or the update
// repository's copy) at once, removed ones are forgotten. It reports whether any feed's networks
// changed.
func (m *Manager) Set(cfg *appconfig.Config) bool {
	want := map[string]appconfig.Feed{}
	if cfg != nil {
		for _, f := range cfg.Security.Feeds {
			if f.Type == "ip" && !f.Disabled {
				want[f.Name] = f
			}
		}
	}
	changed := false
	m.mu.Lock()
	for n := range m.feeds {
		if _, ok := want[n]; !ok {
			delete(m.feeds, n)
			changed = true
		}
	}
	for n, c := range want {
		f := m.feeds[n]
		if f != nil && f.cfg == c {
			continue
		}
		if f == nil || f.cfg.URL != c.URL {
			f = &feed{cfg: c}
			m.load(f)
			m.feeds[n] = f
			changed = true
		}
		f.cfg = c
		f.next = time.Time{}
	}
	m.mu.Unlock()
	select {
	case m.trigger <- struct{}{}:
	default:
	}
	return changed
}

// load reads the last good copy (a URL feed's cache, or the update repository's copy).
func (m *Manager) load(f *feed) {
	path := m.cachePath(f.cfg.Name)
	if f.cfg.URL == "" {
		path = m.updatePath(f.cfg.Name)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if f.cfg.URL == "" {
			f.err = "not in the update repository yet (Gencore Central or the update server distributes it)"
		}
		return
	}
	nets, err := feedlist.Parse(b)
	if err != nil {
		f.err = "cached list unusable: " + err.Error()
		return
	}
	f.nets = nets
	var md meta
	if mb, err := os.ReadFile(m.metaPath(f.cfg.Name)); err == nil && json.Unmarshal(mb, &md) == nil && md.URL == f.cfg.URL {
		f.etag, f.modified, f.updated, f.checked = md.ETag, md.Modified, md.Updated, md.Checked
	} else if st, err := os.Stat(path); err == nil {
		f.updated = st.ModTime()
	}
}

// Networks returns a feed's current networks without the excluded ones; nil for an unknown feed
// or one without a list yet.
func (m *Manager) Networks(name string) []netip.Prefix {
	m.mu.Lock()
	f := m.feeds[name]
	var nets []netip.Prefix
	if f != nil {
		nets = f.nets
	}
	exclude := m.exclude
	m.mu.Unlock()
	return Subtract(nets, exclude)
}

// SetExclusions replaces the networks no feed may block and reports whether they changed.
func (m *Manager) SetExclusions(ps []netip.Prefix) bool {
	ps = feedlist.Merge(ps)
	m.mu.Lock()
	defer m.mu.Unlock()
	if slices.Equal(ps, m.exclude) {
		return false
	}
	m.exclude = ps
	return true
}

// exclusions reads block_exceptions and the appliance's own addresses.
func (m *Manager) exclusions(ctx context.Context, cfg *appconfig.Config) ([]netip.Prefix, bool) {
	var out []netip.Prefix
	if cfg != nil {
		for _, s := range cfg.Security.BlockExceptions {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, p.Masked())
			} else if a, err := netip.ParseAddr(s); err == nil {
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	if m.o.Own != nil {
		octx, cancel := context.WithTimeout(ctx, 10*time.Second)
		own, err := m.o.Own(octx)
		cancel()
		if err != nil {
			return nil, false // keep the previous list: VPP is unreachable for a moment
		}
		for _, a := range own {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out, true
}

// has reports whether any feed is configured.
func (m *Manager) has() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.feeds) > 0
}

// Status lists the feeds, by name.
func (m *Manager) Status() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.feeds))
	for _, f := range m.feeds {
		s := Status{Name: f.cfg.Name, URL: f.cfg.URL, Source: "url", Networks: len(f.nets), Updated: f.updated, Checked: f.checked, Error: f.err}
		if f.cfg.URL == "" {
			s.Source = "update"
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Status) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Run fetches the URL feeds when they are due until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		if m.o.Config != nil {
			cfg := m.o.Config()
			changed := m.Set(cfg)
			// Set signals the trigger; drain it, this pass handles the change.
			select {
			case <-m.trigger:
			default:
			}
			if ex, ok := m.exclusions(ctx, cfg); ok && m.SetExclusions(ex) && m.has() {
				changed = true
			}
			if changed && m.o.OnChange != nil {
				m.o.OnChange()
			}
		}
		m.refreshDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.trigger:
		}
	}
}

func (m *Manager) refreshDue(ctx context.Context) {
	now := m.o.Now()
	var due []appconfig.Feed
	m.mu.Lock()
	for _, f := range m.feeds {
		if f.cfg.URL != "" && !now.Before(f.next) {
			due = append(due, f.cfg)
		}
	}
	m.mu.Unlock()
	changed := false
	for _, c := range due {
		if ctx.Err() != nil {
			return
		}
		if m.fetch(ctx, c) {
			changed = true
		}
	}
	if changed && m.o.OnChange != nil {
		m.o.OnChange()
	}
}

func interval(c appconfig.Feed) time.Duration {
	if d := c.Interval.Std(); d >= 5*time.Minute {
		return d
	}
	return DefaultInterval
}

// fetch downloads one feed, with a conditional request, and reports whether its networks
// changed. A failure keeps the last good list and retries after a tenth of the interval (at
// least 5 min).
func (m *Manager) fetch(ctx context.Context, c appconfig.Feed) bool {
	m.mu.Lock()
	f := m.feeds[c.Name]
	if f == nil || f.cfg.URL != c.URL {
		m.mu.Unlock()
		return false
	}
	etag, modified := f.etag, f.modified
	m.mu.Unlock()

	nets, newETag, newModified, notModified, err := m.download(ctx, c.URL, etag, modified)
	now := m.o.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if f != m.feeds[c.Name] {
		return false // the configuration changed meanwhile
	}
	if err != nil {
		f.err = err.Error()
		f.next = now.Add(max(interval(c)/10, 5*time.Minute))
		m.o.Logger.Warn("threat feed not updated; the last good list stays in use", "feed", c.Name, "networks", len(f.nets), "err", err)
		return false
	}
	f.err, f.checked, f.next = "", now, now.Add(interval(c))
	changed := false
	if !notModified {
		changed = !slices.Equal(f.nets, nets)
		f.nets, f.etag, f.modified = nets, newETag, newModified
		if changed {
			f.updated = now
			if err := writeAtomic(m.cachePath(c.Name), feedlist.Format(nets)); err != nil {
				m.o.Logger.Warn("threat feed cache not written", "feed", c.Name, "err", err)
			}
			m.o.Logger.Info("threat feed updated", "feed", c.Name, "networks", len(nets))
		}
	}
	mb, _ := json.Marshal(meta{ETag: f.etag, Modified: f.modified, Updated: f.updated, Checked: f.checked, URL: c.URL})
	_ = writeAtomic(m.metaPath(c.Name), mb)
	return changed
}

func (m *Manager) download(ctx context.Context, url, etag, modified string) (nets []netip.Prefix, newETag, newModified string, notModified bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", "", false, err
	}
	req.Header.Set("User-Agent", "gencore-ngfw")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if modified != "" {
		req.Header.Set("If-Modified-Since", modified)
	}
	resp, err := m.o.Client.Do(req)
	if err != nil {
		return nil, "", "", false, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified && (etag != "" || modified != ""):
		return nil, etag, modified, true, nil
	case resp.StatusCode != http.StatusOK:
		return nil, "", "", false, fmt.Errorf("HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, feedlist.MaxBytes+1))
	if err != nil {
		return nil, "", "", false, err
	}
	if len(body) > feedlist.MaxBytes {
		return nil, "", "", false, fmt.Errorf("the list is larger than %d MiB", feedlist.MaxBytes>>20)
	}
	nets, err = feedlist.Parse(body)
	if err != nil {
		return nil, "", "", false, err
	}
	return nets, resp.Header.Get("ETag"), resp.Header.Get("Last-Modified"), false, nil
}

// Installed reloads a feed after the update repository's installer replaced its copy, and
// reports whether its networks changed.
func (m *Manager) Installed(name string) bool {
	m.mu.Lock()
	f := m.feeds[name]
	if f == nil || f.cfg.URL != "" {
		m.mu.Unlock()
		return false
	}
	old := f.nets
	f.err = ""
	m.load(f)
	f.checked = m.o.Now()
	changed := !slices.Equal(old, f.nets)
	if changed {
		f.updated = f.checked
	}
	m.mu.Unlock()
	if changed && m.o.OnChange != nil {
		m.o.OnChange()
	}
	return changed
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

// Subtract removes the excluded networks from nets: networks inside an excluded one go; networks
// containing one are split around it.
func Subtract(nets, exclude []netip.Prefix) []netip.Prefix {
	if len(exclude) == 0 {
		return nets
	}
	out := make([]netip.Prefix, 0, len(nets))
	for _, n := range nets {
		out = append(out, subtract(n, exclude)...)
	}
	return out
}

func subtract(n netip.Prefix, exclude []netip.Prefix) []netip.Prefix {
	for _, e := range exclude {
		if !n.Overlaps(e) || n.Addr().Is4() != e.Addr().Is4() {
			continue
		}
		if e.Bits() <= n.Bits() {
			return nil // n lies inside e
		}
		// Split n in halves and subtract from each.
		lo, _ := n.Addr().Prefix(n.Bits() + 1)
		hiAddr := lo.Addr()
		bits := n.Bits()
		b := hiAddr.AsSlice()
		b[bits/8] |= 0x80 >> (bits % 8)
		hi, _ := netip.AddrFromSlice(b)
		return append(subtract(lo, exclude), subtract(netip.PrefixFrom(hi, n.Bits()+1), exclude)...)
	}
	return []netip.Prefix{n}
}
