// Package rules is the stage-1 ruleset manager (IDS-06, ADR-0037): it fetches the configured
// suricata-rules feeds, keeps the categories the IPS profiles in use select, converts alerts to
// drops by severity for ips-mode profiles, validates the result with Suricata and installs it as
// gencore.rules.
package rules

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/download"
	"github.com/gencore/ngfw/pkg/policy"
	"github.com/gencore/ngfw/pkg/rulefeed"
)

// Runner runs a command (render.Runner).
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Options configures a Manager.
type Options struct {
	// RulesDir receives gencore.rules (render.Suricata's rule path).
	RulesDir string
	// CacheDir keeps the last good download of every feed.
	CacheDir string
	// SuricataConfig is the rendered suricata.yaml the result is validated against.
	SuricataConfig string
	// Classification maps classtypes to priorities (default /etc/suricata/classification.config).
	Classification string
	// Unit is reloaded after a new ruleset is installed (default gencore-suricata.service).
	Unit   string
	Client *http.Client
	Runner Runner
	Logger *slog.Logger
	Now    func() time.Time
	// MaxBytes caps one download (default 64 MiB).
	MaxBytes int64
	// CommandSocket is Suricata's unix command socket (unix-command.filename): a running
	// Suricata reloads and checks the ruleset itself.
	CommandSocket string
	// MemAvailable reports the memory free for a new ruleset (default /proc/meminfo
	// MemAvailable); 0 disables the check.
	MemAvailable func() int64
	// ValidateArgs are added to suricata -T (render.Suricata.ValidateSet: keep the check out of
	// the alert spool).
	ValidateArgs []string
}

// FileName is the managed rule file render.Suricata loads.
const FileName = "gencore.rules"

const defaultInterval = 24 * time.Hour

// retryInterval is how soon a feed whose last fetch failed is fetched again.
const retryInterval = 15 * time.Minute

// FeedStatus is the state of one feed.
type FeedStatus struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// Source: url (fetched by the appliance) or update (the signed update repository,
	// rulesets/<name>.tar.gz or .rules).
	Source      string    `json:"source" jsonschema:"enum=url,enum=update"`
	LastAttempt time.Time `json:"last_attempt,omitzero"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	Categories  int       `json:"categories" jsonschema:"description=Rule files (categories) in the last good download"`
	Rules       int       `json:"rules" jsonschema:"description=Rules of this feed in the installed ruleset (after the category filter)"`
	Drops       int       `json:"drops" jsonschema:"description=Rules of this feed turned from alert into drop by drop_on_severity"`
	// Skipped are rules this Suricata cannot load (newer keywords, unknown variables), left out
	// of the installed ruleset.
	Skipped int `json:"skipped"`
	// GPLRules are installed rules derived from the Snort GPL set (IDS-07): Emerging Threats
	// marks them "GPL " in the message and numbers them 2100000-2103999. They stay under GPL-2.0;
	// NOTICE in the rules directory lists them.
	GPLRules int `json:"gpl_rules" jsonschema:"description=Installed rules under GPL-2.0 (Snort GPL derived)"`
	// Licenses are the licence files the feed's archive carries, kept in the rules directory.
	Licenses []string `json:"licenses" jsonschema:"description=Licence files shipped with the feed"`
	Error    string   `json:"error,omitempty"`
}

// selection is what the IPS profiles in use ask of the ruleset.
type selection struct {
	Categories []string // sorted; nil = all
	DropSev    int      // alert rules with severity <= DropSev become drop; 0 = none
	// Per-SID overrides, applied in suricata-update's order: disable, enable, drop; then the
	// alert exceptions (ADR-0037 addendum). Sorted.
	Disable, Enable, Drop, Alert []uint32
	// Custom is security.custom_rules: installed as written, after the feeds.
	Custom string
}

// CustomStatus is the state of security.custom_rules in the installed ruleset.
type CustomStatus struct {
	Rules   int `json:"rules" jsonschema:"description=Custom rules installed"`
	Skipped int `json:"skipped" jsonschema:"description=Custom rules this Suricata cannot load\\, left out (see the agent log)"`
}

// Manager implements configstore.Applier and runs the fetch loop.
type Manager struct {
	opts    Options
	log     *slog.Logger
	trigger chan struct{}

	mu      sync.Mutex
	feeds   []appconfig.Feed
	sel     selection
	status  map[string]*FeedStatus
	built   string // inputs hash of the installed ruleset
	classes map[string]int
	custom  CustomStatus
	// saved is the status of the installed ruleset from before a restart (statusFile), read
	// once, until each feed has its own again.
	saved     map[string]FeedStatus
	savedRead bool
	// unloaded is when a ruleset was installed while no Suricata answered: one that was
	// starting then may have read the file before it (loadPending). Zero: none.
	unloaded time.Time
}

// statusFile, in RulesDir beside the ruleset it describes, keeps the feeds' status across
// restarts: Suricata keeps its rules, and the API must not report none until the first
// rebuild after the restart, about a minute for ET Open (lab, 2026-12-25: "et-open 0 rules"
// right after an agent restart).
const statusFile = ".status.json"

// savedStatus reads statusFile once; nothing when the ruleset it describes is gone.
func (m *Manager) savedStatus() map[string]FeedStatus {
	if m.savedRead {
		return m.saved
	}
	m.savedRead = true
	if m.opts.RulesDir == "" {
		return nil
	}
	if _, err := os.Stat(filepath.Join(m.opts.RulesDir, FileName)); err != nil {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(m.opts.RulesDir, statusFile))
	if err != nil {
		return nil
	}
	var saved map[string]FeedStatus
	if json.Unmarshal(b, &saved) != nil {
		return nil
	}
	m.saved = saved
	return saved
}

// New returns a manager; call Run to start fetching.
func New(opts Options) *Manager {
	if opts.Classification == "" {
		opts.Classification = "/etc/suricata/classification.config"
	}
	if opts.Unit == "" {
		opts.Unit = "gencore-suricata.service"
	}
	if opts.Client == nil {
		opts.Client = download.Default()
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = 64 << 20
	}
	if opts.MemAvailable == nil {
		opts.MemAvailable = memAvailable
	}
	return &Manager{opts: opts, log: opts.Logger.With("component", "rules"), trigger: make(chan struct{}, 1), status: map[string]*FeedStatus{}}
}

// DryRun implements configstore.Applier: nothing to check before a commit.
func (m *Manager) DryRun(context.Context, *appconfig.Config) (appconfig.Problems, error) {
	return nil, nil
}

// Apply implements configstore.Applier: it records the feeds and the selection and wakes the
// loop. Fetching never blocks a commit.
func (m *Manager) Apply(_ context.Context, desired, _ *appconfig.Config) error {
	feeds, sel := plan(desired)
	m.mu.Lock()
	m.feeds, m.sel = feeds, sel
	for _, f := range feeds {
		if m.status[f.Name] == nil || m.status[f.Name].URL != f.URL {
			st := &FeedStatus{Name: f.Name, URL: f.URL, Source: sourceOf(f)}
			// What the installed ruleset holds of this feed, until the next build says again.
			// Not its fetch times: a restart fetches as before (a conditional GET).
			if sv, ok := m.savedStatus()[f.Name]; ok && sv.URL == f.URL {
				st.LastSuccess, st.Categories, st.Rules, st.Drops = sv.LastSuccess, sv.Categories, sv.Rules, sv.Drops
				st.Skipped, st.GPLRules, st.Licenses = sv.Skipped, sv.GPLRules, sv.Licenses
			}
			m.status[f.Name] = st
		}
	}
	for n := range m.status {
		if !slices.ContainsFunc(feeds, func(f appconfig.Feed) bool { return f.Name == n }) {
			delete(m.status, n)
		}
	}
	m.mu.Unlock()
	select {
	case m.trigger <- struct{}{}:
	default:
	}
	return nil
}

// plan extracts the feeds and the selection from a configuration.
func plan(cfg *appconfig.Config) ([]appconfig.Feed, selection) {
	var feeds []appconfig.Feed
	if cfg == nil {
		return nil, selection{}
	}
	for _, f := range cfg.Security.Feeds {
		if f.Type == "suricata-rules" && !f.Disabled {
			feeds = append(feeds, f)
		}
	}
	profiles := map[string]appconfig.IPSProfile{}
	for _, p := range cfg.Security.IPSProfiles {
		profiles[p.Name] = p
	}
	used := map[string]bool{}
	if cfg.Policy != nil {
		for _, r := range cfg.Policy.Rules {
			if r.Enabled && r.Action == policy.ActionAllow && r.IPSProfile != "" {
				used[r.IPSProfile] = true
			}
		}
	}
	sel := selection{Custom: cfg.Security.CustomRules}
	all := len(used) == 0
	cats := map[string]bool{}
	for name := range used {
		p := profiles[name]
		if len(p.Categories) == 0 {
			all = true
		}
		for _, c := range p.Categories {
			cats[strings.TrimSuffix(strings.TrimSpace(c), ".rules")] = true
		}
		if p.Mode == "ips" {
			sel.DropSev = max(sel.DropSev, p.DropOnSeverity)
			sel.Drop = append(sel.Drop, p.DropSIDs...)
		}
		sel.Disable = append(sel.Disable, p.DisableSIDs...)
		sel.Enable = append(sel.Enable, p.EnableSIDs...)
		sel.Alert = append(sel.Alert, p.AlertSIDs...)
	}
	for _, v := range []*[]uint32{&sel.Disable, &sel.Enable, &sel.Drop, &sel.Alert} {
		slices.Sort(*v)
		*v = slices.Compact(*v)
	}
	if !all {
		for c := range cats {
			sel.Categories = append(sel.Categories, c)
		}
		slices.Sort(sel.Categories)
	}
	return feeds, sel
}

func sourceOf(f appconfig.Feed) string {
	if f.URL == "" {
		return "update"
	}
	return "url"
}

// UpdateDir is where the updater installs rulesets from the update repository (ADR-0037
// addendum): <CacheDir>/update/<name>.
func (m *Manager) UpdateDir() string { return filepath.Join(m.opts.CacheDir, "update") }

// Wants reports whether a feed is configured to come from the update repository (the
// updater's Wanter).
func (m *Manager) Wants(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.ContainsFunc(m.feeds, func(f appconfig.Feed) bool { return f.Name == name && f.URL == "" })
}

// Installed is the updater's report that a feed's copy was replaced: it is taken now.
func (m *Manager) Installed(name string) {
	m.mu.Lock()
	if st := m.status[name]; st != nil {
		st.LastAttempt = time.Time{}
	}
	m.mu.Unlock()
	select {
	case m.trigger <- struct{}{}:
	default:
	}
}

// Custom returns the state of the custom rules.
func (m *Manager) Custom() CustomStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.custom
}

// Status returns the feeds' state, sorted by name.
func (m *Manager) Status() []FeedStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]FeedStatus, 0, len(m.status))
	for _, s := range m.status {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b FeedStatus) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Run fetches due feeds and rebuilds the ruleset until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		m.Refresh(ctx)
		select {
		case <-ctx.Done():
			return
		case <-m.trigger:
		case <-t.C:
		}
	}
}

// Refresh fetches the feeds that are due and rebuilds the ruleset if its inputs changed.
func (m *Manager) Refresh(ctx context.Context) {
	m.mu.Lock()
	feeds, sel := slices.Clone(m.feeds), m.sel
	m.mu.Unlock()
	now := m.opts.Now()
	for _, f := range feeds {
		m.mu.Lock()
		st := m.status[f.Name]
		// A failed fetch is retried after retryInterval, not after the feed's interval: a first
		// download cut short (the reboot after installation, a network blip) must not leave the
		// IDS without rules for a day.
		due := st != nil && (st.LastAttempt.IsZero() || now.Sub(st.LastAttempt) >= interval(f) ||
			(st.Error != "" && now.Sub(st.LastAttempt) >= min(retryInterval, interval(f))))
		m.mu.Unlock()
		if !due {
			continue
		}
		err := m.fetch(ctx, f)
		m.mu.Lock()
		if st := m.status[f.Name]; st != nil {
			st.LastAttempt = now
			if err != nil {
				st.Error = err.Error()
			} else {
				st.LastSuccess, st.Error = now, ""
			}
		}
		m.mu.Unlock()
		if err != nil {
			m.log.Warn("rule feed fetch failed; the last good copy stays in use", "feed", f.Name, "err", err)
		}
	}
	if err := m.build(ctx, feeds, sel); err != nil {
		m.log.Warn("ruleset not installed", "err", err)
	}
	m.loadPending(ctx)
}

// loadPending has Suricata load a ruleset that was installed while it did not answer. Checking a
// ruleset takes half a minute; a Suricata that starts meanwhile, as after a boot, reads the
// previous file, which is empty on a new appliance. It then ran without rules until the next
// change of the ruleset (lab, 0.0.5 release test, 2027-01-02). Tried at every refresh until an
// engine answers; one that started after the installation has read the new file itself.
func (m *Manager) loadPending(ctx context.Context) {
	m.mu.Lock()
	installed := m.unloaded
	m.mu.Unlock()
	if installed.IsZero() {
		return
	}
	sc, err := m.dial(ctx)
	if err != nil {
		return // not running (yet)
	}
	defer sc.Close()
	var up int64
	r, err := sc.command(ctx, "uptime")
	fresh := err == nil && json.Unmarshal(r.Message, &up) == nil && time.Now().Add(-time.Duration(up)*time.Second).After(installed.Add(2*time.Second))
	if !fresh {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		if err := reloadRules(rctx, sc); err != nil {
			m.log.Warn("Suricata did not load the installed ruleset; trying again in a minute", "err", err)
			return
		}
		m.log.Info("ruleset loaded: Suricata had started while it was being checked")
	}
	m.mu.Lock()
	if m.unloaded.Equal(installed) {
		m.unloaded = time.Time{}
	}
	m.mu.Unlock()
}

func interval(f appconfig.Feed) time.Duration {
	if f.URL == "" {
		return time.Minute // a stat of the copy the updater installed
	}
	if d := f.Interval.Std(); d > 0 {
		return d
	}
	return defaultInterval
}

type cacheMeta struct {
	URL          string `json:"url"`
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
}

func (m *Manager) cachePath(name string) string { return filepath.Join(m.opts.CacheDir, "feed-"+name) }

func (m *Manager) fetch(ctx context.Context, f appconfig.Feed) error {
	if err := os.MkdirAll(m.opts.CacheDir, 0o750); err != nil {
		return err
	}
	if f.URL == "" {
		return m.takeUpdate(f.Name)
	}
	var meta cacheMeta
	if b, err := os.ReadFile(m.cachePath(f.Name) + ".json"); err == nil {
		_ = json.Unmarshal(b, &meta)
	}
	// Limited by progress, not duration (ADR-0061): a slow link still gets its rules; a total
	// limit of an hour stops a body that trickles a byte a minute.
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "gencore-agent")
	if meta.URL == f.URL {
		if meta.ETag != "" {
			req.Header.Set("If-None-Match", meta.ETag)
		}
		if meta.LastModified != "" {
			req.Header.Set("If-Modified-Since", meta.LastModified)
		}
	}
	resp, err := download.Do(m.opts.Client, req, 0)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		if _, err := os.Stat(m.cachePath(f.Name)); err == nil {
			return nil
		}
		return errors.New("304 without a cached copy")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, m.opts.MaxBytes+1))
	if err != nil {
		return err
	}
	if int64(len(body)) > m.opts.MaxBytes {
		return fmt.Errorf("larger than %d bytes", m.opts.MaxBytes)
	}
	if _, err := parseFeed(f.Name, body); err != nil {
		return err
	}
	if err := writeAtomic(m.cachePath(f.Name), body, 0o640); err != nil {
		return err
	}
	meta = cacheMeta{URL: f.URL, ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified")}
	b, _ := json.Marshal(meta)
	return writeAtomic(m.cachePath(f.Name)+".json", b, 0o640)
}

// takeUpdate takes a feed's copy installed by the updater as its last good download.
func (m *Manager) takeUpdate(name string) error {
	src := filepath.Join(m.UpdateDir(), name)
	body, err := os.ReadFile(src)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("not distributed by the update repository yet (target rulesets/%s.tar.gz)", name)
	}
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(m.cachePath(name)); err == nil && bytes.Equal(old, body) {
		return nil
	}
	if _, err := rulefeed.Check(name, body); err != nil {
		return err
	}
	if err := writeAtomic(m.cachePath(name), body, 0o640); err != nil {
		return err
	}
	b, _ := json.Marshal(cacheMeta{})
	return writeAtomic(m.cachePath(name)+".json", b, 0o640)
}

// The feed format is pkg/rulefeed's, shared with gencore-release.
type (
	category    = rulefeed.Category
	licenseFile = rulefeed.License
)

var (
	parseFeed = rulefeed.Parse
	licenses  = rulefeed.Licenses
	lines     = rulefeed.Lines
)

// reGPLMsg finds Emerging Threats' marker of a rule derived from the Snort GPL set.
var reGPLMsg = regexp.MustCompile(`[(;]\s*msg\s*:\s*"GPL\s`)

// gplRule reports whether a rule is derived from the Snort GPL rules (GPL-2.0): ET names them
// "GPL ..." and numbers them 2100000-2103999.
func gplRule(rule string) bool {
	id := sid(rule)
	return reGPLMsg.MatchString(rule) || id >= 2100000 && id <= 2103999
}

// sidRanges writes SIDs as sorted ranges: "2100001-2100003, 2100010".
func sidRanges(ids []uint32) string {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	var b strings.Builder
	for i := 0; i < len(ids); {
		j := i
		for j+1 < len(ids) && ids[j+1] == ids[j]+1 {
			j++
		}
		if b.Len() > 0 {
			b.WriteString(", ")
		}
		if j > i {
			fmt.Fprintf(&b, "%d-%d", ids[i], ids[j])
		} else {
			fmt.Fprintf(&b, "%d", ids[i])
		}
		i = j + 1
	}
	return b.String()
}

var (
	reAction    = regexp.MustCompile(`^(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass)\s`)
	rePriority  = regexp.MustCompile(`[;(]\s*priority\s*:\s*(\d+)\s*;`)
	reClasstype = regexp.MustCompile(`[;(]\s*classtype\s*:\s*([^;]+?)\s*;`)
)

// transform keeps the selected categories and converts alerts to drops. It returns the rules and
// the number of conversions.
func transform(cats []category, sel selection, classes map[string]int) (rules []string, drops int) {
	for _, c := range cats {
		if sel.Categories != nil && !slices.Contains(sel.Categories, c.Name) {
			continue
		}
		for _, l := range c.Lines {
			l = strings.TrimSpace(l)
			on := reAction.MatchString(l)
			if !on {
				// A rule the feed ships commented out loads only if enabled by SID.
				body := strings.TrimSpace(strings.TrimLeft(l, "#"))
				if !reAction.MatchString(body) || !has(sel.Enable, sid(body)) {
					continue // comments, disabled rules, blanks
				}
				l = body
			}
			id := sid(l)
			if has(sel.Disable, id) && !has(sel.Enable, id) {
				continue
			}
			// A noalert rule only sets state (flowbits) for other rules: as a drop it would discard
			// matching traffic without any alert (sid 2021067 sets a flag on every HTTP request to an
			// IP address). drop_on_severity skips it; a drop asked for by SID still applies.
			if strings.HasPrefix(l, "alert ") && !has(sel.Alert, id) &&
				(has(sel.Drop, id) || sel.DropSev > 0 && !noAlert(l) && severity(l, classes) <= sel.DropSev) {
				l = "drop" + strings.TrimPrefix(l, "alert")
				drops++
			}
			if strings.HasPrefix(l, "drop ") && has(sel.Alert, id) && !noAlert(l) {
				l = "alert" + strings.TrimPrefix(l, "drop") // an exception keeps it an alert
			}
			rules = append(rules, l)
		}
	}
	return rules, drops
}

// reNoAlert finds the noalert keyword (alone or as flowbits:noalert), not the word in a msg.
var reNoAlert = regexp.MustCompile(`;\s*(?:flowbits\s*:\s*)?noalert\s*;`)

func noAlert(rule string) bool { return reNoAlert.MatchString(rule) }

var reSID = regexp.MustCompile(`[;(]\s*sid\s*:\s*(\d+)\s*;`)

func sid(rule string) uint32 {
	if m := reSID.FindStringSubmatch(rule); m != nil {
		if n, err := strconv.ParseUint(m[1], 10, 32); err == nil {
			return uint32(n)
		}
	}
	return 0
}

func has(sorted []uint32, v uint32) bool {
	_, ok := slices.BinarySearch(sorted, v)
	return ok && v != 0
}

func severity(rule string, classes map[string]int) int {
	if m := rePriority.FindStringSubmatch(rule); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			return n
		}
	}
	if m := reClasstype.FindStringSubmatch(rule); m != nil {
		if p, ok := classes[m[1]]; ok {
			return p
		}
	}
	return 3
}

// loadClasses reads "config classification: name,description,priority" lines.
func loadClasses(path string) map[string]int {
	out := map[string]int{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, l := range lines(b) {
		rest, ok := strings.CutPrefix(strings.TrimSpace(l), "config classification:")
		if !ok {
			continue
		}
		parts := strings.Split(rest, ",")
		if len(parts) < 3 {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSpace(parts[len(parts)-1])); err == nil {
			out[strings.TrimSpace(parts[0])] = n
		}
	}
	return out
}

// build merges the cached feeds, validates the result and installs it.
func (m *Manager) build(ctx context.Context, feeds []appconfig.Feed, sel selection) error {
	h := sha256.New()
	fmt.Fprintf(h, "%+v|", sel)
	type parsed struct {
		name, url string
		cats      []category
		lic       []licenseFile
	}
	var all []parsed
	for _, f := range feeds {
		body, err := os.ReadFile(m.cachePath(f.Name))
		if err != nil {
			continue // never fetched yet
		}
		cats, err := parseFeed(f.Name, body)
		if err != nil {
			continue
		}
		fmt.Fprintf(h, "%s:", f.Name)
		h.Write(body)
		all = append(all, parsed{f.Name, f.URL, cats, licenses(body)})
	}
	key := hex.EncodeToString(h.Sum(nil))
	m.mu.Lock()
	same := key == m.built
	if m.classes == nil {
		m.classes = loadClasses(m.opts.Classification)
	}
	classes := m.classes
	m.mu.Unlock()
	if same {
		return nil
	}
	var b strings.Builder
	b.WriteString("# Generated by gencore-agent from security.feeds and security.custom_rules (ADR-0037). Do not edit: use local.rules.\n")
	counts := map[string][2]int{}
	var body []string // rule lines; owner[i] is the feed of body[i]
	var owner []string
	for _, p := range all {
		rules, drops := transform(p.cats, sel, classes)
		counts[p.name] = [2]int{len(rules), drops}
		body = append(body, rules...)
		for range rules {
			owner = append(owner, p.name)
		}
	}
	// The operator's rules, as written (their own actions; no profile overrides).
	custom := customRules(sel.Custom)
	body = append(body, custom...)
	for range custom {
		owner = append(owner, ownerCustom)
	}
	if err := os.MkdirAll(m.opts.RulesDir, 0o755); err != nil {
		return err
	}
	header := b.String()
	first := 1 + strings.Count(header, "\n") // line number of body[0]
	// pruneLines removes rules by line number and counts them per feed.
	skipped := map[string]int{}
	prune := func(lines []int) bool {
		drop := map[int]bool{}
		for _, n := range lines {
			if i := n - first; i >= 0 && i < len(body) {
				drop[i] = true
			}
		}
		if len(drop) == 0 {
			return false
		}
		var nb, no []string
		for i := range body {
			if drop[i] {
				skipped[owner[i]]++
				if owner[i] == ownerCustom {
					m.log.Warn("custom rule left out: this Suricata cannot load it", "sid", sid(body[i]), "rule", body[i])
				}
				continue
			}
			nb, no = append(nb, body[i]), append(no, owner[i])
		}
		body, owner = nb, no
		return true
	}
	text := func() []byte { return []byte(header + strings.Join(body, "\n") + "\n") }
	// Loading a ruleset that does not fit gets Suricata killed by the OOM killer, and inline
	// traffic then passes uninspected (fail-open). Refuse it; the previous ruleset stays.
	if avail := m.opts.MemAvailable(); avail > 0 {
		if need := RulesetMemory(len(body)); need > avail {
			err := fmt.Errorf("not enough memory to load %d rules: about %d MiB needed, %d MiB available; select fewer categories in the IPS profiles",
				len(body), need>>20, avail>>20)
			m.setError(err.Error())
			m.mu.Lock()
			m.built = key
			m.mu.Unlock()
			return err
		}
	}
	final := filepath.Join(m.opts.RulesDir, FileName)
	var err error
	if sc, derr := m.dial(ctx); derr == nil {
		// A running Suricata loads and checks the ruleset itself (no second process).
		err = m.installLive(ctx, sc, final, text, prune)
	} else {
		if err = m.installChecked(ctx, final, text, prune); err == nil && m.opts.CommandSocket != "" {
			m.mu.Lock()
			m.unloaded = time.Now()
			m.mu.Unlock()
		}
	}
	if err != nil {
		m.setError(err.Error())
		m.mu.Lock()
		m.built = key // do not retry the same inputs every minute
		m.mu.Unlock()
		return err
	}
	// The licence record (IDS-07): what each feed's installed rules are under, and its licence
	// texts beside them.
	gpl := map[string][]uint32{}
	for i, r := range body {
		if gplRule(r) {
			gpl[owner[i]] = append(gpl[owner[i]], sid(r))
		}
	}
	var notice strings.Builder
	notice.WriteString("Third-party rules in " + FileName + ", installed by gencore-agent from security.feeds.\n" +
		"They are data under their publishers' licences, loaded by Suricata (GPL-2.0, a separate process).\n" +
		"Licence texts shipped with each feed are in licenses/.\n")
	licDir := filepath.Join(m.opts.RulesDir, "licenses")
	_ = os.RemoveAll(licDir)
	_ = os.MkdirAll(licDir, 0o755)
	licNames := map[string][]string{}
	for _, p := range all {
		fmt.Fprintf(&notice, "\n%s (%s): %d rules installed", p.name, p.url, counts[p.name][0]-skipped[p.name])
		if ids := gpl[p.name]; len(ids) > 0 {
			fmt.Fprintf(&notice, "; %d derived from the Snort GPL rules, under GPL-2.0 (SIDs %s)", len(ids), sidRanges(ids))
		}
		notice.WriteString("\n")
		for _, l := range p.lic {
			n := p.name + "-" + l.Name
			if err := os.WriteFile(filepath.Join(licDir, n), l.Text, 0o644); err == nil {
				licNames[p.name] = append(licNames[p.name], l.Name)
				fmt.Fprintf(&notice, "  licence: licenses/%s\n", n)
			}
		}
		if len(p.lic) == 0 {
			notice.WriteString("  no licence file in the download: check the publisher's terms\n")
		}
	}
	if err := writeAtomic(filepath.Join(m.opts.RulesDir, "NOTICE"), []byte(notice.String()), 0o644); err != nil {
		m.log.Warn("ruleset NOTICE not written", "err", err)
	}
	m.mu.Lock()
	m.built = key
	m.custom = CustomStatus{Rules: len(custom) - skipped[ownerCustom], Skipped: skipped[ownerCustom]}
	for name, c := range counts {
		if st := m.status[name]; st != nil {
			st.Rules, st.Drops, st.Skipped = c[0]-skipped[name], c[1], skipped[name]
			st.GPLRules, st.Licenses = len(gpl[name]), licNames[name]
			if st.LastSuccess.Equal(st.LastAttempt) {
				st.Error = "" // installed: an older build or fetch error no longer applies
			}
			for _, p := range all {
				if p.name == name {
					st.Categories = len(p.cats)
				}
			}
		}
	}
	saved := map[string]FeedStatus{}
	for n, st := range m.status {
		saved[n] = *st
	}
	m.mu.Unlock()
	if b, err := json.Marshal(saved); err == nil {
		if err := writeAtomic(filepath.Join(m.opts.RulesDir, statusFile), b, 0o644); err != nil {
			m.log.Warn("ruleset status not saved", "err", err)
		}
	}
	m.log.Info("ruleset installed", "feeds", len(all), "categories", sel.Categories, "drop_on_severity", sel.DropSev)
	return nil
}

// ownerCustom marks custom rules in build's owner list (not a valid feed name).
const ownerCustom = "/custom"

// customRules are the rule lines of security.custom_rules: comments and blanks dropped.
func customRules(text string) []string {
	var out []string
	for _, l := range lines([]byte(text)) {
		if l = strings.TrimSpace(l); reAction.MatchString(l) {
			out = append(out, l)
		}
	}
	return out
}

// RulesetMemory estimates the memory Suricata 8 with Vectorscan needs to load n rules: measured
// on the lab, the full ET Open (53,084 rules) peaked at 449 MB, so about 100 MiB plus 7 KiB per
// rule (ADR-0037 addendum; the default matcher needed over three times as much).
func RulesetMemory(n int) int64 { return 100<<20 + int64(n)*7<<10 }

// memAvailable reads MemAvailable from /proc/meminfo (0 when unknown).
func memAvailable() int64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(l, "MemAvailable:"); ok {
			f := strings.Fields(rest)
			if len(f) > 0 {
				if kb, err := strconv.ParseInt(f[0], 10, 64); err == nil {
					return kb << 10
				}
			}
		}
	}
	return 0
}

func (m *Manager) dial(ctx context.Context) (*scConn, error) {
	if m.opts.CommandSocket == "" {
		return nil, errors.New("no command socket")
	}
	dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return dialSC(dctx, m.opts.CommandSocket)
}

// engineRestartWait is how long a reload waits for Suricata to come back after it stopped
// mid-reload (a restart): ET Open takes about a minute to load on the lab's 4 GB VM.
var engineRestartWait = 3 * time.Minute

// engineGone tells whether a command failed because Suricata closed its command socket (it
// stopped), not because it refused the command.
func engineGone(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// redial waits for Suricata's command socket to answer again, up to engineRestartWait.
func (m *Manager) redial(ctx context.Context) (*scConn, error) {
	deadline := time.Now().Add(engineRestartWait)
	for {
		sc, err := m.dial(ctx)
		if err == nil {
			return sc, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(engineRestartWait / 60):
		}
	}
}

// installLive writes the ruleset and has the running Suricata reload it. Rules it fails to load
// are pruned and the reload repeated; a failed reload restores the previous file. It closes sc.
//
// Suricata can stop during the reload: the agent restarts it when the IDS capture TAPs are
// recreated, as after an upgrade (lab, QA-04, 2026-12-25: the reload read EOF and the previous
// ruleset was restored, so the new feed's rules were not installed). The new Suricata reads the
// file on disk as it starts, so the new file stays: the reload waits for it to answer and asks
// again, which also reports the rules it could not load.
func (m *Manager) installLive(ctx context.Context, sc *scConn, final string, text func() []byte, prune func([]int) bool) error {
	defer func() {
		if sc != nil {
			_ = sc.Close()
		}
	}()
	reload := func() error {
		for attempt := 0; ; attempt++ {
			rctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			err := reloadRules(rctx, sc)
			cancel()
			if err == nil || !engineGone(err) || attempt == 2 {
				return err
			}
			m.log.Info("Suricata stopped during the ruleset reload; waiting for it to restart", "err", err)
			_ = sc.Close()
			nsc, derr := m.redial(ctx)
			if derr != nil {
				sc = nil
				return fmt.Errorf("%w; Suricata did not come back: %w", err, derr)
			}
			sc = nsc
		}
	}
	prev, prevErr := os.ReadFile(final)
	restore := func() {
		if prevErr == nil {
			_ = writeAtomic(final, prev, 0o644)
			if sc != nil {
				rctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
				_ = reloadRules(rctx, sc)
				cancel()
			}
		}
	}
	for round := 0; ; round++ {
		if err := writeAtomic(final, text(), 0o644); err != nil {
			return err
		}
		err := reload()
		if err != nil {
			restore()
			return fmt.Errorf("ruleset reload failed, previous ruleset restored: %w", err)
		}
		r, err := sc.command(ctx, "ruleset-failed-rules")
		if err != nil {
			return nil // loaded; the failed list is informational
		}
		var failed []failedRule
		_ = json.Unmarshal(r.Message, &failed)
		var lines []int
		for _, f := range failed {
			if filepath.Base(f.Filename) == FileName {
				lines = append(lines, f.Line)
			}
		}
		if len(lines) == 0 || round == 2 || !prune(lines) {
			return nil
		}
	}
}

// reloadBusyWait is the pause before asking again while Suricata is already reloading.
var reloadBusyWait = 2 * time.Second

// reloadRules has Suricata reload its rules. While another reload runs (the engine's own,
// SIGUSR2 after its configuration changed in the same commit), Suricata refuses with "Reload
// already in progress": it asks again until ctx ends. Before this the refusal restored the
// previous ruleset, and a commit that added a Prevent profile left its drop rules out (lab,
// 2026-12-24).
func reloadRules(ctx context.Context, sc *scConn) error {
	for {
		_, err := sc.command(ctx, "ruleset-reload-rules")
		if err == nil || !strings.Contains(err.Error(), "Reload already in progress") {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(reloadBusyWait):
		}
	}
}

// installChecked validates the ruleset with suricata -T (Suricata is not running) and installs it.
func (m *Manager) installChecked(ctx context.Context, final string, text func() []byte, prune func([]int) bool) error {
	staged := filepath.Join(m.opts.RulesDir, "."+FileName+".new")
	defer os.Remove(staged)
	for round := 0; ; round++ {
		if err := os.WriteFile(staged, text(), 0o644); err != nil {
			return err
		}
		bad, err := m.validate(ctx, staged)
		if err == nil {
			return os.Rename(staged, final)
		}
		if len(bad) == 0 || round == 3 || !prune(bad) {
			return fmt.Errorf("ruleset rejected by suricata -T: %w", err)
		}
	}
}

func (m *Manager) setError(msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, st := range m.status {
		st.Error = msg
	}
}

var reBadRule = regexp.MustCompile(`from file (\S+) at line (\d+)`)

// validate loads only the staged file with the rendered configuration (suricata -T -S). Without
// Suricata or its configuration (IDS off) there is nothing to validate against. On failure it
// returns the line numbers of the rules Suricata could not parse, read from its log.
func (m *Manager) validate(ctx context.Context, staged string) ([]int, error) {
	if m.opts.Runner == nil || m.opts.SuricataConfig == "" {
		return nil, nil
	}
	if _, err := os.Stat(m.opts.SuricataConfig); err != nil {
		return nil, nil
	}
	logs, err := os.MkdirTemp("", "gencore-rules-test")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(logs)
	args := append([]string{"-T", "-c", m.opts.SuricataConfig, "-S", staged, "-l", logs}, m.opts.ValidateArgs...)
	out, err := m.opts.Runner.Run(ctx, "suricata", args...)
	if err == nil {
		return nil, nil
	}
	if ne := (*exec.Error)(nil); errors.As(err, &ne) && errors.Is(ne.Err, exec.ErrNotFound) {
		return nil, nil // Suricata not installed: nothing to validate with
	}
	// The configuration may log to a file (console off): read both.
	text := string(out)
	if b, rerr := os.ReadFile(filepath.Join(logs, "suricata.log")); rerr == nil {
		text += "\n" + string(b)
	}
	var bad []int
	seen := map[int]bool{}
	for _, mm := range reBadRule.FindAllStringSubmatch(text, -1) {
		if filepath.Clean(mm[1]) != filepath.Clean(staged) {
			continue
		}
		if n, cerr := strconv.Atoi(mm[2]); cerr == nil && !seen[n] {
			seen[n] = true
			bad = append(bad, n)
		}
	}
	return bad, fmt.Errorf("%w: %s", err, lastLines([]byte(errorLines(text)), 3))
}

// errorLines keeps Suricata's error lines (the useful part of a failed -T).
func errorLines(text string) string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, "Error") || strings.Contains(l, "error") {
			out = append(out, strings.TrimSpace(l))
		}
	}
	if len(out) == 0 {
		return text
	}
	return strings.Join(out, "\n")
}

func lastLines(b []byte, n int) string {
	ls := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(ls) > n {
		ls = ls[len(ls)-n:]
	}
	return strings.Join(ls, " | ")
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
