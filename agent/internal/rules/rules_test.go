package rules

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

const (
	malware = `# Copyright notice kept
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET MALWARE beacon"; classtype:trojan-activity; sid:2000001; rev:1;)
#alert http any any -> any any (msg:"ET MALWARE disabled"; sid:2000002; rev:1;)
alert dns any any -> any any (msg:"ET MALWARE dns lookup"; classtype:bad-unknown; sid:2000003; rev:1;)
`
	policyRules = `alert http any any -> any any (msg:"ET POLICY curl"; classtype:policy-violation; priority:4; sid:2000010; rev:1;)
drop tcp any any -> any 23 (msg:"ET POLICY telnet"; sid:2000011; rev:1;)
`
	classification = `config classification: trojan-activity,A Network Trojan was detected,1
config classification: bad-unknown,Potentially Bad Traffic, 2
config classification: policy-violation,Potential Corporate Privacy Violation,1
`
)

func tarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: "rules/" + name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

type recRunner struct {
	mu    sync.Mutex
	calls []string
	fail  bool
}

func (r *recRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	if r.fail && name == "suricata" {
		return []byte("Error: detect: bad rule"), errors.New("exit status 1")
	}
	return nil, nil
}

func cfgWith(url string, profile appconfig.IPSProfile) *appconfig.Config {
	return &appconfig.Config{
		Security: appconfig.Security{
			Feeds:       []appconfig.Feed{{Name: "et-open", Type: "suricata-rules", URL: url}},
			IPSProfiles: []appconfig.IPSProfile{profile},
		},
		Policy: &policy.Policy{Rules: []policy.Rule{{ID: "r1", Name: "out", Enabled: true, From: []string{"lan"}, To: []string{"wan"},
			Action: policy.ActionAllow, IPSProfile: profile.Name}}},
	}
}

func setup(t *testing.T) (*Manager, *recRunner, string, *int) {
	t.Helper()
	body := tarball(t, map[string]string{"emerging-malware.rules": malware, "emerging-policy.rules": policyRules, "README": "x"})
	gets := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		gets++
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	cls := filepath.Join(dir, "classification.config")
	_ = os.WriteFile(cls, []byte(classification), 0o644)
	yaml := filepath.Join(dir, "suricata.yaml")
	_ = os.WriteFile(yaml, []byte("%YAML 1.1\n"), 0o644)
	run := &recRunner{}
	m := New(Options{RulesDir: filepath.Join(dir, "rules"), CacheDir: filepath.Join(dir, "cache"), SuricataConfig: yaml,
		Classification: cls, Runner: run, Logger: slog.New(slog.DiscardHandler)})
	return m, run, srv.URL, &gets
}

func installed(t *testing.T, m *Manager) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(m.opts.RulesDir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFetchFilterAndDrop(t *testing.T) {
	m, run, url, gets := setup(t)
	ctx := context.Background()
	// An ips profile limited to malware, dropping severity 1.
	_ = m.Apply(ctx, cfgWith(url, appconfig.IPSProfile{Name: "p", Mode: "ips", Categories: []string{"emerging-malware"}, DropOnSeverity: 1}), nil)
	m.Refresh(ctx)
	got := installed(t, m)
	if !strings.Contains(got, `drop http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET MALWARE beacon"`) {
		t.Errorf("severity-1 alert not dropped:\n%s", got)
	}
	if !strings.Contains(got, `alert dns any any -> any any (msg:"ET MALWARE dns lookup"`) {
		t.Errorf("severity-2 alert changed:\n%s", got)
	}
	if strings.Contains(got, "disabled") || strings.Contains(got, "ET POLICY") {
		t.Errorf("disabled rule or unselected category installed:\n%s", got)
	}
	st := m.Status()
	if len(st) != 1 || st[0].Rules != 2 || st[0].Drops != 1 || st[0].Categories != 2 || st[0].Error != "" || st[0].LastSuccess.IsZero() {
		t.Fatalf("status: %+v", st)
	}
	if len(run.calls) != 1 || !strings.HasPrefix(run.calls[0], "suricata -T -c ") {
		t.Fatalf("calls: %v", run.calls)
	}

	// A commit that only changes the profile rebuilds from the cache, without fetching.
	_ = m.Apply(ctx, cfgWith(url, appconfig.IPSProfile{Name: "p", Mode: "ids"}), nil)
	m.Refresh(ctx)
	got = installed(t, m)
	if *gets != 1 || strings.Contains(got, "\ndrop http $HOME_NET") || !strings.Contains(got, "ET POLICY curl") ||
		!strings.Contains(got, `drop tcp any any -> any 23`) {
		t.Fatalf("gets %d, ruleset:\n%s", *gets, got)
	}
	// Nothing changed: no rebuild, no reload.
	n := len(run.calls)
	m.Refresh(ctx)
	if len(run.calls) != n {
		t.Fatalf("rebuilt without a change: %v", run.calls[n:])
	}
}

func TestConditionalFetchAndInvalidRuleset(t *testing.T) {
	m, run, url, gets := setup(t)
	ctx := context.Background()
	_ = m.Apply(ctx, cfgWith(url, appconfig.IPSProfile{Name: "p", Mode: "ids"}), nil)
	m.Refresh(ctx)
	before := installed(t, m)
	// Due again: the server answers 304 to the stored ETag; the copy stays.
	m.mu.Lock()
	m.status["et-open"].LastAttempt = m.status["et-open"].LastAttempt.Add(-25 * 60 * 60 * 1e9)
	m.mu.Unlock()
	m.Refresh(ctx)
	if *gets != 1 || m.Status()[0].Error != "" {
		t.Fatalf("conditional fetch: gets %d, %+v", *gets, m.Status())
	}
	// Suricata rejects a new build: the installed ruleset stays, the error is reported.
	run.fail = true
	_ = m.Apply(ctx, cfgWith(url, appconfig.IPSProfile{Name: "p", Mode: "ips", DropOnSeverity: 2}), nil)
	m.Refresh(ctx)
	if installed(t, m) != before || !strings.Contains(m.Status()[0].Error, "suricata -T") {
		t.Fatalf("invalid ruleset installed, or no error: %+v", m.Status())
	}
}

func TestPlainRulesFeedAndSeverity(t *testing.T) {
	cats, err := parseFeed("local-feed", []byte(policyRules))
	if err != nil || len(cats) != 1 || cats[0].Name != "local-feed" {
		t.Fatalf("plain feed: %+v %v", cats, err)
	}
	if _, err := parseFeed("x", []byte("<html>not rules</html>\x00")); err == nil {
		t.Fatal("garbage accepted")
	}
	classes := loadClasses(writeTemp(t, classification))
	for rule, want := range map[string]int{
		`alert ip any any -> any any (msg:"a"; priority:4; classtype:trojan-activity; sid:1;)`: 4,
		`alert ip any any -> any any (msg:"a"; classtype:bad-unknown; sid:1;)`:                 2,
		`alert ip any any -> any any (msg:"a"; sid:1;)`:                                        3,
	} {
		if got := severity(rule, classes); got != want {
			t.Errorf("%s: severity %d, want %d", rule, got, want)
		}
	}
}

func writeTemp(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(p, []byte(s), 0o644)
	return p
}

// pickyRunner rejects rules containing "newkeyword", reporting them as Suricata does.
type pickyRunner struct{ recRunner }

func (r *pickyRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	_, _ = r.recRunner.Run(ctx, name, args...)
	if name != "suricata" {
		return nil, nil
	}
	staged := args[4] // -T -c <cfg> -S <file>
	b, _ := os.ReadFile(staged)
	var out []string
	for i, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "newkeyword") {
			out = append(out, "Error: detect: error parsing signature \""+l+"\" from file "+staged+" at line "+strconv.Itoa(i+1))
		}
	}
	if len(out) > 0 {
		return []byte(strings.Join(out, "\n")), errors.New("exit status 1")
	}
	return nil, nil
}

// Rules this Suricata cannot parse are left out; the rest is installed.
func TestUnparsableRulesSkipped(t *testing.T) {
	m, _, url, _ := setup(t)
	run := &pickyRunner{}
	m.opts.Runner = run
	extra := `alert http any any -> any any (msg:"ET MALWARE new"; newkeyword; sid:2000099; rev:1;)` + "\n"
	body := tarball(t, map[string]string{"emerging-malware.rules": malware + extra})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	_ = url
	ctx := context.Background()
	_ = m.Apply(ctx, cfgWith(srv.URL, appconfig.IPSProfile{Name: "p", Mode: "ids"}), nil)
	m.Refresh(ctx)
	got := installed(t, m)
	st := m.Status()[0]
	if strings.Contains(got, "newkeyword") || !strings.Contains(got, "sid:2000001") || st.Skipped != 1 || st.Rules != 2 || st.Error != "" {
		t.Fatalf("status %+v, ruleset:\n%s", st, got)
	}
}

// fakeUptime is the fake engine's answer to "uptime".
var fakeUptime atomic.Pointer[any]

// fakeSuricata serves the command socket: it "loads" gencore.rules on ruleset-reload-rules and
// reports rules containing "newkeyword" as failed, with their line.
func fakeSuricata(t *testing.T, rulesFile string) (string, *int) {
	t.Helper()
	return fakeSuricataFlaky(t, rulesFile, 0, 0)
}

func fakeSuricataBusy(t *testing.T, rulesFile string, busy int) (string, *int) {
	return fakeSuricataFlaky(t, rulesFile, busy, 0)
}

// fakeSuricataFlaky is fakeSuricata refusing the first busy reloads as Suricata does while it
// reloads already, and closing the connection on the next drop ones as a Suricata stopping
// mid-reload does.
func fakeSuricataFlaky(t *testing.T, rulesFile string, busy, drop int) (string, *int) {
	t.Helper()
	dir, err := os.MkdirTemp("", "sc") // short: unix socket path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	reloads := 0
	var failed []failedRule
	var mu sync.Mutex // the counters, shared by the connections
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				rd := bufio.NewReader(c)
				for {
					line, err := rd.ReadBytes('\n')
					if err != nil {
						return
					}
					var msg map[string]any
					_ = json.Unmarshal(line, &msg)
					mu.Lock()
					reply := map[string]any{"return": "OK", "message": "done"}
					switch msg["command"] {
					case "ruleset-reload-rules":
						if busy > 0 {
							busy--
							reply = map[string]any{"return": "NOK", "message": "Reload already in progress"}
							break
						}
						if drop > 0 {
							drop--
							mu.Unlock()
							return
						}
						reloads++
						failed = nil
						b, _ := os.ReadFile(rulesFile)
						for i, l := range strings.Split(string(b), "\n") {
							if strings.Contains(l, "newkeyword") {
								failed = append(failed, failedRule{Rule: l, Filename: rulesFile, Line: i + 1})
							}
						}
					case "uptime":
						if u := fakeUptime.Load(); u != nil {
							reply["message"] = *u
						}
					case "ruleset-failed-rules":
						reply["message"] = failed
					}
					out, _ := json.Marshal(reply)
					mu.Unlock()
					_, _ = c.Write(append(out, '\n'))
				}
			}()
		}
	}()
	return sock, &reloads
}

// With Suricata running, the ruleset is checked by Suricata's own reload, no suricata -T.
func TestLiveReloadPrunesFailedRules(t *testing.T) {
	m, run, _, _ := setup(t)
	extra := `alert http any any -> any any (msg:"ET MALWARE new"; newkeyword; sid:2000099; rev:1;)` + "\n"
	body := tarball(t, map[string]string{"emerging-malware.rules": malware + extra})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	sock, reloads := fakeSuricata(t, filepath.Join(m.opts.RulesDir, FileName))
	m.opts.CommandSocket = sock
	ctx := context.Background()
	_ = m.Apply(ctx, cfgWith(srv.URL, appconfig.IPSProfile{Name: "p", Mode: "ids"}), nil)
	m.Refresh(ctx)
	got := installed(t, m)
	st := m.Status()[0]
	if strings.Contains(got, "newkeyword") || st.Skipped != 1 || st.Rules != 2 || st.Error != "" || *reloads != 2 {
		t.Fatalf("reloads %d, status %+v, ruleset:\n%s", *reloads, st, got)
	}
	for _, c := range run.calls {
		if strings.HasPrefix(c, "suricata ") {
			t.Fatalf("second Suricata started: %v", run.calls)
		}
	}
}

// A reload refused because Suricata reloads already (its own SIGUSR2 after a configuration
// change in the same commit) is asked again, not undone: on the lab the refusal restored the
// previous ruleset and a new Prevent profile's drop rules were never loaded.
func TestLiveReloadWaitsWhileSuricataReloads(t *testing.T) {
	m, _, url, _ := setup(t)
	defer func(d time.Duration) { reloadBusyWait = d }(reloadBusyWait)
	reloadBusyWait = 10 * time.Millisecond
	sock, reloads := fakeSuricataBusy(t, filepath.Join(m.opts.RulesDir, FileName), 3)
	m.opts.CommandSocket = sock
	ctx := context.Background()
	_ = m.Apply(ctx, cfgWith(url, appconfig.IPSProfile{Name: "p", Mode: "ids"}), nil)
	m.Refresh(ctx)
	st := m.Status()[0]
	if st.Error != "" || st.Rules == 0 || *reloads != 1 {
		t.Fatalf("reloads %d, status %+v", *reloads, st)
	}
}

// Suricata stopping during the reload (the agent restarts it when it recreates the IDS capture
// TAPs, as after an upgrade) keeps the new ruleset: the new Suricata reads it as it starts, and
// the reload is asked again once it answers. Before this the EOF restored the previous ruleset
// (lab, QA-04, 2026-12-25).
func TestLiveReloadSurvivesSuricataRestart(t *testing.T) {
	m, _, url, _ := setup(t)
	defer func(d time.Duration) { engineRestartWait = d }(engineRestartWait)
	engineRestartWait = time.Second
	sock, reloads := fakeSuricataFlaky(t, filepath.Join(m.opts.RulesDir, FileName), 0, 1)
	m.opts.CommandSocket = sock
	ctx := context.Background()
	_ = m.Apply(ctx, cfgWith(url, appconfig.IPSProfile{Name: "p", Mode: "ids"}), nil)
	m.Refresh(ctx)
	st := m.Status()[0]
	if st.Error != "" || st.Rules == 0 || *reloads != 1 || !strings.Contains(installed(t, m), "ET MALWARE") {
		t.Fatalf("reloads %d, status %+v", *reloads, st)
	}
}

// startingRunner is a suricata -T during which the engine itself starts.
type startingRunner struct {
	recRunner
	started func()
}

func (r *startingRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if r.started != nil {
		r.started()
	}
	return r.recRunner.Run(ctx, name, args...)
}

// A Suricata that starts while the ruleset is being checked has read the file before it, so it
// is told to load the new one, once. Before this it ran without rules until the next change (lab, 0.0.5,
// 2027-01-02). One that is still not answering gets them when it does; one that started after
// the installation has them already.
func TestSuricataStartingDuringTheCheck(t *testing.T) {
	for _, c := range []struct {
		name    string
		during  bool // the engine answers before the installation ends
		uptime  any
		reloads int
	}{
		{"during the check", true, 30, 1},
		{"answers later", false, 30, 1},
		{"started later", false, -60, 0}, // as if it started a minute after the installation
	} {
		t.Run(c.name, func(t *testing.T) {
			m, _, url, _ := setup(t)
			sock, reloads := fakeSuricata(t, filepath.Join(m.opts.RulesDir, FileName))
			fakeUptime.Store(&c.uptime)
			defer fakeUptime.Store(nil)
			link := sock + "-up"
			m.opts.CommandSocket = link
			start := func() {
				if err := os.Symlink(sock, link); err != nil {
					t.Fatal(err)
				}
			}
			run := &startingRunner{}
			if c.during {
				run.started = start
			}
			m.opts.Runner = run
			ctx := context.Background()
			_ = m.Apply(ctx, cfgWith(url, appconfig.IPSProfile{Name: "p", Mode: "ids"}), nil)
			m.Refresh(ctx)
			if !c.during {
				if *reloads != 0 {
					t.Fatal("reloaded without an engine")
				}
				start()
				m.Refresh(ctx)
			}
			m.Refresh(ctx)
			if *reloads != c.reloads || m.Status()[0].Error != "" {
				t.Fatalf("%d reloads, want %d; %+v", *reloads, c.reloads, m.Status()[0])
			}
		})
	}
}

// A Suricata that does not come back leaves the previous ruleset and says so.
func TestLiveReloadSuricataGone(t *testing.T) {
	m, _, url, _ := setup(t)
	defer func(d time.Duration) { engineRestartWait = d }(engineRestartWait)
	engineRestartWait = 300 * time.Millisecond
	sock, _ := fakeSuricataFlaky(t, filepath.Join(m.opts.RulesDir, FileName), 0, 100)
	m.opts.CommandSocket = sock
	ctx := context.Background()
	_ = m.Apply(ctx, cfgWith(url, appconfig.IPSProfile{Name: "p", Mode: "ids"}), nil)
	m.Refresh(ctx)
	if e := m.Status()[0].Error; !strings.Contains(e, "previous ruleset restored") {
		t.Fatalf("error %q", e)
	}
}

// A ruleset that cannot fit in memory is refused before Suricata loads it.
func TestRulesetTooLargeForMemory(t *testing.T) {
	m, run, url, _ := setup(t)
	m.opts.MemAvailable = func() int64 { return 50 << 20 } // less than the 100 MiB base
	ctx := context.Background()
	_ = m.Apply(ctx, cfgWith(url, appconfig.IPSProfile{Name: "p", Mode: "ids"}), nil)
	m.Refresh(ctx)
	if _, err := os.Stat(filepath.Join(m.opts.RulesDir, FileName)); err == nil {
		t.Fatal("ruleset installed without memory")
	}
	if e := m.Status()[0].Error; !strings.Contains(e, "not enough memory") || len(run.calls) != 0 {
		t.Fatalf("error %q, calls %v", e, run.calls)
	}
	if got := RulesetMemory(53084) >> 20; got < 400 || got > 520 {
		t.Fatalf("estimate for the lab measurement: %d MiB", got)
	}
}

// Per-SID overrides in suricata-update's order (disable, enable, drop), then alert exceptions.
func TestSIDOverrides(t *testing.T) {
	cats := []category{{Name: "c", Lines: lines([]byte(malware + policyRules))}}
	classes := loadClasses(writeTemp(t, classification))
	sel := selection{DropSev: 1, Disable: []uint32{2000003}, Enable: []uint32{2000002}, Drop: []uint32{2000010}, Alert: []uint32{2000001, 2000011}}
	rules, _ := transform(cats, sel, classes)
	got := strings.Join(rules, "\n")
	for _, want := range []string{
		`alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET MALWARE beacon"`, // severity 1, but an alert exception
		`alert http any any -> any any (msg:"ET MALWARE disabled"`,               // enabled although commented out
		`drop http any any -> any any (msg:"ET POLICY curl"`,                     // drop by SID (priority 4)
		`alert tcp any any -> any 23 (msg:"ET POLICY telnet"`,                    // a drop rule kept as alert
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in\n%s", want, got)
		}
	}
	if strings.Contains(got, "dns lookup") {
		t.Errorf("disabled SID 2000003 installed:\n%s", got)
	}
}

// TestFailedFetchRetriedSoon: a feed whose download failed (the reboot right after
// installation cuts it short) is fetched again after retryInterval, not after its 24 h interval;
// after a success the normal interval applies.
func TestFailedFetchRetriedSoon(t *testing.T) {
	body := tarball(t, map[string]string{"emerging-malware.rules": malware})
	down, gets := true, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		gets++
		if down {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	m, _, _, _ := setup(t)
	now := time.Date(2026, 12, 2, 21, 0, 0, 0, time.UTC)
	m.opts.Now = func() time.Time { return now }
	ctx := context.Background()
	_ = m.Apply(ctx, cfgWith(srv.URL, appconfig.IPSProfile{Name: "p", Mode: "ids"}), nil)
	m.Refresh(ctx)
	if gets != 1 || m.Status()[0].Error == "" {
		t.Fatalf("first fetch: gets %d %+v", gets, m.Status())
	}
	now = now.Add(retryInterval - time.Minute)
	m.Refresh(ctx)
	if gets != 1 {
		t.Fatal("retried before retryInterval")
	}
	down = false
	now = now.Add(time.Minute)
	m.Refresh(ctx)
	if gets != 2 || m.Status()[0].Error != "" || m.Status()[0].Rules == 0 {
		t.Fatalf("retry after retryInterval: gets %d %+v", gets, m.Status())
	}
	now = now.Add(retryInterval)
	m.Refresh(ctx)
	if gets != 2 {
		t.Fatal("after a success the feed's own interval applies")
	}
}

// A noalert rule (a flowbit setter) is not turned into a drop by severity: as a drop it would
// discard traffic without an alert. ET Open's sid 2021067 matched every HTTP request to an IP
// address and made Prevent drop them silently (lab, 2026-12-07). A drop by SID still applies.
func TestNoAlertRulesNotDroppedBySeverity(t *testing.T) {
	const feed = `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET INFO Dotted Quad Host M1 (noalert)"; flow:established,to_server; http.host; content:"."; flowbits:set,http.dottedquadhost; flowbits:noalert; classtype:bad-unknown; sid:2021067; rev:5;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET HUNTING set with plain keyword"; flow:to_server; content:"x"; noalert; classtype:bad-unknown; sid:2900001; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET HUNTING curl to Dotted Quad (noalert in msg only)"; flowbits:isset,http.dottedquadhost; classtype:bad-unknown; sid:2034567; rev:1;)
`
	cats := []category{{Name: "c", Lines: lines([]byte(feed))}}
	classes := loadClasses(writeTemp(t, classification))
	rules, drops := transform(cats, selection{DropSev: 3}, classes)
	got := strings.Join(rules, "\n")
	if drops != 1 || !strings.HasPrefix(rules[0], "alert ") || !strings.HasPrefix(rules[1], "alert ") || !strings.HasPrefix(rules[2], "drop ") {
		t.Fatalf("%d drops:\n%s", drops, got)
	}
	rules, _ = transform(cats, selection{DropSev: 3, Drop: []uint32{2021067}}, classes)
	if !strings.HasPrefix(rules[0], "drop ") {
		t.Fatalf("a drop by SID not applied to a noalert rule:\n%s", rules[0])
	}
}

// The licence record (IDS-07): GPL-derived rules counted and listed, licence files kept.
func TestLicenseNotice(t *testing.T) {
	body := tarball(t, map[string]string{
		"rules/emerging-attack_response.rules": `alert ip any any -> any any (msg:"GPL ATTACK_RESPONSE id check returned root"; content:"uid=0|28|root|29|"; classtype:bad-unknown; sid:2100498; rev:8;)
alert ip any any -> any any (msg:"GPL ATTACK_RESPONSE id check 2"; content:"x"; classtype:bad-unknown; sid:2100499; rev:1;)
alert http any any -> any any (msg:"ET ATTACK_RESPONSE something"; content:"y"; classtype:bad-unknown; sid:2012345; rev:2;)
`,
		"rules/LICENSE":     "BSD terms",
		"rules/gpl-2.0.txt": "GNU GPL v2",
		"rules/README":      "not a licence",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	dir := t.TempDir()
	yaml := filepath.Join(dir, "suricata.yaml")
	_ = os.WriteFile(yaml, []byte("%YAML 1.1\n"), 0o644)
	m := New(Options{RulesDir: filepath.Join(dir, "rules"), CacheDir: filepath.Join(dir, "cache"), SuricataConfig: yaml,
		Classification: filepath.Join(dir, "none"), Runner: &recRunner{}, Logger: slog.New(slog.DiscardHandler)})
	ctx := context.Background()
	_ = m.Apply(ctx, cfgWith(srv.URL, appconfig.IPSProfile{Name: "p", Mode: "ids"}), nil)
	m.Refresh(ctx)
	st := m.Status()
	if len(st) != 1 || st[0].Rules != 3 || st[0].GPLRules != 2 || strings.Join(st[0].Licenses, ",") != "LICENSE,gpl-2.0.txt" {
		t.Fatalf("status: %+v", st)
	}
	notice, err := os.ReadFile(filepath.Join(dir, "rules", "NOTICE"))
	if err != nil || !strings.Contains(string(notice), "2 derived from the Snort GPL rules, under GPL-2.0 (SIDs 2100498-2100499)") ||
		!strings.Contains(string(notice), "licenses/et-open-gpl-2.0.txt") {
		t.Fatalf("NOTICE: %v\n%s", err, notice)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "rules", "licenses", "et-open-LICENSE")); string(b) != "BSD terms" {
		t.Fatalf("licence text: %q", b)
	}
}

// TestUpdateRepositoryFeed: a feed without a URL is the copy the updater installed; it is taken
// when installed and kept when a bad copy appears.
func TestUpdateRepositoryFeed(t *testing.T) {
	m, _, _, _ := setup(t)
	ctx := context.Background()
	_ = m.Apply(ctx, cfgWith("", appconfig.IPSProfile{Name: "p", Mode: "ids"}), nil)
	if !m.Wants("et-open") || m.Wants("other") {
		t.Fatal("Wants")
	}
	m.Refresh(ctx)
	st := m.Status()[0]
	if st.Source != "update" || !strings.Contains(st.Error, "rulesets/et-open.tar.gz") {
		t.Fatalf("before the updater: %+v", st)
	}
	if err := os.MkdirAll(m.UpdateDir(), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.UpdateDir(), "et-open"), tarball(t, map[string]string{"emerging-malware.rules": malware}), 0o640); err != nil {
		t.Fatal(err)
	}
	m.Installed("et-open")
	m.Refresh(ctx)
	if st := m.Status()[0]; st.Error != "" || st.Rules != 2 || !strings.Contains(installed(t, m), "sid:2000003") {
		t.Fatalf("installed copy not used: %+v", st)
	}
	_ = os.WriteFile(filepath.Join(m.UpdateDir(), "et-open"), []byte("<html>"), 0o640)
	m.Installed("et-open")
	m.Refresh(ctx)
	if st := m.Status()[0]; st.Error == "" || !strings.Contains(installed(t, m), "sid:2000003") {
		t.Fatalf("bad copy: %+v", st)
	}
	// A feed with a URL is not the repository's.
	_ = m.Apply(ctx, cfgWith("https://rules.example/et.tar.gz", appconfig.IPSProfile{Name: "p", Mode: "ids"}), nil)
	if m.Wants("et-open") {
		t.Fatal("wanted with a URL")
	}
}

// TestCustomRules: security.custom_rules are installed as written after the feeds; rules
// Suricata cannot load are left out and counted.
func TestCustomRules(t *testing.T) {
	m, _, url, _ := setup(t)
	run := &pickyRunner{}
	m.opts.Runner = run
	ctx := context.Background()
	cfg := cfgWith(url, appconfig.IPSProfile{Name: "p", Mode: "ips", DropOnSeverity: 1, DisableSIDs: []uint32{1000001}})
	cfg.Security.CustomRules = "# ours\n" +
		`alert tcp any any -> any 4444 (msg:"LOCAL backdoor port"; classtype:trojan-activity; sid:1000001; rev:1;)` + "\n\n" +
		`  drop ip any any -> 192.0.2.66 any (msg:"LOCAL blocked host"; sid:1000002; rev:1;)` + "\n" +
		`alert http any any -> any any (msg:"LOCAL new"; newkeyword; sid:1000003; rev:1;)` + "\n"
	_ = m.Apply(ctx, cfg, nil)
	m.Refresh(ctx)
	got := installed(t, m)
	// As written: not disabled by the profile, not turned into a drop by severity.
	if !strings.Contains(got, "\nalert tcp any any -> any 4444") || !strings.Contains(got, "\ndrop ip any any -> 192.0.2.66") ||
		strings.Contains(got, "newkeyword") || strings.Contains(got, "# ours") {
		t.Fatalf("ruleset:\n%s", got)
	}
	if c := m.Custom(); c.Rules != 2 || c.Skipped != 1 {
		t.Fatalf("custom status %+v", c)
	}
	if st := m.Status()[0]; st.Skipped != 0 {
		t.Fatalf("custom rule counted on the feed: %+v", st)
	}
	// Changing only the custom rules rebuilds.
	cfg.Security.CustomRules = `alert tcp any any -> any 5555 (msg:"LOCAL other"; sid:1000004; rev:1;)` + "\n"
	_ = m.Apply(ctx, cfg, nil)
	m.Refresh(ctx)
	if got := installed(t, m); !strings.Contains(got, "sid:1000004") || strings.Contains(got, "sid:1000002") {
		t.Fatalf("not rebuilt:\n%s", got)
	}
}

// After a restart the installed ruleset's status is reported at once, not 0 rules until the
// first rebuild (lab, 2026-12-25); a feed whose URL changed starts afresh.
func TestStatusSurvivesRestart(t *testing.T) {
	m, _, url, _ := setup(t)
	ctx := context.Background()
	cfg := cfgWith(url, appconfig.IPSProfile{Name: "p", Mode: "ids"})
	_ = m.Apply(ctx, cfg, nil)
	m.Refresh(ctx)
	before := m.Status()[0]
	if before.Rules == 0 || before.Error != "" {
		t.Fatalf("not installed: %+v", before)
	}
	m2 := New(m.opts)
	_ = m2.Apply(ctx, cfg, nil)
	after := m2.Status()[0]
	if after.Rules != before.Rules || after.Categories != before.Categories || !after.LastSuccess.Equal(before.LastSuccess) || !after.LastAttempt.IsZero() {
		t.Fatalf("after restart %+v, before %+v", after, before)
	}
	m3 := New(m.opts)
	moved := cfgWith(url+"/other", appconfig.IPSProfile{Name: "p", Mode: "ids"})
	_ = m3.Apply(ctx, moved, nil)
	if st := m3.Status()[0]; st.Rules != 0 {
		t.Fatalf("a new URL kept the old status: %+v", st)
	}
}
