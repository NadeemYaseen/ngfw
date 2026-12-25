package updater

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/tufrepo"
	"github.com/gencore/ngfw/pkg/tufrepo/tuftest"
)

var t0 = time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)

type recorder struct {
	mu   sync.Mutex
	got  []enroll.UpdateStatus
	runs []string
}

func (r *recorder) report(_ context.Context, s enroll.UpdateStatus) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, s)
	return nil
}

func (r *recorder) states() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, s := range r.got {
		out = append(out, s.State)
	}
	return out
}

type fakeInstaller struct {
	rec    *recorder
	reboot bool
	err    error
	data   []byte
}

func (f *fakeInstaller) Install(_ context.Context, file string, t Target) (bool, error) {
	f.data, _ = os.ReadFile(file)
	f.rec.mu.Lock()
	f.rec.runs = append(f.rec.runs, t.Path)
	f.rec.mu.Unlock()
	return f.reboot, f.err
}

type env struct {
	m    *tuftest.Mirror
	srv  *httptest.Server
	rec  *recorder
	os   *fakeInstaller
	dir  string
	now  time.Time
	opts Options
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{m: tuftest.New(t, t0), rec: &recorder{}, dir: t.TempDir(), now: t0.Add(time.Minute)}
	e.srv = httptest.NewServer(e.m)
	t.Cleanup(e.srv.Close)
	seed := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(seed, e.m.Root1, 0o644); err != nil {
		t.Fatal(err)
	}
	e.os = &fakeInstaller{rec: e.rec, reboot: true}
	e.opts = Options{Dir: e.dir, SeedRoot: seed, MetadataURL: e.srv.URL + "/metadata", TargetsURL: e.srv.URL + "/targets",
		AgentVersion: "v1.2.0", Compatible: "gencore-edge", Installers: map[string]Installer{tufrepo.ClassOS: e.os},
		Report: e.rec.report, Now: func() time.Time { return e.now }}
	return e
}

func (e *env) updater(t *testing.T) *Updater {
	t.Helper()
	u, err := New(e.opts)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func osCustom(v string) tufrepo.Custom {
	return tufrepo.Custom{Class: tufrepo.ClassOS, Version: v, Compatible: []string{"gencore-edge"}, Channel: tufrepo.ChannelStable, Reboot: true}
}

func TestInstallsVerifiedBundle(t *testing.T) {
	e := newEnv(t)
	bundle := []byte("bundle 2026.12.0")
	e.m.Add(t, "os/edge/gencoreos-2026.12.0.raucb", bundle, osCustom("2026.12.0"))
	e.m.Publish(t, t0)
	u := e.updater(t)
	ctx := context.Background()

	st := u.Apply(ctx, enroll.UpdateOffer{RolloutID: "r1", Target: "os/edge/gencoreos-2026.12.0.raucb"})
	if st.State != enroll.UpdateInstalled || !st.RebootPending || st.Version != "2026.12.0" || !strings.Contains(st.Detail, "not permitted") {
		t.Fatalf("status = %+v", st)
	}
	if !bytes.Equal(e.os.data, bundle) {
		t.Fatal("installer did not get the verified bundle")
	}
	if got := strings.Join(e.rec.states(), ","); got != "downloading,installing,installed" {
		t.Fatalf("reported %s", got)
	}
	if u.Installed()[tufrepo.ClassOS] != "2026.12.0" {
		t.Fatalf("installed = %v", u.Installed())
	}
	if left, _ := filepath.Glob(filepath.Join(e.dir, "downloads", "*")); len(left) != 0 {
		t.Fatalf("downloads left behind: %v", left)
	}

	// State survives a restart: the same offer is answered from state, not run again.
	u2 := e.updater(t)
	if u2.Installed()[tufrepo.ClassOS] != "2026.12.0" {
		t.Fatal("state not persisted")
	}
	u2.Handle(ctx, enroll.UpdateOffer{RolloutID: "r1", Target: "os/edge/gencoreos-2026.12.0.raucb"})
	if len(e.rec.runs) != 1 {
		t.Fatalf("installer ran %d times", len(e.rec.runs))
	}

	// Downgrade refused unless the rollout allows it.
	e.m.Add(t, "os/edge/gencoreos-2026.11.0.raucb", []byte("old"), osCustom("2026.11.0"))
	e.m.Publish(t, t0)
	if st := u2.Apply(ctx, enroll.UpdateOffer{RolloutID: "r2", Target: "os/edge/gencoreos-2026.11.0.raucb"}); st.State != enroll.UpdateRejected || !strings.Contains(st.Detail, "older") {
		t.Fatalf("downgrade = %+v", st)
	}
	if st := u2.Apply(ctx, enroll.UpdateOffer{RolloutID: "r3", Target: "os/edge/gencoreos-2026.11.0.raucb", AllowDowngrade: true}); st.State != enroll.UpdateInstalled {
		t.Fatalf("allowed downgrade = %+v", st)
	}
}

func TestRejectsAndFailures(t *testing.T) {
	e := newEnv(t)
	e.m.Add(t, "os/dc/gencoreos-2026.12.0.raucb", []byte("dc"), tufrepo.Custom{Class: "os", Version: "2026.12.0", Compatible: []string{"gencore-datacenter"}, Channel: "stable"})
	e.m.Add(t, "os/edge/gencoreos-2027.1.0.raucb", []byte("needs new agent"), tufrepo.Custom{Class: "os", Version: "2027.1.0", Compatible: []string{"gencore-edge"}, MinAgentVersion: "2.0", Channel: "stable"})
	e.m.Add(t, "os/edge/gencoreos-2026.12.1.raucb", []byte("good"), osCustom("2026.12.1"))
	e.m.Add(t, "rulesets/et-open.tar.gz", []byte("rules"), tufrepo.Custom{Class: "rulesets", Version: "1", Channel: "stable"})
	e.m.Publish(t, t0)
	u := e.updater(t)
	ctx := context.Background()
	for _, tc := range []struct {
		target, state, detail string
	}{
		{"os/dc/gencoreos-2026.12.0.raucb", enroll.UpdateRejected, "this appliance is"},
		{"os/edge/gencoreos-2027.1.0.raucb", enroll.UpdateRejected, "needs agent 2.0"},
		{"os/edge/unpublished.raucb", enroll.UpdateRejected, "not published"},
		{"rulesets/et-open.tar.gz", enroll.UpdateRejected, "no installer"},
		{"../etc/passwd", enroll.UpdateRejected, "invalid target"},
	} {
		if st := u.Apply(ctx, enroll.UpdateOffer{RolloutID: "x", Target: tc.target}); st.State != tc.state || !strings.Contains(st.Detail, tc.detail) {
			t.Errorf("%s: %+v", tc.target, st)
		}
	}

	// Tampered artefact on the mirror: the download fails verification, the installer never runs.
	e.m.SetBlob("os/edge/gencoreos-2026.12.1.raucb", []byte("evil and longer"))
	if st := u.Apply(ctx, enroll.UpdateOffer{RolloutID: "t", Target: "os/edge/gencoreos-2026.12.1.raucb"}); st.State != enroll.UpdateFailed || !strings.Contains(st.Detail, "length") {
		t.Fatalf("tampered = %+v", st)
	}
	e.m.SetBlob("os/edge/gencoreos-2026.12.1.raucb", []byte("gooX")) // same length, wrong hash
	if st := u.Apply(ctx, enroll.UpdateOffer{RolloutID: "t2", Target: "os/edge/gencoreos-2026.12.1.raucb"}); st.State != enroll.UpdateFailed || !strings.Contains(st.Detail, "SHA-256") {
		t.Fatalf("tampered (same length) = %+v", st)
	}
	if len(e.rec.runs) != 0 {
		t.Fatalf("installer ran for %v", e.rec.runs)
	}

	// A failed offer is retried after the pause, up to maxAttempts; a rejected one never.
	key := enroll.UpdateOffer{RolloutID: "t2", Target: "os/edge/gencoreos-2026.12.1.raucb"}
	e.m.SetBlob("os/edge/gencoreos-2026.12.1.raucb", []byte("good"))
	u.Handle(ctx, key) // too soon: answered from state
	if n := len(e.rec.runs); n != 0 {
		t.Fatalf("retried too soon (%d runs)", n)
	}
	e.now = e.now.Add(retryAfter)
	u.Apply(ctx, key)
	if len(e.rec.runs) != 1 || u.Installed()["os"] != "2026.12.1" {
		t.Fatalf("retry did not install: runs=%v installed=%v", e.rec.runs, u.Installed())
	}

	// Freeze: no fresh timestamp for more than a day → refresh fails, nothing installs.
	e.m.Add(t, "os/edge/gencoreos-2026.12.2.raucb", []byte("next"), osCustom("2026.12.2"))
	e.m.Publish(t, t0)
	e.now = t0.Add(25 * time.Hour)
	if st := u.Apply(ctx, enroll.UpdateOffer{RolloutID: "f", Target: "os/edge/gencoreos-2026.12.2.raucb"}); st.State != enroll.UpdateFailed || !strings.Contains(st.Detail, "TUF metadata refresh") {
		t.Fatalf("expired timestamp = %+v", st)
	}
}

func TestRebootWithinWindow(t *testing.T) {
	e := newEnv(t)
	e.m.Add(t, "os/edge/a-1.raucb", []byte("a"), osCustom("1"))
	e.m.Add(t, "os/edge/a-2.raucb", []byte("b"), osCustom("2"))
	e.m.Publish(t, t0)
	marker := filepath.Join(t.TempDir(), "rebooted")
	e.opts.RebootCommand = []string{"touch", marker}
	u := e.updater(t)
	ctx := context.Background()
	closing := e.now.Add(2 * time.Minute).Format(time.RFC3339)
	if st := u.Apply(ctx, enroll.UpdateOffer{RolloutID: "w", Target: "os/edge/a-1.raucb", Reboot: true, WindowEnd: closing}); !strings.Contains(st.Detail, "window has closed") {
		t.Fatalf("closing window = %+v", st)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("rebooted after the window")
	}
	open := e.now.Add(time.Hour).Format(time.RFC3339)
	if st := u.Apply(ctx, enroll.UpdateOffer{RolloutID: "w2", Target: "os/edge/a-2.raucb", Reboot: true, WindowEnd: open}); st.Detail != "rebooting" {
		t.Fatalf("open window = %+v", st)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("reboot command not run")
	}
}

func TestRootRotationFollowed(t *testing.T) {
	e := newEnv(t)
	u := e.updater(t)
	ctx := context.Background()
	newOnline, _ := tufrepo.GenerateKey()
	if err := e.m.Repo.RotateOnline(newOnline.Public()); err != nil {
		t.Fatal(err)
	}
	e.m.Online = newOnline
	e.m.Add(t, "os/edge/r-1.raucb", []byte("r"), osCustom("1"))
	e.m.Publish(t, t0)
	if st := u.Apply(ctx, enroll.UpdateOffer{RolloutID: "r", Target: "os/edge/r-1.raucb"}); st.State != enroll.UpdateInstalled {
		t.Fatalf("after rotation = %+v", st)
	}
	// The persisted root is now version 2; the image seed is no longer used.
	b, err := os.ReadFile(filepath.Join(e.dir, "metadata", "root.json"))
	if err != nil || !strings.Contains(string(b), `"version":2`) {
		t.Fatalf("persisted root: %v", err)
	}
}

func TestInstallers(t *testing.T) {
	dir := t.TempDir()
	// RAUC: the fake binary records its arguments; failure output is surfaced.
	script := filepath.Join(dir, "rauc")
	log := filepath.Join(dir, "args")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$@\" > "+log+"\n[ \"$2\" = /bad ] && { echo 'signature verification failed' >&2; exit 1; }\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := RAUC{Command: script}
	if reboot, err := r.Install(context.Background(), "/b.raucb", Target{}); err != nil || !reboot {
		t.Fatalf("rauc: %v %v", reboot, err)
	}
	if b, _ := os.ReadFile(log); strings.TrimSpace(string(b)) != "install /b.raucb" {
		t.Fatalf("rauc args %q", b)
	}
	if _, err := r.Install(context.Background(), "/bad", Target{}); err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("rauc failure: %v", err)
	}

	conf := filepath.Join(dir, "system.conf")
	_ = os.WriteFile(conf, []byte("[system]\ncompatible = gencore-edge\nbootloader=grub\n[keyring]\npath=/etc/rauc/ca.pem\n"), 0o644)
	if c, err := ReadCompatible(conf); err != nil || c != "gencore-edge" {
		t.Fatalf("compatible = %q %v", c, err)
	}

	// GeoIP: valid file replaces the live one; invalid content is refused and the live file kept.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte("1.0.0.0,1.0.0.255,AU\n"))
	_ = zw.Close()
	src := filepath.Join(dir, "dl")
	_ = os.WriteFile(src, gz.Bytes(), 0o600)
	live := filepath.Join(dir, "geo", "dbip-country-lite.csv.gz")
	called := false
	g := GeoIP{Country: live, ASN: filepath.Join(dir, "geo", "asn.csv.gz"), OnInstalled: func() { called = true }}
	if _, err := g.Install(context.Background(), src, Target{Path: "geoip/dbip-country-lite.csv.gz"}); err != nil || !called {
		t.Fatalf("geoip: %v", err)
	}
	if b, _ := os.ReadFile(live); !bytes.Equal(b, gz.Bytes()) {
		t.Fatal("live file not replaced")
	}
	_ = os.WriteFile(src, []byte("not,a,range\n"), 0o600)
	if _, err := g.Install(context.Background(), src, Target{Path: "geoip/dbip-country-lite.csv.gz"}); err == nil {
		t.Fatal("invalid geoip accepted")
	}
	if b, _ := os.ReadFile(live); !bytes.Equal(b, gz.Bytes()) {
		t.Fatal("live file damaged by a refused install")
	}
	if _, err := g.Install(context.Background(), src, Target{Path: "geoip/other.csv"}); err == nil {
		t.Fatal("unknown geoip file accepted")
	}
}

// The licence gate (ADR-0132 §3) refuses a subscription class before anything is fetched, does
// not make the refusal final, and lets the same offer install once the licence allows it.
func TestLicenceGate(t *testing.T) {
	e := newEnv(t)
	geo := &fakeInstaller{rec: e.rec}
	e.opts.Installers[tufrepo.ClassGeoIP] = geo
	e.m.Add(t, "geoip/dbip-2027.01.csv", []byte("db"), tufrepo.Custom{Class: tufrepo.ClassGeoIP, Version: "2027.01", Channel: tufrepo.ChannelStable})
	e.m.Publish(t, t0)
	refuse := true
	var asked []string
	e.opts.Gate = func(class string) error {
		asked = append(asked, class)
		if refuse && class == tufrepo.ClassGeoIP {
			return errors.New("licence: geoip updates are not entitled")
		}
		return nil
	}
	u := e.updater(t)
	ctx := context.Background()
	offer := enroll.UpdateOffer{RolloutID: "g1", Target: "geoip/dbip-2027.01.csv"}
	if st := u.Apply(ctx, offer); st.State != enroll.UpdateRejected || !strings.Contains(st.Detail, "not entitled") || len(geo.data) != 0 {
		t.Fatalf("gated: %+v", st)
	}
	if got := strings.Join(e.rec.states(), ","); got != "rejected" {
		t.Fatalf("reported %s (nothing may be downloaded)", got)
	}
	refuse = false
	if st := u.Apply(ctx, offer); st.State != enroll.UpdateInstalled || string(geo.data) != "db" {
		t.Fatalf("after renewal: %+v", st)
	}
	if strings.Join(asked, ",") != "geoip,geoip" {
		t.Fatalf("gate asked for %v", asked)
	}
}
