package licensing

import (
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/license"
)

const devID = "6f1c2a3e-1b2c-4d5e-8f90-123456789abc"

type fixture struct {
	t    *testing.T
	priv ed25519.PrivateKey
	keys license.Keyring
	dir  string
	now  time.Time
}

func newFixture(t *testing.T) *fixture {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &fixture{t: t, priv: priv, keys: license.Keyring{{ID: license.KeyID(pub), Public: pub}}, dir: t.TempDir(),
		now: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)}
}

func (f *fixture) open() *Manager {
	f.t.Helper()
	m, err := Open(Options{Dir: f.dir, Keys: f.keys, DeviceID: devID, Now: func() time.Time { return f.now }, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		f.t.Fatal(err)
	}
	return m
}

func (f *fixture) issue(mod func(*license.Payload)) []byte {
	f.t.Helper()
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	p := license.Payload{ID: "GC-1", Customer: "Example", Kind: license.KindAppliance, Tier: license.TierVirtual, Appliances: 1,
		Features: []string{license.FeatureIPSUpdates, license.FeatureGeoIPUpdates, license.FeatureSupport},
		IssuedAt: start, NotBefore: start, ExpiresAt: start.AddDate(1, 0, 0), GraceDays: 30}
	if mod != nil {
		mod(&p)
	}
	b, err := license.Sign(f.priv, p)
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

func TestUnlicensedIsNotEnforced(t *testing.T) {
	f := newFixture(t)
	m := f.open()
	st := m.Status()
	if st.State != license.StateUnlicensed || st.Enforced || st.License != nil || len(st.Entitlements) != len(license.Features) {
		t.Fatalf("status: %+v", st)
	}
	for _, class := range []string{"rulesets", "feeds", "geoip", "os"} {
		if err := m.GateClass(class); err != nil {
			t.Errorf("%s gated without a licence: %v", class, err)
		}
	}
}

func TestInstallGateAndPersist(t *testing.T) {
	f := newFixture(t)
	m := f.open()
	if _, err := m.Install(f.issue(nil)); err != nil {
		t.Fatal(err)
	}
	st := m.Status()
	if st.State != license.StateValid || st.Source != SourceLocal || !st.Enforced || st.License.ID != "GC-1" {
		t.Fatalf("status: %+v", st)
	}
	// Entitled classes pass; threat feeds are not in this licence; OS updates are never gated.
	if m.GateClass("rulesets") != nil || m.GateClass("geoip") != nil || m.GateClass("os") != nil {
		t.Fatal("entitled class gated")
	}
	if err := m.GateClass("feeds"); err == nil || !strings.Contains(err.Error(), "does not include threat_intel") {
		t.Fatalf("feeds: %v", err)
	}
	// Reopened: still there.
	if m2 := f.open(); m2.Effective() == nil || m2.Effective().ID != "GC-1" {
		t.Fatal("not persisted")
	}

	// Grace: still entitled; then expired: refused, with the reason.
	f.now = time.Date(2028, 1, 15, 0, 0, 0, 0, time.UTC)
	if st := m.Status(); st.State != license.StateGrace || m.GateClass("rulesets") != nil {
		t.Fatalf("grace: %+v", st)
	}
	f.now = time.Date(2028, 2, 15, 0, 0, 0, 0, time.UTC)
	m.Tick()
	if err := m.GateClass("rulesets"); err == nil || !strings.Contains(err.Error(), "grace period ended") {
		t.Fatalf("expired: %v", err)
	}
	// Setting the clock back a year does not revive it (the guard holds the latest time).
	f.now = time.Date(2027, 2, 15, 0, 0, 0, 0, time.UTC)
	m2 := f.open()
	if st := m2.Status(); st.State != license.StateExpired || !st.ClockHeld {
		t.Fatalf("clock rollback: %+v", st)
	}

	if err := m2.RemoveLocal(); err != nil {
		t.Fatal(err)
	}
	if err := m2.RemoveLocal(); err != ErrNoLocal {
		t.Fatalf("second remove: %v", err)
	}
	if m2.Effective() != nil {
		t.Fatal("removed licence still in effect")
	}
}

func TestInstallRefusals(t *testing.T) {
	f := newFixture(t)
	m := f.open()
	other := newFixture(t)
	cases := map[string][]byte{
		"wrong key":     other.issue(nil),
		"bound":         f.issue(func(p *license.Payload) { p.DeviceIDs = []string{"6f1c2a3e-1b2c-4d5e-8f90-000000000000"} }),
		"fleet":         f.issue(func(p *license.Payload) { p.Kind, p.Appliances = license.KindFleet, 5 }),
		"expired":       f.issue(func(p *license.Payload) { p.ExpiresAt, p.GraceDays = time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC), 5 }),
		"not yet valid": f.issue(func(p *license.Payload) { p.NotBefore = time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC) }),
		"garbage":       []byte("hello"),
	}
	for name, data := range cases {
		if _, err := m.Install(data); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if m.Effective() != nil {
		t.Fatal("a refused licence is in effect")
	}
	// Bound to this appliance: fine.
	if _, err := m.Install(f.issue(func(p *license.Payload) { p.DeviceIDs = []string{devID} })); err != nil {
		t.Fatal(err)
	}
}

func TestCentralTakesPrecedence(t *testing.T) {
	f := newFixture(t)
	m := f.open()
	if _, err := m.Install(f.issue(nil)); err != nil {
		t.Fatal(err)
	}
	fleet := f.issue(func(p *license.Payload) {
		p.ID, p.Kind, p.Appliances = "GC-FLEET", license.KindFleet, 10
		p.Features = license.Features
	})
	if err := m.SetCentral(fleet); err != nil {
		t.Fatal(err)
	}
	st := m.Status()
	if st.Source != SourceCentral || st.License.ID != "GC-FLEET" || st.Local == nil || st.Local.ID != "GC-1" || m.CentralHash() == "" {
		t.Fatalf("status: %+v", st)
	}
	if m.GateClass("feeds") != nil {
		t.Fatal("fleet licence entitles feeds")
	}
	// A bad file from Central is refused and the previous one kept.
	if err := m.SetCentral([]byte("x")); err == nil {
		t.Fatal("bad central licence accepted")
	}
	if st := m.Status(); st.License.ID != "GC-FLEET" || len(st.Errors) != 1 {
		t.Fatalf("after refusal: %+v", st)
	}
	if m2 := f.open(); m2.CentralHash() != m.CentralHash() {
		t.Fatal("central licence not persisted")
	}
	// Unassigned: back to the local one.
	if err := m.SetCentral(nil); err != nil {
		t.Fatal(err)
	}
	if st := m.Status(); st.Source != SourceLocal || m.CentralHash() != "" {
		t.Fatalf("after unassign: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(f.dir, fileCentral)); !os.IsNotExist(err) {
		t.Fatal("central file left behind")
	}
}

func TestTamperedStoredFileIsReported(t *testing.T) {
	f := newFixture(t)
	m := f.open()
	if _, err := m.Install(f.issue(nil)); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(f.dir, fileLocal)
	b, _ := os.ReadFile(p)
	b[len(b)/2] ^= 1
	if err := os.WriteFile(p, b, 0o640); err != nil {
		t.Fatal(err)
	}
	st := f.open().Status()
	if st.State != license.StateUnlicensed || len(st.Errors) != 1 {
		t.Fatalf("tampered: %+v", st)
	}
}

func (f *fixture) openEnforcing() *Manager {
	f.t.Helper()
	m, err := Open(Options{Dir: f.dir, Keys: f.keys, DeviceID: devID, Enforce: true, Now: func() time.Time { return f.now }, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		f.t.Fatal(err)
	}
	return m
}

// ADR-0173: once Gencore can issue licences, an appliance without one has a 30-day evaluation,
// started once per installation; then subscription updates stop, GencoreOS updates do not.
func TestEvaluation(t *testing.T) {
	f := newFixture(t)
	m := f.openEnforcing()
	st := m.Status()
	if !st.Enforced || st.EvaluationEndsAt == nil || !st.EvaluationEndsAt.Equal(f.now.AddDate(0, 0, 30)) {
		t.Fatalf("status: %+v", st)
	}
	if err := m.GateClass("rulesets"); err != nil {
		t.Fatalf("gated during the evaluation: %v", err)
	}
	if !strings.Contains(st.Warnings[0], "30 days left") {
		t.Errorf("warning: %q", st.Warnings[0])
	}
	// A restart keeps the start: the evaluation does not begin again.
	f.now = f.now.AddDate(0, 0, 31)
	m = f.openEnforcing()
	if err := m.GateClass("rulesets"); err == nil || !strings.Contains(err.Error(), "evaluation ended") {
		t.Fatalf("not gated after the evaluation: %v", err)
	}
	if err := m.GateClass("os"); err != nil {
		t.Fatalf("GencoreOS updates withheld: %v", err)
	}
	// A licence lifts it; removing the licence does not start another evaluation.
	if _, err := m.Install(f.issue(nil)); err != nil {
		t.Fatal(err)
	}
	if err := m.GateClass("rulesets"); err != nil {
		t.Fatalf("gated with a licence: %v", err)
	}
	if err := m.RemoveLocal(); err != nil {
		t.Fatal(err)
	}
	if err := m.GateClass("rulesets"); err == nil {
		t.Fatal("a removed licence started a new evaluation")
	}
}

func TestReminders(t *testing.T) {
	f := newFixture(t)
	m := f.open()
	if _, err := m.Install(f.issue(nil)); err != nil { // expires 2028-01-01, 30 days of grace
		t.Fatal(err)
	}
	expiry := time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	steps := []struct {
		at   time.Time
		want string // "" = nothing due
	}{
		{expiry.AddDate(0, 0, -90), ""},
		{expiry.AddDate(0, 0, -59), "GC-1:expiring:60"},
		{expiry.AddDate(0, 0, -58), ""}, // already mailed
		{expiry.AddDate(0, 0, -20), "GC-1:expiring:30"},
		{expiry.AddDate(0, 0, -1).Add(time.Hour), "GC-1:expiring:1"},
		{expiry.AddDate(0, 0, 2), "GC-1:grace"},
		{expiry.AddDate(0, 0, 24), "GC-1:grace:7"},
		{expiry.AddDate(0, 0, 31), "GC-1:expired"},
		{expiry.AddDate(0, 0, 40), ""},
	}
	for _, s := range steps {
		f.now = s.at
		key, text := m.Reminder()
		if key != s.want {
			t.Fatalf("%s: reminder %q, want %q", s.at.Format(time.DateOnly), key, s.want)
		}
		if key != "" {
			if text == "" {
				t.Fatalf("%s: no text", key)
			}
			m.Reminded(key)
		}
	}
	// The last reminder survives a restart.
	m = f.open()
	f.now = expiry.AddDate(0, 0, 41)
	if key, _ := m.Reminder(); key != "" {
		t.Fatalf("repeated after a restart: %q", key)
	}
}

func TestEvaluationReminders(t *testing.T) {
	f := newFixture(t)
	start := f.now
	m := f.openEnforcing()
	for _, s := range []struct {
		day  int
		want string
	}{{1, ""}, {17, "evaluation:14"}, {24, "evaluation:7"}, {29, "evaluation:1"}, {31, "evaluation:ended"}, {35, ""}} {
		f.now = start.AddDate(0, 0, s.day).Add(time.Hour)
		key, _ := m.Reminder()
		if key != s.want {
			t.Fatalf("day %d: %q, want %q", s.day, key, s.want)
		}
		if key != "" {
			m.Reminded(key)
		}
	}
}
