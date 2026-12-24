package updater

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

func geoCustom(v string) tufrepo.Custom {
	return tufrepo.Custom{Class: tufrepo.ClassGeoIP, Version: v, Channel: tufrepo.ChannelStable}
}

// ADR-0085: the newest compatible target per class on the channel, newer than installed.
func TestAvailablePicksNewestInstallable(t *testing.T) {
	e := newEnv(t)
	e.m.Add(t, "os/edge/gencoreos-2026.12.0.raucb", []byte("a"), osCustom("2026.12.0"))
	e.m.Add(t, "os/edge/gencoreos-2027.1.0.raucb", []byte("b"), osCustom("2027.1.0"))
	beta := osCustom("2027.2.0")
	beta.Channel = tufrepo.ChannelBeta
	e.m.Add(t, "os/edge/gencoreos-2027.2.0.raucb", []byte("c"), beta)
	other := osCustom("2027.3.0")
	other.Compatible = []string{"gencore-dc"}
	e.m.Add(t, "os/dc/gencoreos-2027.3.0.raucb", []byte("d"), other)
	newAgent := osCustom("2027.4.0")
	newAgent.MinAgentVersion = "9.0.0"
	e.m.Add(t, "os/edge/gencoreos-2027.4.0.raucb", []byte("e"), newAgent)
	e.m.Publish(t, t0)
	e.opts.Installers[tufrepo.ClassGeoIP] = &fakeInstaller{rec: e.rec}
	u := e.updater(t)
	ctx := context.Background()

	got, err := u.Available(ctx, tufrepo.ChannelStable)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Target != "os/edge/gencoreos-2027.1.0.raucb" || !got[0].Reboot {
		t.Fatalf("stable: %+v", got)
	}
	if got, _ := u.Available(ctx, tufrepo.ChannelBeta); len(got) != 1 || got[0].Version != "2027.2.0" {
		t.Fatalf("beta: %+v", got)
	}
	// Installed at the newest stable: nothing left on stable.
	u.Apply(ctx, enroll.UpdateOffer{RolloutID: "r1", Target: "os/edge/gencoreos-2027.1.0.raucb"})
	if got, _ := u.Available(ctx, tufrepo.ChannelStable); len(got) != 0 {
		t.Fatalf("after install: %+v", got)
	}
}

// Data classes install by themselves; GencoreOS waits for the operator, then installs.
func TestMirrorAutoInstallsDataAndWaitsForOS(t *testing.T) {
	e := newEnv(t)
	e.m.Add(t, "geoip/country-2026.12.1.mmdb", []byte("geo"), geoCustom("2026.12.1"))
	e.m.Add(t, "os/edge/gencoreos-2027.1.0.raucb", []byte("bundle"), osCustom("2027.1.0"))
	e.m.Publish(t, t0)
	geo := &fakeInstaller{rec: e.rec}
	e.opts.Installers[tufrepo.ClassGeoIP] = geo
	server := ""
	e.opts.URLs = URLs(func() (string, string) { return server, "" })
	e.opts.MetadataURL, e.opts.TargetsURL = "", ""
	e.opts.BootTime = func() time.Time { return t0 }
	u := e.updater(t)
	m := &Mirror{U: u, Settings: func() (string, string) { return server, "" }, FirstDelay: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = m.Run(ctx) }()
	waitFor(t, func() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.ctx != nil })

	// No server: nothing checked, nothing offered.
	if st := m.Check(ctx); !st.CheckedAt.IsZero() || len(st.Available) != 0 || st.Channel != tufrepo.ChannelStable {
		t.Fatalf("no server: %+v", st)
	}
	server = e.srv.URL + "/"
	st := m.Check(ctx)
	if st.Error != "" || len(st.Available) != 2 {
		t.Fatalf("check: %+v", st)
	}
	waitFor(t, func() bool { return u.Installed()[tufrepo.ClassGeoIP] == "2026.12.1" })
	if u.Installed()[tufrepo.ClassOS] != "" {
		t.Fatal("GencoreOS installed without the operator")
	}
	if err := m.Install("os/edge/other.raucb"); !errors.Is(err, ErrNotAvailable) {
		t.Fatalf("unknown target: %v", err)
	}
	waitFor(t, func() bool { u.mu.Lock(); defer u.mu.Unlock(); return u.cur == nil && !u.busy })
	if err := m.Install("os/edge/gencoreos-2027.1.0.raucb"); err != nil {
		t.Fatal(err)
	}
	// The bundle needs a reboot; the operator starts it.
	waitFor(t, func() bool { return u.Installed()[tufrepo.ClassOS] == "2027.1.0" && u.Status().RebootPending })
	// Changing the server hides the old result until the next check.
	server = "https://elsewhere.example"
	if st := m.Status(); len(st.Available) != 0 || !st.CheckedAt.IsZero() {
		t.Fatalf("stale result shown: %+v", st)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func feedCustom(v string) tufrepo.Custom {
	return tufrepo.Custom{Class: tufrepo.ClassFeeds, Version: v, Channel: tufrepo.ChannelStable}
}

// wantOnly is an installer that needs some targets only.
type wantOnly struct {
	*fakeInstaller
	want map[string]bool
}

func (w wantOnly) Wants(p string) bool { return w.want[p] }

// TestMirrorPerFileClass: the lists of a per-file class are independent. Two lists signed in
// the same run both install; a list's next version installs over the same path; one list's
// version does not make another's older version a downgrade; an installer may decline lists.
func TestMirrorPerFileClass(t *testing.T) {
	e := newEnv(t)
	e.m.Add(t, "feeds/c2.txt", []byte("192.0.2.0/24\n"), feedCustom("2026.12.24.1000"))
	e.m.Add(t, "feeds/tor.txt", []byte("198.51.100.0/24\n"), feedCustom("2026.12.24.1000"))
	e.m.Add(t, "feeds/unused.txt", []byte("203.0.113.0/24\n"), feedCustom("2026.12.24.1000"))
	e.m.Publish(t, t0)
	feeds := wantOnly{&fakeInstaller{rec: e.rec}, map[string]bool{"feeds/c2.txt": true, "feeds/tor.txt": true}}
	e.opts.Installers[tufrepo.ClassFeeds] = feeds
	server := e.srv.URL + "/"
	e.opts.URLs = URLs(func() (string, string) { return server, "" })
	e.opts.MetadataURL, e.opts.TargetsURL = "", ""
	u := e.updater(t)
	m := &Mirror{U: u, Settings: func() (string, string) { return server, "" }}
	ctx := context.Background()
	idle := func() bool { u.mu.Lock(); defer u.mu.Unlock(); return u.cur == nil && !u.busy }
	files := func() map[string]string {
		u.mu.Lock()
		defer u.mu.Unlock()
		out := map[string]string{}
		for p, f := range u.st.Files {
			out[p] = f.Version
		}
		return out
	}

	st := m.Check(ctx)
	if len(st.Available) != 2 || st.Available[0].Target != "feeds/c2.txt" || st.Available[1].Target != "feeds/tor.txt" || !st.Available[0].Auto {
		t.Fatalf("offered %+v", st.Available)
	}
	waitFor(t, func() bool { return idle() && len(files()) == 2 })
	// c2 changes; tor does not.
	e.m.Add(t, "feeds/c2.txt", []byte("192.0.2.0/25\n"), feedCustom("2026.12.24.1100"))
	e.m.Publish(t, t0.Add(time.Hour))
	if st := m.Check(ctx); len(st.Available) != 1 || st.Available[0].Target != "feeds/c2.txt" {
		t.Fatalf("second check offered %+v", st.Available)
	}
	waitFor(t, func() bool { return idle() && files()["feeds/c2.txt"] == "2026.12.24.1100" })
	if string(feeds.data) != "192.0.2.0/25\n" || files()["feeds/tor.txt"] != "2026.12.24.1000" {
		t.Fatalf("installed %q, files %v", feeds.data, files())
	}
	// A Central rollout of tor's (older) version is no downgrade of the class.
	u.mu.Lock()
	delete(u.st.Files, "feeds/tor.txt")
	u.mu.Unlock()
	if r := u.Apply(ctx, enroll.UpdateOffer{RolloutID: "r1", Target: "feeds/tor.txt"}); r.State != enroll.UpdateInstalled {
		t.Fatalf("tor after a newer c2: %+v", r)
	}
	if v := u.Installed()[tufrepo.ClassFeeds]; v != "2026.12.24.1100" {
		t.Fatalf("class version %s, want the newest", v)
	}
}
