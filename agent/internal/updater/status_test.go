package updater

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/enroll"
)

// blockingInstaller holds Install until released, so the status can be read mid-install.
type blockingInstaller struct {
	started, release chan struct{}
}

func (b *blockingInstaller) Install(context.Context, string, Target) (bool, error) {
	close(b.started)
	<-b.release
	return true, nil
}

func TestStatusProgressAndReboot(t *testing.T) {
	e := newEnv(t)
	e.m.Add(t, "os/edge/gencoreos-2026.12.0.raucb", []byte("bundle"), osCustom("2026.12.0"))
	e.m.Publish(t, t0)
	marker := filepath.Join(t.TempDir(), "rebooted")
	e.opts.RebootCommand = []string{"touch", marker}
	e.opts.BootTime = func() time.Time { return t0 }
	b := &blockingInstaller{started: make(chan struct{}), release: make(chan struct{})}
	e.opts.Installers = map[string]Installer{"os": b, "geoip": GeoIP{}}
	u := e.updater(t)
	ctx := context.Background()

	st := u.Status()
	if st.Current != nil || st.RebootPending || !st.CanReboot || len(st.Installed) != 0 || len(st.History) != 0 {
		t.Fatalf("initial status = %+v", st)
	}
	if strings.Join(st.Classes, ",") != "geoip,os" || st.Compatible != "gencore-edge" || !st.BootedAt.Equal(t0) {
		t.Fatalf("classes/compatible/boot = %+v", st)
	}
	if err := u.Reboot(ctx); !errors.Is(err, ErrNoReboot) {
		t.Fatalf("reboot without a pending install = %v", err)
	}

	offer := enroll.UpdateOffer{RolloutID: "r1", Target: "os/edge/gencoreos-2026.12.0.raucb"}
	u.Handle(ctx, offer)
	<-b.started
	st = u.Status()
	if st.Current == nil || st.Current.State != enroll.UpdateInstalling || st.Current.Version != "2026.12.0" || st.Current.Class != "os" || st.Current.Length != int64(len("bundle")) {
		t.Fatalf("mid-install status = %+v", st.Current)
	}
	if err := u.Reboot(ctx); err == nil {
		t.Fatal("reboot allowed while an install runs")
	}
	close(b.release)
	deadline := time.Now().Add(5 * time.Second)
	for u.Status().Current != nil || len(u.Status().History) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("install did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The busy flag clears just after the result is stored.
	for {
		u.mu.Lock()
		busy := u.busy
		u.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	st = u.Status()
	if !st.RebootPending || len(st.Installed) != 1 || st.Installed[0].Version != "2026.12.0" || st.Installed[0].Targets[0] != offer.Target {
		t.Fatalf("after install = %+v", st)
	}
	if h := st.History[0]; h.State != enroll.UpdateInstalled || h.Attempts != 1 || !h.RebootPending || !strings.Contains(h.Detail, "not permitted") {
		t.Fatalf("history = %+v", h)
	}
	if err := u.Reboot(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("reboot command did not run")
	}

	// After a later boot the install is no longer pending.
	e.opts.BootTime = func() time.Time { return e.now.Add(time.Hour) }
	if st := e.updater(t).Status(); st.RebootPending || len(st.History) != 1 {
		t.Fatalf("after reboot = %+v", st)
	}
}

func TestBootTime(t *testing.T) {
	p := filepath.Join(t.TempDir(), "stat")
	if err := os.WriteFile(p, []byte("cpu  1 2 3\nbtime 1795430000\nprocesses 9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := bootTime(p, t0); got.Unix() != 1795430000 {
		t.Fatalf("btime = %v", got)
	}
	if got := bootTime(filepath.Join(t.TempDir(), "missing"), t0); !got.Equal(t0) {
		t.Fatalf("fallback = %v", got)
	}
}
