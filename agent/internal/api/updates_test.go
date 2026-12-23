package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/osslot"
	"github.com/gencore/ngfw/agent/internal/updater"
)

type fakeUpdates struct {
	st      updater.Status
	err     error
	reboots int
}

func (f *fakeUpdates) Status() updater.Status { return f.st }
func (f *fakeUpdates) Reboot(context.Context) error {
	if f.err != nil {
		return f.err
	}
	f.reboots++
	return nil
}

func TestUpdatesEndpoints(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	admin := env.login("admin", adminPW)

	// Off: a reason instead of an error, and no reboot.
	env.srv.opts.Updates = Updates{Off: "not enrolled"}
	info := decode[UpdatesInfo](t, aud.expect(http.MethodGet, "/api/v1/system/updates", nil, 200))
	if info.Enabled || info.Reason != "not enrolled" || info.Status != nil {
		t.Fatalf("off = %+v", info)
	}
	if body := admin.expect(http.MethodPost, "/api/v1/system/updates/reboot", nil, 409); errCode(t, body) != "updates.unavailable" {
		t.Fatalf("reboot while off: %s", body)
	}

	f := &fakeUpdates{st: updater.Status{Compatible: "gencore-edge", Classes: []string{"os"}, RebootPending: true, CanReboot: true,
		Installed: []updater.InstalledClass{{Class: "os", Version: "2026.12.0", Targets: []string{"os/edge/a.raucb"}, InstalledAt: time.Now()}},
		History:   []updater.OfferResult{}}}
	env.srv.opts.Updates = Updates{Source: f}
	info = decode[UpdatesInfo](t, aud.expect(http.MethodGet, "/api/v1/system/updates", nil, 200))
	if !info.Enabled || info.Status == nil || !info.Status.RebootPending || info.Status.Installed[0].Version != "2026.12.0" {
		t.Fatalf("on = %+v", info)
	}

	// Rebooting is an admin action.
	env.login("op", opPW).expect(http.MethodPost, "/api/v1/system/updates/reboot", nil, 403)
	aud.expect(http.MethodPost, "/api/v1/system/updates/reboot", nil, 403)
	admin.expect(http.MethodPost, "/api/v1/system/updates/reboot", nil, 202)
	if f.reboots != 1 {
		t.Fatalf("reboots = %d", f.reboots)
	}
	f.err = updater.ErrNoReboot
	if body := admin.expect(http.MethodPost, "/api/v1/system/updates/reboot", nil, 409); errCode(t, body) != "updates.no_reboot" {
		t.Fatalf("nothing pending: %s", body)
	}
	f.err = errors.New("an update is being applied")
	if body := admin.expect(http.MethodPost, "/api/v1/system/updates/reboot", nil, 409); errCode(t, body) != "updates.busy" {
		t.Fatalf("busy: %s", body)
	}
}

type fakeOS struct {
	st       osslot.Status
	got      int
	err      error
	reboots  int
	rebootEr error
}

func (f *fakeOS) Status(context.Context) osslot.Status { return f.st }
func (f *fakeOS) Install(_ context.Context, body io.Reader) (string, error) {
	n, err := io.Copy(io.Discard, body)
	if err != nil {
		return "", err
	}
	f.got = int(n)
	return "0.1.0", f.err
}
func (f *fakeOS) RebootNow(context.Context) error {
	if f.rebootEr != nil {
		return f.rebootEr
	}
	f.reboots++
	return nil
}

func TestOSUpdateEndpoints(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	admin := env.login("admin", adminPW)
	bin := map[string]string{"Content-Type": "application/octet-stream"}

	// Software edition: not available.
	if st := decode[osslot.Status](t, aud.expect(http.MethodGet, "/api/v1/system/os", nil, 200)); st.Available {
		t.Fatalf("software edition: %+v", st)
	}
	if resp, body := admin.do(http.MethodPost, "/api/v1/system/os/install", []byte("x"), bin); resp.StatusCode != 409 || errCode(t, body) != "os.unavailable" {
		t.Fatalf("install on the software edition: %d %s", resp.StatusCode, body)
	}

	f := &fakeOS{st: osslot.Status{Available: true, Booted: "A"}}
	env.srv.opts.OS = f
	if st := decode[osslot.Status](t, aud.expect(http.MethodGet, "/api/v1/system/os", nil, 200)); st.Booted != "A" {
		t.Fatalf("status %+v", st)
	}
	// Larger than the server's usual body limit (4 MiB): this route has its own.
	bundle := bytes.Repeat([]byte("b"), 5<<20)
	if resp, _ := aud.do(http.MethodPost, "/api/v1/system/os/install", bundle, bin); resp.StatusCode != 403 {
		t.Fatalf("auditor install: %d", resp.StatusCode)
	}
	resp, body := admin.do(http.MethodPost, "/api/v1/system/os/install", bundle, bin)
	if resp.StatusCode != 202 || decode[OSInstallResult](t, body).Version != "0.1.0" || f.got != len(bundle) {
		t.Fatalf("install: %d %s (got %d bytes)", resp.StatusCode, body, f.got)
	}
	// Refused by RAUC.
	f.err = errors.New("not a GencoreOS update for this appliance: signature verification failed")
	if resp, body := admin.do(http.MethodPost, "/api/v1/system/os/install", []byte("x"), bin); resp.StatusCode != 422 || errCode(t, body) != "os.bundle" {
		t.Fatalf("refused bundle: %d %s", resp.StatusCode, body)
	}
	f.err = osslot.ErrBusy
	if resp, body := admin.do(http.MethodPost, "/api/v1/system/os/install", []byte("x"), bin); resp.StatusCode != 409 || errCode(t, body) != "os.busy" {
		t.Fatalf("busy: %d %s", resp.StatusCode, body)
	}
	// Reboot: only with an installed update.
	f.rebootEr = osslot.ErrNoReboot
	if body := admin.expect(http.MethodPost, "/api/v1/system/os/reboot", nil, 409); errCode(t, body) != "os.no_reboot" {
		t.Fatalf("reboot without an update: %s", body)
	}
	f.rebootEr = nil
	aud.expect(http.MethodPost, "/api/v1/system/os/reboot", nil, 403)
	admin.expect(http.MethodPost, "/api/v1/system/os/reboot", nil, 202)
	if f.reboots != 1 {
		t.Fatalf("reboots %d", f.reboots)
	}
}

type fakeMirror struct {
	st        updater.MirrorStatus
	checks    int
	installed []string
}

func (f *fakeMirror) Status() updater.MirrorStatus { return f.st }
func (f *fakeMirror) Check(context.Context) updater.MirrorStatus {
	f.checks++
	return f.st
}
func (f *fakeMirror) Install(target string) error {
	for _, a := range f.st.Available {
		if a.Target == target {
			f.installed = append(f.installed, target)
			return nil
		}
	}
	return updater.ErrNotAvailable
}

// ADR-0085: the update server's state, check now and install, admin only.
func TestMirrorUpdateEndpoints(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	admin := env.login("admin", adminPW)
	f := &fakeUpdates{st: updater.Status{History: []updater.OfferResult{}}}

	// Central manages the updates: no mirror actions.
	env.srv.opts.Updates = Updates{Source: f}
	if body := admin.expect(http.MethodPost, "/api/v1/system/updates/check", nil, 409); errCode(t, body) != "updates.central" {
		t.Fatalf("central: %s", body)
	}

	m := &fakeMirror{st: updater.MirrorStatus{Channel: "stable", Available: []updater.Available{}}}
	env.srv.opts.Updates = Updates{Source: f, Mirror: m}
	if body := admin.expect(http.MethodPost, "/api/v1/system/updates/check", nil, 409); errCode(t, body) != "updates.no_server" {
		t.Fatalf("no server: %s", body)
	}
	m.st = updater.MirrorStatus{Server: "https://updates.example.com", Channel: "stable", CheckedAt: time.Now(),
		Available: []updater.Available{{Target: "os/edge/gencoreos-2027.1.0.raucb", Class: "os", Version: "2027.1.0", Reboot: true}}}
	aud.expect(http.MethodPost, "/api/v1/system/updates/check", nil, 403)
	st := decode[updater.MirrorStatus](t, admin.expect(http.MethodPost, "/api/v1/system/updates/check", nil, 200))
	if len(st.Available) != 1 || m.checks != 2 {
		t.Fatalf("check: %+v (%d)", st, m.checks)
	}
	info := decode[UpdatesInfo](t, aud.expect(http.MethodGet, "/api/v1/system/updates", nil, 200))
	if info.Mirror == nil || info.Mirror.Server != "https://updates.example.com" {
		t.Fatalf("info: %+v", info)
	}

	body := []byte(`{"target":"os/edge/gencoreos-2027.1.0.raucb"}`)
	env.login("op", opPW).expect(http.MethodPost, "/api/v1/system/updates/install", body, 403)
	admin.expect(http.MethodPost, "/api/v1/system/updates/install", body, 202)
	if len(m.installed) != 1 {
		t.Fatalf("installed %v", m.installed)
	}
	if b := admin.expect(http.MethodPost, "/api/v1/system/updates/install", []byte(`{"target":"os/x.raucb"}`), 409); errCode(t, b) != "updates.not_available" {
		t.Fatalf("unknown target: %s", b)
	}
}
