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
