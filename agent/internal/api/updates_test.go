package api

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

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
