package api

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/central"
	"github.com/gencore/ngfw/pkg/enroll"
)

type fakeLink struct {
	st central.LinkStatus
}

func (f *fakeLink) Status() central.LinkStatus { return f.st }
func (f *fakeLink) SetOverride(on bool, by, reason string) (*enroll.LocalOverride, error) {
	if len(reason) > 256 {
		return nil, central.ErrOverrideReason
	}
	f.st.LocalOverride = nil
	if on {
		f.st.LocalOverride = &enroll.LocalOverride{Since: time.Now(), By: by, Reason: reason}
	}
	return f.st.LocalOverride, nil
}

func TestCentralEndpoints(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	admin := env.login("admin", adminPW)

	info := decode[CentralInfo](t, aud.expect(http.MethodGet, "/api/v1/system/central", nil, 200))
	if info.Enrolled || info.Link != nil {
		t.Fatalf("not enrolled = %+v", info)
	}
	if body := admin.expect(http.MethodPut, "/api/v1/system/central/override", map[string]any{"enabled": true}, 409); errCode(t, body) != "central.not_enrolled" {
		t.Fatalf("override while not enrolled: %s", body)
	}

	f := &fakeLink{st: central.LinkStatus{CentralURL: "https://central:8443", DeviceID: "d1", AppliedVersion: 3}}
	env.srv.opts.Central = f
	info = decode[CentralInfo](t, aud.expect(http.MethodGet, "/api/v1/system/central", nil, 200))
	if !info.Enrolled || info.Link.AppliedVersion != 3 || info.Link.LocalOverride != nil {
		t.Fatalf("enrolled = %+v", info)
	}

	// Admin only; the caller is recorded as the one who set it.
	env.login("op", opPW).expect(http.MethodPut, "/api/v1/system/central/override", map[string]any{"enabled": true}, 403)
	aud.expect(http.MethodPut, "/api/v1/system/central/override", map[string]any{"enabled": true}, 403)
	info = decode[CentralInfo](t, admin.expect(http.MethodPut, "/api/v1/system/central/override", map[string]any{"enabled": true, "reason": "change freeze"}, 200))
	if o := info.Link.LocalOverride; o == nil || o.By != "admin" || o.Reason != "change freeze" {
		t.Fatalf("on = %+v", info.Link)
	}
	if body := admin.expect(http.MethodPut, "/api/v1/system/central/override", map[string]any{"enabled": true, "reason": strings.Repeat("x", 300)}, 422); errCode(t, body) != "request.invalid" {
		t.Fatalf("long reason: %s", body)
	}
	info = decode[CentralInfo](t, admin.expect(http.MethodPut, "/api/v1/system/central/override", map[string]any{"enabled": false}, 200))
	if info.Link.LocalOverride != nil {
		t.Fatalf("off = %+v", info.Link)
	}
}
