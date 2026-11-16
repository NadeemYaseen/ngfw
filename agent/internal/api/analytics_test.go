package api

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/gencore/ngfw/agent/internal/analytics"
)

type fakeAnalytics struct {
	err    error
	window string
}

func (f *fakeAnalytics) Dashboard(_ context.Context, window string) (*analytics.Dashboard, error) {
	f.window = window
	if f.err != nil {
		return nil, f.err
	}
	return &analytics.Dashboard{Window: window, TopApps: []analytics.TopItem{{Label: "TLS.YouTube", Value: 9000}}}, nil
}

func TestAnalyticsDashboardEndpoint(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/dashboard", nil, 503); errCode(t, body) != "analytics.unavailable" {
		t.Fatalf("unconfigured: %s", body)
	}
	fa := &fakeAnalytics{}
	env.srv.opts.Analytics = fa
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/dashboard?window=1y", nil, 400); errCode(t, body) != "request.bad_query" {
		t.Fatalf("bad window: %s", body)
	}
	d := decode[analytics.Dashboard](t, aud.expect(http.MethodGet, "/api/v1/analytics/dashboard?window=24h", nil, 200))
	if d.Window != "24h" || fa.window != "24h" || d.TopApps[0].Label != "TLS.YouTube" {
		t.Fatalf("dashboard = %+v", d)
	}
	aud.expect(http.MethodGet, "/api/v1/analytics/dashboard", nil, 200)
	if fa.window != "1h" {
		t.Fatalf("default window = %s", fa.window)
	}
	fa.err = errors.New("connection refused")
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/dashboard", nil, 503); errCode(t, body) != "analytics.unavailable" {
		t.Fatalf("store down: %s", body)
	}
}
