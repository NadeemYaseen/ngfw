package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"testing"

	"github.com/gencore/ngfw/agent/internal/identity"
	"github.com/gencore/ngfw/agent/internal/livestats"
	"github.com/gencore/ngfw/agent/internal/radius"
	"github.com/gencore/ngfw/agent/internal/vppconn"
)

type fakeDataplane struct{ err error }

func (f fakeDataplane) Snapshot(context.Context) (*vppconn.Snapshot, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &vppconn.Snapshot{System: vppconn.SystemCounters{VectorRate: 3, Workers: 2}, Interfaces: []vppconn.InterfaceCounter{{Index: 1, Name: "eth0", RxPackets: 5}}}, nil
}

func TestDataplaneEndpoint(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	// No source configured → 503.
	if body := aud.expect(http.MethodGet, "/api/v1/system/dataplane", nil, 503); errCode(t, body) != "dataplane.unavailable" {
		t.Fatalf("no source: %s", body)
	}
	env.srv.opts.Dataplane = fakeDataplane{err: errors.New("no stats socket")}
	if body := aud.expect(http.MethodGet, "/api/v1/system/dataplane", nil, 503); errCode(t, body) != "dataplane.unavailable" {
		t.Fatalf("vpp down: %s", body)
	}
	env.srv.opts.Dataplane = fakeDataplane{}
	snap := decode[vppconn.Snapshot](t, aud.expect(http.MethodGet, "/api/v1/system/dataplane", nil, 200))
	if snap.System.Workers != 2 || len(snap.Interfaces) != 1 || snap.Interfaces[0].RxPackets != 5 {
		t.Fatalf("snapshot = %+v", snap)
	}
	env.anon().expect(http.MethodGet, "/api/v1/system/dataplane", nil, 401)
}

type fakeLive struct {
	up    bool
	after int64
}

func (f *fakeLive) Up() bool { return f.up }
func (f *fakeLive) Rates(after int64) livestats.Rates {
	f.after = after
	return livestats.Rates{IntervalMs: 1000, Interfaces: []livestats.Interface{{Name: "wan", RxBps: 8000, Points: []livestats.Point{{1, 8000, 0}}}}}
}

func TestDataplaneRatesEndpoint(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	if body := aud.expect(http.MethodGet, "/api/v1/system/dataplane/rates", nil, 503); errCode(t, body) != "dataplane.unavailable" {
		t.Fatalf("no source: %s", body)
	}
	live := &fakeLive{}
	env.srv.opts.LiveRates = live
	if body := aud.expect(http.MethodGet, "/api/v1/system/dataplane/rates", nil, 503); errCode(t, body) != "dataplane.unavailable" {
		t.Fatalf("vpp down: %s", body)
	}
	live.up = true
	aud.expect(http.MethodGet, "/api/v1/system/dataplane/rates?after=x", nil, 400)
	r := decode[livestats.Rates](t, aud.expect(http.MethodGet, "/api/v1/system/dataplane/rates?after=1234", nil, 200))
	if live.after != 1234 || len(r.Interfaces) != 1 || r.Interfaces[0].RxBps != 8000 {
		t.Fatalf("rates = %+v (after %d)", r, live.after)
	}
	env.anon().expect(http.MethodGet, "/api/v1/system/dataplane/rates", nil, 401)
}

type fakeClients struct{ max int }

func (f *fakeClients) LiveClients(_ context.Context, max int) ([]LiveClientRate, error) {
	f.max = max
	return []LiveClientRate{
		{Addr: netip.MustParseAddr("10.0.1.20"), UpBps: 100_000, DownBps: 16_000_000, Flows: 3},
		{Addr: netip.MustParseAddr("10.0.1.30"), DownBps: 1000, Flows: 1},
	}, nil
}

func TestLiveClientsEndpoint(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/live/clients", nil, 503); errCode(t, body) != "dataplane.unavailable" {
		t.Fatalf("no source: %s", body)
	}
	src := &fakeClients{}
	env.srv.opts.LiveClients = src
	leaseReads := 0
	env.srv.opts.DHCPLeases = func(context.Context) ([]identity.Lease, error) {
		leaseReads++
		return []identity.Lease{{IP: "10.0.1.20", MAC: "52:54:00:00:00:20", Hostname: "laptop"}}, nil
	}
	env.srv.opts.Logins = func() []radius.Login {
		return []radius.Login{{IP: netip.MustParseAddr("10.0.1.30"), User: "alice"}}
	}
	aud.expect(http.MethodGet, "/api/v1/analytics/live/clients?limit=0", nil, 400)
	r := decode[LiveClients](t, aud.expect(http.MethodGet, "/api/v1/analytics/live/clients?limit=20", nil, 200))
	if src.max != 20 || len(r.Clients) != 2 {
		t.Fatalf("clients = %+v (max %d)", r, src.max)
	}
	if c := r.Clients[0]; c.IP != "10.0.1.20" || c.Hostname != "laptop" || c.MAC != "52:54:00:00:00:20" || c.DownBps != 16_000_000 || c.Flows != 3 {
		t.Fatalf("first = %+v", c)
	}
	if c := r.Clients[1]; c.User != "alice" || c.Hostname != "" {
		t.Fatalf("second = %+v", c)
	}
	aud.expect(http.MethodGet, "/api/v1/analytics/live/clients", nil, 200)
	if leaseReads != 1 {
		t.Fatalf("leases read %d times; want cached", leaseReads)
	}
	env.anon().expect(http.MethodGet, "/api/v1/analytics/live/clients", nil, 401)
}
