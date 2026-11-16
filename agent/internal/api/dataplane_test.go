package api

import (
	"context"
	"errors"
	"net/http"
	"testing"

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
