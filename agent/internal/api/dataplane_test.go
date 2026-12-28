package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/identity"
	"github.com/gencore/ngfw/agent/internal/livestats"
	"github.com/gencore/ngfw/agent/internal/radius"
	"github.com/gencore/ngfw/agent/internal/vppconn"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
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
		{Addr: netip.MustParseAddr("10.0.1.20"), UpBps: 100_000, DownBps: 16_000_000, Flows: 3, Queue: "everyone"},
		// IPv6 clients by their MAC (ADR-0170 §4): the laptop's (its MAC from its lease), a
		// phone's whose IPv4 row comes later, and an IPv6-only device.
		{Addr: netip.MustParseAddr("2001:db8::50"), MAC: "52:54:00:00:00:50", DownBps: 5_000_000, Flows: 1, Queue: "phones"},
		{Addr: netip.MustParseAddr("2001:db8::a20"), MAC: "52:54:00:00:00:20", DownBps: 4_000_000, Flows: 2, Queue: "phones"},
		{Addr: netip.MustParseAddr("2001:db8::40"), MAC: "52:54:00:00:00:40", DownBps: 2_000_000, Flows: 1},
		{Addr: netip.MustParseAddr("10.0.1.30"), DownBps: 1000, Flows: 1},
		{Addr: netip.MustParseAddr("10.0.1.50"), MAC: "52:54:00:00:00:50", DownBps: 1000, Flows: 1},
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
	if src.max != 20 || len(r.Clients) != 4 {
		t.Fatalf("clients = %+v (max %d)", r, src.max)
	}
	if c := r.Clients[0]; c.IP != "10.0.1.20" || c.Hostname != "laptop" || c.MAC != "52:54:00:00:00:20" || c.DownBps != 20_000_000 || c.Flows != 5 ||
		c.Queue != "everyone" || !slices.Equal(c.IPv6, []string{"2001:db8::a20"}) {
		t.Fatalf("first = %+v", c)
	}
	if c := r.Clients[1]; c.IP != "10.0.1.50" || !slices.Equal(c.IPv6, []string{"2001:db8::50"}) || c.DownBps != 5_001_000 || c.Flows != 2 || c.Queue != "phones" {
		t.Fatalf("phone = %+v", c)
	}
	if c := r.Clients[2]; c.IP != "2001:db8::40" || c.MAC != "52:54:00:00:00:40" || len(c.IPv6) != 0 {
		t.Fatalf("IPv6-only device = %+v", c)
	}
	if c := r.Clients[3]; c.User != "alice" || c.Hostname != "" {
		t.Fatalf("last = %+v", c)
	}
	if v6 := decode[LiveClients](t, aud.expect(http.MethodGet, "/api/v1/analytics/live/clients?ip=2001:db8::a20", nil, 200)); len(v6.Clients) != 1 || v6.Clients[0].IP != "10.0.1.20" {
		t.Fatalf("by an IPv6 address: %+v", v6)
	}
	one := decode[LiveClients](t, aud.expect(http.MethodGet, "/api/v1/analytics/live/clients?ip=10.0.1.30", nil, 200))
	if len(one.Clients) != 1 || one.Clients[0].IP != "10.0.1.30" || src.max != 1000 {
		t.Fatalf("one client: %+v (max %d)", one, src.max)
	}
	if leaseReads != 1 {
		t.Fatalf("leases read %d times; want cached", leaseReads)
	}
	env.anon().expect(http.MethodGet, "/api/v1/analytics/live/clients", nil, 401)
}

type fakeFirewall struct {
	FirewallSource // unused methods panic
	conns          []Connection
	closed         []ConnectionKey
	v2             []GfwV2Connection
	max            int
}

func (f *fakeFirewall) Connections(context.Context) ([]Connection, error) { return f.conns, nil }
func (f *fakeFirewall) GfwV2(context.Context) (GfwV2Status, error) {
	return GfwV2Status{Available: true, Mode: "shadow", Judged: 3}, nil
}
func (f *fakeFirewall) GfwV2Sessions(_ context.Context, max int) ([]GfwV2Connection, error) {
	f.max = max
	return f.v2, nil
}
func (f *fakeFirewall) CloseConnection(_ context.Context, k ConnectionKey) error {
	if k.Remote == "198.51.100.9:443" {
		return errors.New("no such session") // ended on its own meanwhile
	}
	f.closed = append(f.closed, k)
	return nil
}

func TestCloseClientConnections(t *testing.T) {
	env := newEnv(t, true)
	fw := &fakeFirewall{conns: []Connection{
		{ConnectionKey: ConnectionKey{Proto: 6, Inside: "10.0.1.20:50000", Remote: "142.250.1.1:443"}},
		{ConnectionKey: ConnectionKey{Proto: 17, Inside: "10.0.1.20:50001", Remote: "1.1.1.1:53"}},
		{ConnectionKey: ConnectionKey{Proto: 6, Inside: "10.0.1.20:50002", Remote: "198.51.100.9:443"}},
		{ConnectionKey: ConnectionKey{Proto: 6, Inside: "10.0.1.200:50000", Remote: "142.250.1.1:443"}},
		{ConnectionKey: ConnectionKey{Proto: 6, Inside: "10.0.1.20:22", Remote: "0.0.0.0:0"}, Static: true},
		{ConnectionKey: ConnectionKey{Proto: 1, Inside: "10.0.1.20", Remote: "10.0.2.2", Session: SessionHandle(7, 0xabc)}, Source: "firewall"},
	}}
	env.srv.opts.Firewall = fw
	adm := env.login("admin", adminPW)
	adm.expect(http.MethodPost, "/api/v1/firewall/connections/close-client", map[string]any{"ip": "nope"}, 422)
	r := decode[CloseClientResult](t, adm.expect(http.MethodPost, "/api/v1/firewall/connections/close-client", map[string]any{"ip": "10.0.1.20"}, 200))
	if r.Closed != 3 || r.Failed != 1 || len(fw.closed) != 3 || fw.closed[1].Remote != "1.1.1.1:53" || fw.closed[2].Session != "7:abc" {
		t.Fatalf("result %+v, closed %+v", r, fw.closed)
	}
	env.login("aud", audPW).expect(http.MethodPost, "/api/v1/firewall/connections/close-client", map[string]any{"ip": "10.0.1.20"}, 403)

	// One connection the session firewall v2 lists (FW-05): closed by its handle, IPv6 too.
	fw.closed = nil
	adm.expect(http.MethodPost, "/api/v1/firewall/connections/close", map[string]any{"proto": 6, "inside": "[2001:db8::2]:40000", "remote": "[2001:db8:1::5]:443", "session": "x"}, 422)
	adm.expect(http.MethodPost, "/api/v1/firewall/connections/close", map[string]any{"proto": 6, "inside": "[2001:db8::2]:40000", "remote": "[2001:db8:1::5]:443", "session": "12:ff"}, 204)
	if len(fw.closed) != 1 || fw.closed[0].Session != "12:ff" {
		t.Fatalf("closed %+v", fw.closed)
	}
	if i, id, ok := ParseSessionHandle(SessionHandle(4294967295, 1<<63)); !ok || i != 4294967295 || id != 1<<63 {
		t.Fatalf("handle round trip: %d %x %v", i, id, ok)
	}
}

func TestNetZones(t *testing.T) {
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.0.1/16"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"203.0.113.2/29"}}},
		{Name: "eth3", IPConfig: appconfig.IPConfig{Addresses: []string{"192.168.9.1/24"}}}, // in no zone
	}
	cfg.Network.VLANs = []appconfig.VLAN{{Name: "eth1.20", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.20.1/24"}}}}
	cfg.VPN.WireGuard = []appconfig.WireGuardInterface{{Name: "wg0", Addresses: []string{"10.99.0.1/24"}}}
	cfg.Policy = &policy.Policy{Zones: []policy.Zone{
		{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "guest", Interfaces: []string{"eth1.20"}},
		{Name: "wan", Interfaces: []string{"eth2"}}, {Name: "vpn", Interfaces: []string{"wg0"}},
	}}
	zs := netZones(cfg)
	zoneOf := func(a string) string {
		for _, z := range zs {
			if z.prefix.Contains(netip.MustParseAddr(a)) {
				return z.zone
			}
		}
		return ""
	}
	for addr, want := range map[string]string{"10.0.5.5": "lan", "10.0.20.7": "guest", "10.99.0.2": "vpn", "203.0.113.3": "wan", "192.168.9.5": "", "8.8.8.8": ""} {
		if got := zoneOf(addr); got != want {
			t.Errorf("%s: zone %q, want %q", addr, got, want)
		}
	}
}

type fakeBlocks struct {
	addr  netip.Addr
	user  string
	until time.Time
	by    string
}

func (f *fakeBlocks) Blocks() BlocksInfo                            { return BlocksInfo{} }
func (f *fakeBlocks) Unblock(context.Context, netip.Addr) error     { return ErrNotBlocked }
func (f *fakeBlocks) UnblockUser(_ context.Context, u string) error { f.user = ""; return nil }
func (f *fakeBlocks) Block(_ context.Context, a netip.Addr, until time.Time, _, by string) error {
	if a == netip.MustParseAddr("198.51.100.2") {
		return ErrOwnAddress
	}
	f.addr, f.until, f.by = a, until, by
	return nil
}
func (f *fakeBlocks) BlockUser(_ context.Context, u string, until time.Time, _, by string) error {
	f.user, f.until, f.by = u, until, by
	return nil
}

func TestManualBlockEndpoints(t *testing.T) {
	env := newEnv(t, true)
	fb := &fakeBlocks{}
	env.srv.opts.Blocks = fb
	adm := env.login("admin", adminPW)
	const path = "/api/v1/security/blocks/block"
	adm.expect(http.MethodPost, path, map[string]any{}, 422)
	adm.expect(http.MethodPost, path, map[string]any{"addr": "10.0.1.20", "user": "bob"}, 422)
	adm.expect(http.MethodPost, path, map[string]any{"addr": "10.0.1.20", "minutes": -1}, 422)
	if body := adm.expect(http.MethodPost, path, map[string]any{"addr": "198.51.100.2"}, 422); errCode(t, body) != "block.own_address" {
		t.Fatalf("own address: %s", body)
	}
	adm.expect(http.MethodPost, path, map[string]any{"addr": "10.0.1.20", "reason": "abuse"}, 204)
	if fb.addr.String() != "10.0.1.20" || !fb.until.IsZero() || fb.by != "admin" {
		t.Fatalf("addr block: %+v", fb)
	}
	adm.expect(http.MethodPost, path, map[string]any{"user": "bob", "minutes": 60}, 204)
	if fb.user != "bob" || time.Until(fb.until) < 59*time.Minute {
		t.Fatalf("user block: %+v", fb)
	}
	adm.expect(http.MethodPost, "/api/v1/security/blocks/unblock", map[string]any{"user": "bob"}, 204)
	if fb.user != "" {
		t.Fatal("user not unblocked")
	}
	env.login("aud", audPW).expect(http.MethodPost, path, map[string]any{"addr": "10.0.1.20"}, 403)
}

func TestGfwV2Endpoints(t *testing.T) {
	env := newEnv(t, true)
	fw := &fakeFirewall{v2: []GfwV2Connection{{Src: "10.0.1.2:40000", Dst: "10.0.2.2:5001", Proto: 6, SrcZone: "lan", DstZone: "wan", Verdict: "deny", Origin: "r1"},
		{Src: "10.0.1.2:40001", Dst: "10.0.2.2:5000", Proto: 6, SrcZone: "lan", DstZone: "wan", Verdict: "allow", Origin: "r2"}}}
	env.srv.opts.Firewall = fw
	aud := env.login("aud", audPW)
	st := decode[GfwV2Status](t, aud.expect(http.MethodGet, "/api/v1/firewall/v2", nil, 200))
	if !st.Available || st.Mode != "shadow" || st.Denied == nil {
		t.Fatalf("status %+v", st)
	}
	aud.expect(http.MethodGet, "/api/v1/firewall/v2/sessions?limit=0", nil, 400)
	r := decode[GfwV2Sessions](t, aud.expect(http.MethodGet, "/api/v1/firewall/v2/sessions?limit=1", nil, 200))
	if len(r.Sessions) != 1 || !r.Truncated || fw.max != 2 || r.Sessions[0].Origin != "r1" {
		t.Fatalf("sessions %+v (asked %d)", r, fw.max)
	}
	r = decode[GfwV2Sessions](t, aud.expect(http.MethodGet, "/api/v1/firewall/v2/sessions", nil, 200))
	if len(r.Sessions) != 2 || r.Truncated || fw.max != 1001 {
		t.Fatalf("sessions %+v (asked %d)", r, fw.max)
	}
	env.anon().expect(http.MethodGet, "/api/v1/firewall/v2", nil, 401)
}
