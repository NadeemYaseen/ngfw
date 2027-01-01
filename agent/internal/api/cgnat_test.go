package api

import (
	"context"
	"net/http"
	"net/netip"
	"testing"
)

type fakeCGNAT struct{ asked netip.Addr }

func (f *fakeCGNAT) CGNAT(context.Context) (CGNATStatus, error) {
	return CGNATStatus{Available: true, Mappings: []CGNATMapping{{Rule: "cgn", Subscribers: "100.64.0.0/24", Pool: "203.0.113.0/28", Installed: true}}}, nil
}

func (f *fakeCGNAT) CGNATSessions(_ context.Context, a netip.Addr) ([]CGNATSession, error) {
	f.asked = a
	return []CGNATSession{{InsidePort: 4001, OutsidePort: 45345, Remote: "198.51.100.2:9000", State: "udp-active"}}, nil
}

// TestCGNATEndpoint checks the lookups both ways against det44's own answers on the dev VPP
// (`det44 forward 100.64.0.10` = 203.0.113.0:41344-45375, `det44 reverse 203.0.113.0:5100` =
// 100.64.0.1).
func TestCGNATEndpoint(t *testing.T) {
	env := newEnv(t, true)
	auditor := env.login("aud", audPW)
	auditor.expect(http.MethodGet, "/api/v1/nat/cgnat", nil, 503)
	f := &fakeCGNAT{}
	env.srv.opts.CGNAT = f
	// Looking up a subscriber needs more than reading the mappings (ADR-0183).
	auditor.expect(http.MethodGet, "/api/v1/nat/cgnat", nil, 200)
	auditor.expect(http.MethodGet, "/api/v1/nat/cgnat?subscriber=100.64.0.10", nil, 403)
	aud := env.login("admin", adminPW)
	st := decode[CGNATStatus](t, aud.expect(http.MethodGet, "/api/v1/nat/cgnat?subscriber=100.64.0.10", nil, 200))
	if l := st.Lookup; l == nil || l.Address != "203.0.113.0" || l.FirstPort != 41344 || l.LastPort != 45375 || l.Rule != "cgn" || len(l.Sessions) != 1 || f.asked.String() != "100.64.0.10" {
		t.Fatalf("forward: %+v", st.Lookup)
	}
	st = decode[CGNATStatus](t, aud.expect(http.MethodGet, "/api/v1/nat/cgnat?address=203.0.113.0&port=5100", nil, 200))
	if l := st.Lookup; l == nil || l.Subscriber != "100.64.0.1" || l.FirstPort != 5056 || len(l.Sessions) != 0 {
		t.Fatalf("reverse: %+v", st.Lookup)
	}
	aud.expect(http.MethodGet, "/api/v1/nat/cgnat?address=203.0.113.0&port=80", nil, 404)
	aud.expect(http.MethodGet, "/api/v1/nat/cgnat?subscriber=10.0.0.1", nil, 404)
	aud.expect(http.MethodGet, "/api/v1/nat/cgnat?subscriber=nope", nil, 400)
	st = decode[CGNATStatus](t, aud.expect(http.MethodGet, "/api/v1/nat/cgnat?blocks=true", nil, 200))
	if len(st.Blocks) != 256 || st.Blocks[255].LastPort != 65535 {
		t.Fatalf("blocks: %d", len(st.Blocks))
	}
	env.anon().expect(http.MethodGet, "/api/v1/nat/cgnat", nil, 401)
}
