package vpprender

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestTLSSteer: TLS inspection (ADR-0181 §3) adds the proxy's TAP, its table with the default
// route through it, gdpi's tier-0 link and the policy routes' first entries, with or without
// multi-WAN; turning it off removes them all.
func TestTLSSteer(t *testing.T) {
	for _, multi := range []bool{false, true} {
		fake := NewFakeDataplane("eth1", "eth2", "eth3")
		cfg := natConfig()
		if multi {
			cfg = wanConfig()
		}
		cfg.Security.TLSInspection = appconfig.TLSInspection{Enabled: true, NoticeAccepted: true,
			Sources: []string{"10.0.1.0/24"}, ExcludeClients: []string{"10.0.1.9"}, FailClosed: true}
		wanApply(t, fake, cfg)
		if multi {
			lease(fake)
			wanApply(t, fake, cfg)
		}
		st, _ := fake.Dump(t.Context())
		if !st.TLS.Tap {
			t.Fatalf("multi=%v: no TAP", multi)
		}
		if l, ok := st.WAN.Links[TLSTable]; !ok || l.Tier != 0 || l.Interface != "" || !l.Up {
			t.Fatalf("multi=%v: proxy link %+v (%v)", multi, l, st.WAN.Links)
		}
		def := RouteKey{Table: TLSTable, Prefix: netip.MustParsePrefix("0.0.0.0/0"), NextHop: TLSHostAddr.Addr(), ViaMain: true}
		if _, ok := st.Routes[def]; !ok {
			t.Fatalf("multi=%v: no default route via the proxy", multi)
		}
		// The proxy's own address and the excluded client pin nothing; the clients' TCP 443
		// goes to the proxy, with no fallback (fail-closed); the operator's routes follow.
		acl := st.ACLs[st.WAN.RouteACL]
		// TCP and UDP (QUIC) 443 for the two sources that pin nothing, the clients' TCP 443 to
		// the proxy, their UDP 443 dropped (a table that never exists, no fallback).
		if len(acl) < 6 || len(st.WAN.Routes) != len(acl) {
			t.Fatalf("multi=%v: route ACL %v routes %v", multi, acl, st.WAN.Routes)
		}
		// (The entries that pin nothing come first, in address order.)
		want := map[string]WANRoute{"169.254.45.0/30": {Table: NoTable}, "10.0.1.9/32": {Table: NoTable}, "10.0.1.0/24": {Table: TLSTable, NoFallback: true}}
		for i := range 4 {
			if r, ok := want[acl[i].Src.String()]; !ok || r.Table != NoTable || acl[i].DstPort != (PortRange{443, 443}) || st.WAN.Routes[i] != r {
				t.Fatalf("multi=%v: entry %d: %+v %+v", multi, i, acl[i], st.WAN.Routes[i])
			}
		}
		if a, r := acl[4], st.WAN.Routes[4]; a.Src.String() != "10.0.1.0/24" || a.Proto != protoTCP || r != (WANRoute{Table: TLSTable, NoFallback: true}) {
			t.Fatalf("multi=%v: to the proxy: %+v %+v", multi, a, r)
		}
		if a, r := acl[5], st.WAN.Routes[5]; a.Src.String() != "10.0.1.0/24" || a.Proto != protoUDP || r != (WANRoute{Table: TLSDropTable, NoFallback: true}) {
			t.Fatalf("multi=%v: QUIC: %+v %+v", multi, a, r)
		}
		if multi && !slices.ContainsFunc(st.WAN.Routes[6:], func(r WANRoute) bool { return r.Table != NoTable && r.Table != TLSTable }) {
			t.Fatalf("the operator's policy routes are gone: %v", st.WAN.Routes)
		}
		// The kernel side: the proxy's replies (from its address) go back through the TAP.
		hr, hrules := wanHostRoutes(st)
		if !slices.Contains(hrules, hostroute.Rule{Src: TLSHostAddr.Addr(), Table: TLSReplyTable}) ||
			!slices.ContainsFunc(hr, func(r hostroute.Route) bool {
				return r.Table == TLSReplyTable && r.Dev == TLSHostIf && r.Gateway == TLSVPPAddr.Addr() && r.Prefix.Bits() == 0
			}) {
			t.Fatalf("multi=%v: reply route %v rules %v", multi, hr, hrules)
		}
		// The proxy is not an Internet link: not monitored, not listed.
		for _, w := range wanInfos(st, true) {
			if w.Table == TLSTable {
				t.Fatalf("listed as a WAN link: %+v", w)
			}
		}

		cfg.Security.TLSInspection.Enabled = false
		wanApply(t, fake, cfg)
		st, _ = fake.Dump(t.Context())
		if _, ok := st.WAN.Links[TLSTable]; ok || st.TLS.Tap || st.Tables[TLSTable] != "" {
			t.Fatalf("multi=%v: left after disabling: tap %v links %v", multi, st.TLS.Tap, st.WAN.Links)
		}
		for k := range st.Routes {
			if k.Table == TLSTable {
				t.Fatalf("multi=%v: route left %+v", multi, k)
			}
		}
	}
}
