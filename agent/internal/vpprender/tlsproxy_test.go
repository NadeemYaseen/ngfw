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
// multi-WAN, for IPv4 and IPv6 sources (addendum 2026-12-31); turning it off removes them all.
func TestTLSSteer(t *testing.T) {
	for _, multi := range []bool{false, true} {
		fake := NewFakeDataplane("eth1", "eth2", "eth3")
		cfg := natConfig()
		if multi {
			cfg = wanConfig()
		}
		cfg.Security.TLSInspection = appconfig.TLSInspection{Enabled: true, NoticeAccepted: true,
			Sources: []string{"10.0.1.0/24", "2001:db8:1::/64"}, ExcludeClients: []string{"10.0.1.9", "2001:db8:1::9"}, FailClosed: true}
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
		def6 := RouteKey{Table: TLSTable, Prefix: netip.MustParsePrefix("::/0"), NextHop: TLSHostAddr6.Addr(), ViaMain: true}
		if _, ok := st.Routes[def6]; !ok || !st.WAN.Links[TLSTable].Up6 {
			t.Fatalf("multi=%v: no IPv6 default route via the proxy, or the link carries no IPv6", multi)
		}
		// The proxy's own addresses and the excluded clients pin nothing; the clients' TCP 443
		// goes to the proxy, with no fallback (fail-closed); their UDP 443 (QUIC) is dropped (a
		// table that never exists, no fallback); the operator's routes follow. IPv4 and IPv6.
		acl := st.ACLs[st.WAN.RouteACL]
		type key struct {
			src   string
			proto uint8
		}
		want := map[key]WANRoute{}
		for _, src := range []string{"169.254.45.0/30", "fd67:6374:6c73::/126", "10.0.1.9/32", "2001:db8:1::9/128"} {
			want[key{src, protoTCP}], want[key{src, protoUDP}] = WANRoute{Table: NoTable}, WANRoute{Table: NoTable}
		}
		for _, src := range []string{"10.0.1.0/24", "2001:db8:1::/64"} {
			want[key{src, protoTCP}] = WANRoute{Table: TLSTable, NoFallback: true}
			want[key{src, protoUDP}] = WANRoute{Table: TLSDropTable, NoFallback: true}
		}
		if len(acl) < len(want) || len(st.WAN.Routes) != len(acl) {
			t.Fatalf("multi=%v: route ACL %v routes %v", multi, acl, st.WAN.Routes)
		}
		for i := range len(want) {
			k := key{acl[i].Src.String(), acl[i].Proto}
			if r, ok := want[k]; !ok || acl[i].DstPort != (PortRange{443, 443}) || acl[i].Dst.Bits() != 0 ||
				acl[i].Dst.Addr().Is4() != acl[i].Src.Addr().Is4() || st.WAN.Routes[i] != r {
				t.Fatalf("multi=%v: entry %d: %+v %+v", multi, i, acl[i], st.WAN.Routes[i])
			}
			delete(want, k)
		}
		// The entries that pin nothing come before the ones that pin.
		for i := range 8 {
			if st.WAN.Routes[i].Table != NoTable {
				t.Fatalf("multi=%v: entry %d pins before the exclusions: %+v", multi, i, acl[i])
			}
		}
		if multi && !slices.ContainsFunc(st.WAN.Routes[12:], func(r WANRoute) bool { return r.Table != NoTable && r.Table != TLSTable }) {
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
		if !slices.Contains(hrules, hostroute.Rule{Src: TLSHostAddr6.Addr(), Table: TLSReplyTable}) ||
			!slices.ContainsFunc(hr, func(r hostroute.Route) bool {
				return r.Table == TLSReplyTable && r.Dev == TLSHostIf && r.Gateway == TLSVPPAddr6.Addr() && r.Prefix.Bits() == 0
			}) {
			t.Fatalf("multi=%v: IPv6 reply route %v rules %v", multi, hr, hrules)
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
