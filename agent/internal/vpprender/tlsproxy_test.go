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
		// The decrypted copy's kernel devices come with the TAP (ADR-0182).
		if tun := tunnels(st); !slices.ContainsFunc(tun, func(x hostroute.Tunnel) bool { return x.Name == hostroute.TLSCopyIf && x.Kind == "vxlan" }) ||
			!slices.ContainsFunc(tun, func(x hostroute.Tunnel) bool { return x.Name == hostroute.TLSSinkIf && x.Kind == "dummy" }) {
			t.Fatalf("multi=%v: copy devices %+v", multi, tun)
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
		if _, ok := st.WAN.Links[TLSTable]; ok || st.TLS.Tap || st.Tables[TLSTable] != "" || len(tunnels(st)) != 0 {
			t.Fatalf("multi=%v: left after disabling: tap %v links %v tunnels %v", multi, st.TLS.Tap, st.WAN.Links, tunnels(st))
		}
		for k := range st.Routes {
			if k.Table == TLSTable {
				t.Fatalf("multi=%v: route left %+v", multi, k)
			}
		}
	}
}

// TestTLSUpstreamNATed: the proxy's IPv4 connections enter VPP from its TAP only when source
// NAT translates every interface the IPv4 default route leaves by (ADR-0181 addendum
// 2026-12-31); else they keep the host's path.
func TestTLSUpstreamNATed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cfg   func() *appconfig.Config
		multi bool
		want  bool
	}{
		{"masquerade", natConfig, false, true},
		{"multi-WAN with a DHCP link", wanConfig, true, true},
		{"no source NAT", func() *appconfig.Config { c := natConfig(); c.Policy.NATRules = nil; return c }, false, false},
	} {
		fake := NewFakeDataplane("eth1", "eth2", "eth3")
		cfg := tc.cfg()
		cfg.Security.TLSInspection = appconfig.TLSInspection{Enabled: true, NoticeAccepted: true, Sources: []string{"10.0.1.0/24"}}
		want, _ := wanApply(t, fake, cfg)
		if tc.multi {
			lease(fake)
			want, _ = wanApply(t, fake, cfg)
		}
		cur, _ := fake.Dump(t.Context())
		if got := tlsUpstreamNATed(want, cur); got != tc.want {
			t.Fatalf("%s: %v, want %v (NAT outputs %v)", tc.name, got, tc.want, want.NAT.Outputs)
		}
	}
	// Without the TAP, never.
	st := &State{}
	if tlsUpstreamNATed(st, st) {
		t.Fatal("without TLS inspection")
	}
}

// TestTLSSteerV2Zone: with gfw v2, the proxy's TAP is a zone of its own that reaches every zone
// and itself and that no zone reaches; it goes with the TAP.
func TestTLSSteerV2Zone(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2", "eth3")
	cfg := natConfig()
	cfg.Security.FirewallEngine = appconfig.FirewallEngineV2
	cfg.Security.TLSInspection = appconfig.TLSInspection{Enabled: true, NoticeAccepted: true, Sources: []string{"10.0.1.0/24"}}
	wanApply(t, fake, cfg)
	st, _ := fake.Dump(t.Context())
	z, ok := st.GfwV2.Zones[TLSHostIf]
	if !ok {
		t.Fatalf("the TAP has no zone: %v", st.GfwV2.Zones)
	}
	others := 0
	for n, o := range st.GfwV2.Zones {
		if n == TLSHostIf {
			continue
		}
		others++
		if p, ok := st.GfwV2.Pairs[GfwV2PairKey{z, o}]; !ok || !p.DefaultAllow || p.ACL != "" {
			t.Fatalf("TAP to %s: %+v", n, p)
		}
		if p := st.GfwV2.Pairs[GfwV2PairKey{o, z}]; p.DefaultAllow {
			t.Fatalf("%s reaches the TAP", n)
		}
	}
	if others == 0 || !st.GfwV2.Pairs[GfwV2PairKey{z, z}].DefaultAllow {
		t.Fatalf("zones %v pairs %v", st.GfwV2.Zones, st.GfwV2.Pairs)
	}
	cfg.Security.TLSInspection.Enabled = false
	wanApply(t, fake, cfg)
	st, _ = fake.Dump(t.Context())
	if _, ok := st.GfwV2.Zones[TLSHostIf]; ok || st.TLS.Tap {
		t.Fatalf("left after disabling: %v", st.GfwV2.Zones)
	}
	// The policy's zones are unchanged, so no zone took the TAP's index: no pair may name it.
	for k := range st.GfwV2.Pairs {
		if k.Src == z || k.Dst == z {
			t.Fatalf("pair left %+v", k)
		}
	}
}
