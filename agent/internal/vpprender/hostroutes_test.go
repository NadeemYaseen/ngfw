package vpprender

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/gencore/ngfw/agent/internal/hostroute"
)

func TestHostRoutes(t *testing.T) {
	st, probs := CompileWith(pppoeConfig(), fwPorts, CompileOptions{PPPoE: pppoeSession(7)})
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	st.DHCPRouters["eth1"] = netip.MustParseAddr("10.0.1.254")
	got := HostRoutes(st)
	want := hostroute.Sort([]hostroute.Route{
		{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("100.64.0.1"), Dev: "pppoe0", Metric: 1},
		{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("10.0.1.254"), Dev: "eth1", Metric: dhcpHostMetric},
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Dev: "pppoe0", Metric: 1},
		{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Gateway: netip.MustParseAddr("10.0.1.254"), Metric: 1},
	})
	if !slices.Equal(got, want) {
		t.Fatalf("host routes\n got %v\nwant %v", got, want)
	}

	// An interface without a host side has no kernel routes; other tables are not mirrored.
	i := st.Interfaces["pppoe0"]
	i.LCP = false
	st.Interfaces["pppoe0"] = i
	for k, r := range st.Routes {
		if k.Interface == "" && k.NextHop.IsValid() {
			delete(st.Routes, k)
			k.Table = 7
			r.RouteKey = k
			st.Routes[k] = r
		}
	}
	for _, r := range HostRoutes(st) {
		if r.Dev == "pppoe0" || r.Prefix.Bits() == 8 {
			t.Fatalf("mirrored %v", r)
		}
	}
}

// TestHostRoutesOrder: a route leaves the kernel before VPP (linux-cp copies kernel routes back
// into VPP), and arrives in the kernel after VPP has it.
func TestHostRoutesOrder(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	partner := netip.MustParsePrefix("198.51.100.0/24")
	inVPP := func() bool {
		st, err := fake.Dump(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for k := range st.Routes {
			if k.Prefix == partner {
				return true
			}
		}
		return false
	}
	type call struct{ kernel, vpp bool }
	var calls []call
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil },
		PPPoE: pppoeSession(7),
		HostRoutes: func(want []hostroute.Route, _ []hostroute.Rule) error {
			calls = append(calls, call{slices.ContainsFunc(want, func(r hostroute.Route) bool { return r.Prefix == partner }), inVPP()})
			return nil
		}})
	if err := r.Apply(ctx, pppoeConfig(), nil); err != nil {
		t.Fatal(err)
	}
	if last := calls[len(calls)-1]; !last.kernel || !last.vpp {
		t.Fatalf("after apply: %+v", calls)
	}
	for _, c := range calls {
		if c.kernel && !c.vpp {
			t.Fatalf("kernel route before VPP's: %+v", calls)
		}
	}

	calls = nil
	c := pppoeConfig()
	c.Network.StaticRoutes = c.Network.StaticRoutes[1:]
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	if len(calls) < 2 || calls[0].kernel || !calls[0].vpp || calls[len(calls)-1].kernel || calls[len(calls)-1].vpp {
		t.Fatalf("removal: want the kernel route gone while VPP still has it, then both gone: %+v", calls)
	}
}
