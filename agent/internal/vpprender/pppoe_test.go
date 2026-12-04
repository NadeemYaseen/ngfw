package vpprender

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// pppoeConfig dials the WAN over PPPoE on eth2 (ADR-0051): the wan zone is the PPPoE interface,
// with masquerade, and a route to a partner network leaves through the session.
func pppoeConfig() *appconfig.Config {
	c := fwConfig()
	c.Network.Interfaces[1].Addresses = nil
	c.Network.PPPoE = []appconfig.PPPoE{{Name: "pppoe0", Source: "eth2", Username: "u", Password: "secret://p"}}
	c.Network.StaticRoutes = []appconfig.StaticRoute{{Prefix: "198.51.100.0/24", Interface: "pppoe0"}, {Prefix: "10.0.0.0/8", NextHop: "10.0.1.254"}}
	c.Policy.Zones[2].Interfaces = []string{"pppoe0"}
	c.Policy.NATRules = []policy.NATRule{{ID: "n1", Name: "masquerade", Enabled: true, Type: policy.NATSource,
		Match: policy.NATMatch{ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "pppoe0"}}}
	return c
}

func pppoeSession(id uint16) func(string) (PPPoESession, bool) {
	return func(name string) (PPPoESession, bool) {
		if name != "pppoe0" || id == 0 {
			return PPPoESession{}, false
		}
		return PPPoESession{ID: id, PeerMAC: "6A:BA:11:39:C4:EA", Local: netip.MustParseAddr("100.64.7.9"), Peer: netip.MustParseAddr("100.64.0.1")}, true
	}
}

func TestPPPoECompile(t *testing.T) {
	// Before the session: the control plane on eth2, nothing that names pppoe0 is refused.
	st, probs := CompileWith(pppoeConfig(), fwPorts, CompileOptions{PPPoE: pppoeSession(0)})
	if probs.HasErrors() {
		t.Fatalf("without a session: %v", probs)
	}
	if st.PPPoE == nil || st.PPPoE.Source != "eth2" || !st.Down["pppoe0"] {
		t.Fatalf("control plane %+v down %v", st.PPPoE, st.Down)
	}
	if _, ok := st.Interfaces["pppoe0"]; ok || len(st.NAT.Outputs) != 0 {
		t.Fatalf("no session, yet pppoe0 %v or NAT outputs %v", st.Interfaces["pppoe0"], st.NAT.Outputs)
	}
	for k := range st.Routes {
		if k.Interface == "pppoe0" || k.Prefix.Bits() == 0 {
			t.Fatalf("route %v without a session", k)
		}
	}

	// With the session: the interface, its address, default route, MSS, zone, ACLs and NAT.
	st, probs = CompileWith(pppoeConfig(), fwPorts, CompileOptions{PPPoE: pppoeSession(7)})
	if probs.HasErrors() {
		t.Fatalf("with a session: %v", probs)
	}
	i := st.Interfaces["pppoe0"]
	if i.Kind != KindPPPoE || i.Parent != "eth2" || i.PPPoEID != 7 || i.PeerMAC != "6a:ba:11:39:c4:ea" || i.MTU != 1492 || i.MSS != 1452 ||
		!i.LCP || len(i.Addresses) != 1 || i.Addresses[0] != netip.MustParsePrefix("100.64.7.9/32") || i.InACL == "" || st.Down["pppoe0"] {
		t.Fatalf("pppoe0: %+v", i)
	}
	def := RouteKey{Prefix: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("100.64.0.1"), Interface: "pppoe0"}
	if _, ok := st.Routes[def]; !ok {
		t.Fatalf("no default route through the session: %v", st.Routes)
	}
	if _, ok := st.Routes[RouteKey{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Interface: "pppoe0"}]; !ok {
		t.Fatalf("static route out of the session missing: %v", st.Routes)
	}
	if st.Zones["pppoe0"] != "wan" || !st.NAT.Outputs["pppoe0"] || !st.NAT.IfAddrs["pppoe0"] || st.NAT.Outputs["eth2"] {
		t.Fatalf("zone %q NAT outputs %v interface addresses %v", st.Zones["pppoe0"], st.NAT.Outputs, st.NAT.IfAddrs)
	}
	if st.depth("pppoe0") <= st.depth("eth2") {
		t.Fatal("the session must be ordered after its source")
	}
	// The source carries the session only: no zone, so no ACLs of its own beyond the unzoned set.
	if st.Zones["eth2"] != "" {
		t.Fatalf("source is zoned: %q", st.Zones["eth2"])
	}

	// no_default_route leaves the default route to the operator.
	c := pppoeConfig()
	c.Network.PPPoE[0].NoDefaultRoute = true
	st, _ = CompileWith(c, fwPorts, CompileOptions{PPPoE: pppoeSession(7)})
	if _, ok := st.Routes[def]; ok {
		t.Fatal("default route despite no_default_route")
	}

	// A disabled PPPoE interface has no control plane; references to it stay valid.
	c = pppoeConfig()
	c.Network.PPPoE[0].Disabled = true
	st, probs = CompileWith(c, fwPorts, CompileOptions{PPPoE: pppoeSession(7)})
	if probs.HasErrors() || st.PPPoE != nil || st.Interfaces["pppoe0"].Kind != "" {
		t.Fatalf("disabled: %v %+v", probs, st.PPPoE)
	}

	// Port forwards need a static public address; a PPPoE address is assigned by the ISP. The
	// answer must not depend on whether the session is up.
	for _, id := range []uint16{0, 7} {
		c = pppoeConfig()
		c.Policy.AddressObjects = append(c.Policy.AddressObjects, policy.AddressObject{Name: "pub", Type: policy.AddressPrefix, Values: []string{"100.64.7.9/32"}})
		c.Policy.NATRules = append(c.Policy.NATRules, policy.NATRule{ID: "n2", Name: "fwd", Enabled: true, Type: policy.NATDest,
			Match: policy.NATMatch{FromZone: "wan", Dst: "pub", Service: "https"}, Translate: policy.NATTranslate{Address: "10.20.0.10"}})
		if _, probs := CompileWith(c, fwPorts, CompileOptions{PPPoE: pppoeSession(id)}); !strings.Contains(probs.Error(), "PPPoE interface; port forwards need a static address") {
			t.Fatalf("session %d: port forward on PPPoE: %v", id, probs)
		}
	}
}

// TestPPPoELifecycle: the control plane comes with the configuration, the session interface with
// pppd's session; a new session (redial) replaces the interface, a lost one removes it, and the
// control plane goes before its uplink does.
func TestPPPoELifecycle(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2")
	var id uint16
	step := func(c *appconfig.Config) string {
		t.Helper()
		want, probs := CompileWith(c, fwPorts, CompileOptions{PPPoE: pppoeSession(id)})
		if probs.HasErrors() {
			t.Fatalf("compile: %v", probs)
		}
		return plan(applyState(t, fake, want))
	}
	ops := step(pppoeConfig())
	if !strings.Contains(ops, "add-pppoe-control uplink eth2") || strings.Contains(ops, "pppoe0") {
		t.Fatalf("dialling:\n%s", ops)
	}
	if strings.Index(ops, "add-interface eth2") > strings.Index(ops, "add-pppoe-control") {
		t.Fatalf("control plane before its uplink:\n%s", ops)
	}

	id = 7
	ops = step(pppoeConfig())
	for _, want := range []string{"add-interface pppoe0", "add-lcp pppoe0", "add-address pppoe0 100.64.7.9/32", "add-route table 0 0.0.0.0/0 via 100.64.0.1 dev pppoe0", "set-mss-clamp pppoe0"} {
		if !strings.Contains(ops, want) {
			t.Fatalf("session up: no %q in\n%s", want, ops)
		}
	}
	if strings.Contains(ops, "pppoe-control") {
		t.Fatalf("session up touched the control plane:\n%s", ops)
	}

	id = 8 // pppd redialled: a new session ID
	ops = step(pppoeConfig())
	if !strings.Contains(ops, "del-interface pppoe0") || !strings.Contains(ops, "add-interface pppoe0") {
		t.Fatalf("redial:\n%s", ops)
	}

	id = 0 // the session ended
	ops = step(pppoeConfig())
	if !strings.Contains(ops, "del-interface pppoe0") || strings.Contains(ops, "add-interface") || strings.Contains(ops, "pppoe-control") {
		t.Fatalf("session down:\n%s", ops)
	}

	// A new MAC on the source re-creates the control tap (it carries the source's address).
	id = 7
	step(pppoeConfig())
	c := pppoeConfig()
	c.Network.Interfaces[1].MAC = "02:00:00:00:00:02"
	ops = step(c)
	if !strings.Contains(ops, "del-pppoe-control") || !strings.Contains(ops, "add-pppoe-control") {
		t.Fatalf("new source MAC:\n%s", ops)
	}

	// Back to a static WAN: the session and the control plane go, the control plane before eth2
	// changes.
	ops = step(fwConfig())
	if !strings.Contains(ops, "del-interface pppoe0") || !strings.Contains(ops, "del-pppoe-control") || strings.Contains(ops, "add-pppoe-control") {
		t.Fatalf("static WAN:\n%s", ops)
	}
}
