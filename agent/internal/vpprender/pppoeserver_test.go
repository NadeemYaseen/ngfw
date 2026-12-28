package vpprender

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// serverConfig serves PPPoE on eth1 and its VLAN (ADR-0092); the sessions are zone "subs",
// allowed to the WAN.
func serverConfig() *appconfig.Config {
	c := fwConfig()
	c.Network.PPPoEServer = &appconfig.PPPoEServer{Name: "subs", Interfaces: []string{"eth1.20", "eth1"}, Address: "100.64.255.1",
		DirectoryGroups: []string{"*"}, DefaultProfile: "home", Profiles: []appconfig.PPPoEProfile{{Name: "home", Pool: "100.64.0.0/20"}, {Name: "biz", Pool: "100.65.0.0/24"}}}
	c.Policy.Zones = append(c.Policy.Zones, policy.Zone{Name: "subs", Interfaces: []string{"subs"}})
	c.Policy.Rules = append(c.Policy.Rules, policy.Rule{ID: "9", Name: "subs out", Enabled: true, From: []string{"subs"}, To: []string{"wan"}, Action: policy.ActionAllow})
	return c
}

func serverSessions(ss ...PPPoEServerSession) func() []PPPoEServerSession {
	return func() []PPPoEServerSession { return ss }
}

func TestPPPoEServerCompile(t *testing.T) {
	st, probs := CompileWith(serverConfig(), fwPorts, CompileOptions{PPPoEServer: serverSessions(
		PPPoEServerSession{ID: 3, MAC: "02:00:00:00:00:AA", Address: netip.MustParseAddr("100.64.0.9")})})
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	a := st.Interfaces["subs"]
	if a.Kind != KindLoopback || !a.LCP || a.MTU != 1492 || len(a.Addresses) != 1 || a.Addresses[0] != netip.MustParsePrefix("100.64.255.1/32") || a.InACL == "" {
		t.Fatalf("anchor %+v", a)
	}
	for _, p := range []string{"100.64.0.0/20", "100.65.0.0/24"} {
		if _, ok := st.Routes[RouteKey{Prefix: netip.MustParsePrefix(p), Interface: "subs"}]; !ok {
			t.Fatalf("pool %s not routed to the anchor: %v", p, st.Routes)
		}
	}
	if st.PPPoEServer == nil || strings.Join(st.PPPoEServer.Interfaces, ",") != "eth1,eth1.20" {
		t.Fatalf("control plane %+v", st.PPPoEServer)
	}
	s := st.Interfaces["subs:3"]
	if s.Kind != KindPPPoE || s.Parent != "" || s.PPPoEID != 3 || s.PeerMAC != "02:00:00:00:00:aa" || s.Peer != netip.MustParseAddr("100.64.0.9") ||
		s.Unnumbered != "subs" || s.Punt != "subs" || s.LCP || s.MSS != 1452 || len(s.Addresses) != 0 {
		t.Fatalf("session %+v", s)
	}
	// One ACL pair for the server: the session is bound to the anchor's.
	if s.InACL != a.InACL || s.OutACL != a.OutACL {
		t.Fatalf("session ACLs %q/%q, anchor %q/%q", s.InACL, s.OutACL, a.InACL, a.OutACL)
	}
	if _, own := st.ACLs[inTag("subs:3")]; own {
		t.Fatal("the session has an ACL of its own")
	}
	if st.Zones["subs:3"] != "subs" || st.DPI["subs:3"] != st.DPI["subs"] {
		t.Fatalf("session zone %q DPI %v", st.Zones["subs:3"], st.DPI["subs:3"])
	}
	compileFlows(st, FlowOptions{Enabled: true})
	if !st.Flows.Observe["subs:3"] {
		t.Fatal("flowprobe does not observe the session")
	}

	// The WAN rule's zone sets see the pools as zone subs (ADR-0027 §2), so the WAN's input
	// ACL decides traffic towards subscribers.
	c := serverConfig()
	c.Network.PPPoEServer.Disabled = true
	st, probs = CompileWith(c, fwPorts, CompileOptions{PPPoEServer: serverSessions(PPPoEServerSession{ID: 3, MAC: "02:00:00:00:00:aa", Address: netip.MustParseAddr("100.64.0.9")})})
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if _, ok := st.Interfaces["subs"]; ok || st.PPPoEServer != nil || len(st.Interfaces) != 3 {
		t.Fatalf("a disabled server left %v / %+v", st.Interfaces, st.PPPoEServer)
	}
}

// TestPPPoEServerLifecycle: the anchor and control plane come with the configuration; sessions
// come and go without touching them; the punt follows the anchor's pair; the server goes whole.
func TestPPPoEServerLifecycle(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2")
	var sessions []PPPoEServerSession
	step := func(c *appconfig.Config) string {
		t.Helper()
		want, probs := CompileWith(c, fwPorts, CompileOptions{PPPoEServer: func() []PPPoEServerSession { return sessions }})
		if probs.HasErrors() {
			t.Fatalf("compile: %v", probs)
		}
		return plan(applyState(t, fake, want))
	}
	ops := step(serverConfig())
	for _, want := range []string{"add-interface subs", "add-lcp subs", "add-address subs 100.64.255.1/32", "add-pppoe-server-control on eth1,eth1.20",
		"add-route table 0 100.64.0.0/20 via - dev subs"} {
		if !strings.Contains(ops, want) {
			t.Fatalf("server: no %q in\n%s", want, ops)
		}
	}
	if strings.Index(ops, "add-interface eth1.20") > strings.Index(ops, "add-pppoe-server-control") {
		t.Fatalf("control plane before its interfaces:\n%s", ops)
	}

	sessions = []PPPoEServerSession{{ID: 1, MAC: "02:00:00:00:00:01", Address: netip.MustParseAddr("100.64.0.5")}, {ID: 2, MAC: "02:00:00:00:00:02", Address: netip.MustParseAddr("100.65.0.10")}}
	ops = step(serverConfig())
	for _, want := range []string{"add-interface subs:1", "add-interface subs:2", "set-unnumbered subs:1", "set-punt-redirect subs:1 via \"subs\"", "set-mss-clamp subs:2"} {
		if !strings.Contains(ops, want) {
			t.Fatalf("sessions up: no %q in\n%s", want, ops)
		}
	}
	if strings.Contains(ops, "add-acl") || strings.Contains(ops, "set-acl") || strings.Contains(ops, "pppoe-server-control") {
		t.Fatalf("sessions touched ACLs or the control plane:\n%s", ops)
	}
	if ops := step(serverConfig()); ops != "" {
		t.Fatalf("steady state:\n%s", ops)
	}

	sessions = sessions[1:]
	ops = step(serverConfig())
	if !strings.Contains(ops, "del-interface subs:1") || strings.Contains(ops, "subs:2") {
		t.Fatalf("one session down:\n%s", ops)
	}
	// The plugin parks a deleted session's interface for the next one, with what it had: the
	// unnumbered source is undone first.
	if c, d := strings.Index(ops, "clear-unnumbered subs:1"), strings.Index(ops, "del-interface subs:1"); c < 0 || c > d {
		t.Fatalf("session deleted while unnumbered:\n%s", ops)
	}

	// Serving one interface less is set in place.
	c := serverConfig()
	c.Network.PPPoEServer.Interfaces = []string{"eth1"}
	ops = step(c)
	if !strings.Contains(ops, "set-pppoe-server-interfaces on eth1") || strings.Contains(ops, "del-pppoe-server-control") {
		t.Fatalf("fewer interfaces:\n%s", ops)
	}

	// The server goes: sessions, then control plane and anchor.
	c = serverConfig()
	c.Network.PPPoEServer = nil
	c.Policy.Zones = c.Policy.Zones[:3]
	c.Policy.Rules = c.Policy.Rules[:len(c.Policy.Rules)-1]
	ops = step(c)
	for _, want := range []string{"del-interface subs:2", "del-pppoe-server-control", "del-interface subs"} {
		if !strings.Contains(ops, want) {
			t.Fatalf("server gone: no %q in\n%s", want, ops)
		}
	}
	if strings.Index(ops, "del-interface subs:2") > strings.Index(ops, "del-interface subs\n") {
		t.Fatalf("anchor before its session:\n%s", ops)
	}
	if c := strings.Index(ops, "clear-unnumbered subs:2"); c < 0 || c > strings.Index(ops, "del-interface subs:2") {
		t.Fatalf("session kept its unnumbered source:\n%s", ops)
	}
}

// TestPPPoEServerProfileRates: a profile's rates are a per-client queue over its pool.
func TestPPPoEServerProfileRates(t *testing.T) {
	c := serverConfig()
	c.Network.PPPoEServer.Profiles[0].DownloadKbps, c.Network.PPPoEServer.Profiles[0].UploadKbps = 20000, 5000
	st, probs := CompileWith(c, fwPorts, CompileOptions{})
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	e, ok := st.QoS.Queues[prefixKey(netip.MustParsePrefix("100.64.0.0/20"))]
	i := e.Class
	if !ok {
		t.Fatalf("no queue over the pool: %v", st.QoS.Queues)
	}
	if k := st.QoS.Classes[i]; k.Per != QoSPerClient || k.DownKbps != 20000 || k.UpKbps != 5000 || k.Name != "pppoe home" {
		t.Fatalf("class %+v", k)
	}
	if _, ok := st.QoS.Queues[prefixKey(netip.MustParsePrefix("100.65.0.0/24"))]; ok {
		t.Fatal("a profile without rates has a queue")
	}
}

// TestPPPoEServerNoticeAndMoved: a session in notice mode is bound to the notice ACLs and has no
// zone or features; a moved session joins its new profile's queue (ADR-0093).
func TestPPPoEServerNoticeAndMoved(t *testing.T) {
	c := serverConfig()
	s := c.Network.PPPoEServer
	s.NoticeAddress = "100.64.255.2"
	s.Profiles[0].Quota = &appconfig.PPPoEQuota{DailyMB: 100}
	s.Profiles[0].OverQuotaProfile = "biz"
	s.Profiles[0].DownloadKbps = 20000
	st, probs := CompileWith(c, fwPorts, CompileOptions{PPPoEServer: serverSessions(
		PPPoEServerSession{ID: 3, MAC: "02:00:00:00:00:aa", Address: netip.MustParseAddr("100.64.0.9"), Profile: "biz"},
		PPPoEServerSession{ID: 4, MAC: "02:00:00:00:00:bb", Address: netip.MustParseAddr("100.64.0.10"), Profile: "home", Notice: true})})
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if a := st.Interfaces["subs"].Addresses; len(a) != 2 || a[1] != netip.MustParsePrefix("100.64.255.2/32") {
		t.Fatalf("anchor addresses %v", a)
	}
	n := st.Interfaces["subs:4"]
	if n.InACL != noticeTag("subs", false) || n.OutACL != noticeTag("subs", true) || st.Zones["subs:4"] != "" || st.DPI["subs:4"] {
		t.Fatalf("notice session %+v zone %q", n, st.Zones["subs:4"])
	}
	if in := st.ACLs[n.InACL]; len(in) != 5 || in[4].Action != ACLDeny || in[2].DstPort != (PortRange{80, 80}) {
		t.Fatalf("notice ACL %+v", in)
	}
	if st.Interfaces["subs:3"].InACL != st.Interfaces["subs"].InACL {
		t.Fatal("a moved session left the anchor's ACLs")
	}
	// The moved session's /32 is in biz's queue (unlimited: biz has no rates), over home's pool.
	biz, ok := st.QoS.QueueClass["pppoe:biz"]
	if !ok || st.QoS.Queues[prefixKey(netip.MustParsePrefix("100.64.0.9/32"))].Class != biz {
		t.Fatalf("moved session's queue: %v %v", st.QoS.QueueClass, st.QoS.Queues)
	}
	if st.QoS.Queues[prefixKey(netip.MustParsePrefix("100.64.0.0/20"))].Class != st.QoS.QueueClass["pppoe:home"] {
		t.Fatalf("home pool queue: %v", st.QoS.Queues)
	}
}
