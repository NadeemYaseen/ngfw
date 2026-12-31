package render

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func dpFilter() DPFilter {
	return DPFilter{Services: []Exposer{FRR{}, Kea{}, Unbound{}}}
}

// TestDPFilterGolden renders the example configuration: DNS on the resolver's interfaces, DHCP
// on the served interface, BGP and BFD from the neighbor only, RADIUS from its clients, IPFIX on
// the internal link, then the drop counter (ADR-0068).
func TestDPFilterGolden(t *testing.T) {
	cfg := example(t)
	cfg.Network.Routing.OSPF = &appconfig.OSPF{Areas: []appconfig.OSPFArea{{ID: "0", Interfaces: []string{"bond0.10", "bond0.20"}, Passive: []string{"bond0.20"}, BFD: true}}}
	cfg.Identity = &appconfig.Identity{RADIUSAccounting: &appconfig.RADIUSAccounting{Clients: []appconfig.RADIUSClient{{Address: "10.20.10.5"}, {Address: "2001:db8:10::/64"}}}}
	out, err := dpFilter().Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Enabled || len(out.Files) != 1 || out.Files[0].Path != "/etc/gencore/nftables/dataplane.nft" {
		t.Fatalf("output: %+v", out)
	}
	golden(t, "dataplane.nft", out.Files[0].Content)
	s := string(out.Files[0].Content)
	for _, want := range []string{
		`iifname { "bond0.10", "bond0.20" } meta l4proto { tcp, udp } th dport { 53 } accept comment "dns"`,
		`iifname { "bond0.10" } udp dport { 67 } accept comment "dhcp"`,
		`ip saddr { 203.0.113.1/32 } tcp dport { 179 } accept comment "bgp"`,
		`ip saddr { 203.0.113.1/32 } udp dport { 3784, 3785, 4784 } accept comment "bfd"`,
		`iifname { "bond0.10" } meta l4proto 89 accept comment "ospf"`,
		// BFD for OSPF on the area's adjacency interface only, not the passive one (ENG-01).
		`iifname { "bond0.10" } udp dport { 3784, 3785 } accept comment "ospf-bfd"`,
		`ip saddr { 10.20.10.5/32 } udp dport { 1813 } accept comment "radius-accounting"`,
		`ip6 saddr { 2001:db8:10::/64 } udp dport { 1813 } accept comment "radius-accounting"`,
		`iifname { "gc-ipfix" } udp dport { 4739 } accept comment "ipfix"`,
		"policy drop;",
		"type filter hook forward priority filter; policy drop;",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}

	// Nothing configured: only the agent's IPFIX link is open.
	empty := &appconfig.Config{}
	out, err = dpFilter().Render(&Context{Config: empty, Net: NewNetInfo(empty)})
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(out.Files[0].Content), "comment \""); n != 1 {
		t.Fatalf("empty configuration: %d service rules\n%s", n, out.Files[0].Content)
	}
}

// TestDPFilterRefusesInjection: values that are not names, ports or addresses never reach nft.
func TestDPFilterRefusesInjection(t *testing.T) {
	for _, e := range []Exposure{
		{Service: "x", Proto: ProtoUDP, Ports: []uint16{1}, Interfaces: []string{`eth1" accept; #`}},
		{Service: "x", Proto: ProtoUDP, Ports: []uint16{1}, Interfaces: []string{"a-very-long-interface-name"}},
		{Service: "x y", Proto: ProtoUDP, Ports: []uint16{1}},
		{Service: "x", Proto: "icmp; flush ruleset", Ports: []uint16{1}},
		{Service: "x", Proto: ProtoTCP},
		{Service: "x", Proto: ProtoTCP, Ports: []uint16{0}},
		{Service: "x", Proto: ProtoTCP, Ports: []uint16{1}, Sources: []netip.Prefix{{}}},
	} {
		if _, err := exposureRules(e); err == nil {
			t.Errorf("accepted %+v", e)
		}
	}
}

// TestDPFilterKernel loads the example's ruleset into a network namespace and checks it with
// real packets: the BGP neighbor's address reaches TCP 179, another address does not; DNS
// answers on the resolver's interface; nothing is forwarded. Needs root, nft and ip.
func TestDPFilterKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, tool := range []string{"nft", "ip", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("needs %s", tool)
		}
	}
	cfg := example(t)
	out, err := dpFilter().Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "dataplane.nft")
	if err := os.WriteFile(file, out.Files[0].Content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := (DPFilter{Path: file}).Validate(t.Context(), ExecRunner{}, "", nil); err != nil {
		t.Fatalf("nft -c: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	sh := func(script string) (string, error) {
		b, err := exec.CommandContext(ctx, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(b)), err
	}
	// dp is the appliance's namespace with interface bond0.10 (the name the rules use); peer
	// is a host on that link with the BGP neighbor's address and an unknown one.
	dp, peer := "gctest-dp", "gctest-peer"
	t.Cleanup(func() { _ = exec.Command("sh", "-c", "ip netns del "+dp+"; ip netns del "+peer).Run() })
	_, _ = sh("ip netns del " + dp + " 2>/dev/null; ip netns del " + peer + " 2>/dev/null") // a run that was killed
	if o, err := sh(`set -e
ip netns add ` + dp + `; ip netns add ` + peer + `
ip link add bond0.10 netns ` + dp + ` type veth peer name p0 netns ` + peer + `
ip -n ` + dp + ` link set lo up; ip -n ` + dp + ` link set bond0.10 up
ip -n ` + peer + ` link set lo up; ip -n ` + peer + ` link set p0 up
ip -n ` + dp + ` addr add 203.0.113.2/24 dev bond0.10
ip -n ` + peer + ` addr add 203.0.113.1/24 dev p0
ip -n ` + peer + ` addr add 203.0.113.9/24 dev p0
ip netns exec ` + dp + ` nft -f ` + file); err != nil {
		t.Fatalf("setup: %v %s", err, o)
	}
	// Listeners and probes in Python (tests may use it; netcat flavours differ).
	listen := func(port string) {
		cmd := exec.CommandContext(ctx, "ip", "netns", "exec", dp, "python3", "-c",
			"import socket,time\ns=socket.socket()\ns.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\ns.bind(('0.0.0.0',"+port+"))\ns.listen()\ntime.sleep(60)")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
	listen("179")
	listen("22")
	time.Sleep(500 * time.Millisecond)
	connect := func(src, port string) bool {
		_, err := sh("ip netns exec " + peer + " python3 -c \"import socket\ns=socket.socket()\ns.settimeout(2)\ns.bind(('" + src + "',0))\ns.connect(('203.0.113.2'," + port + "))\"")
		return err == nil
	}
	if !connect("203.0.113.1", "179") {
		t.Error("the BGP neighbor cannot reach TCP 179")
	}
	if connect("203.0.113.9", "179") {
		t.Error("another address reaches TCP 179")
	}
	if connect("203.0.113.1", "22") {
		t.Error("an undeclared port (22) is reachable")
	}
	if o, _ := sh("ip netns exec " + dp + " nft list counter inet gencore dropped"); !strings.Contains(o, "packets") || strings.Contains(o, "packets 0 ") {
		t.Errorf("drops not counted: %s", o)
	}
}

// TestPPPoEServerExposure: subscribers reach the notice page and, when the resolver listens on
// the server's anchor, its DNS from their pools (ADR-0092, ADR-0093).
func TestPPPoEServerExposure(t *testing.T) {
	cfg := example(t)
	cfg.Network.PPPoEServer = &appconfig.PPPoEServer{Name: "subs", Interfaces: []string{"bond0.20"}, Address: "100.64.255.1", NoticeAddress: "100.64.255.2",
		DirectoryGroups: []string{"*"}, DefaultProfile: "home", Profiles: []appconfig.PPPoEProfile{{Name: "home", Pool: "100.64.0.0/20"}}}
	cfg.Network.DNS.Resolver.ListenInterfaces = append(cfg.Network.DNS.Resolver.ListenInterfaces, "subs")
	ctx := &Context{Config: cfg, Net: NewNetInfo(cfg)}
	out, err := dpFilter().Render(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out.Files[0].Content)
	for _, want := range []string{
		`iifname { "subs" } meta l4proto { tcp, udp } th dport { 53 } accept comment "pppoe-notice-dns"`,
		`iifname { "subs" } tcp dport { 80 } accept comment "pppoe-notice-http"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	u, err := Unbound{}.Render(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conf := string(u.Files[0].Content)
	if !strings.Contains(conf, "interface: 100.64.255.1\n") || !strings.Contains(conf, "access-control: 100.64.0.0/20 allow") || strings.Contains(conf, "100.64.255.2") {
		t.Errorf("resolver on the anchor:\n%s", conf)
	}
}

// TestNftCheckWithoutRoot: the agent without root (ADR-0165) cannot open nft's netlink socket;
// the check is repeated in a namespace of its own, and that check's verdict counts. A real
// syntax error is reported without the repeat.
func TestNftCheckWithoutRoot(t *testing.T) {
	eperm := "netlink: Error: cache initialization failed: Operation not permitted"
	f := filepath.Join(t.TempDir(), "x.nft")
	if err := os.WriteFile(f, []byte("table inet t {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run := &fakeRunner{fail: map[string]string{"nft": eperm}}
	if err := nftCheck(context.Background(), run, f); err != nil {
		t.Fatalf("eperm then a passing namespace check: %v", err)
	}
	if want := "unshare --user --map-root-user --net nft -c -f " + f; len(run.calls) != 2 || run.calls[1] != want {
		t.Fatalf("calls %q", run.calls)
	}
	run = &fakeRunner{fail: map[string]string{"nft": eperm, "unshare": "x.nft:3:8-8: Error: syntax error"}}
	if err := nftCheck(context.Background(), run, f); err == nil || !strings.Contains(err.Error(), "syntax error") {
		t.Fatalf("the namespace check's error: %v", err)
	}
	run = &fakeRunner{fail: map[string]string{"nft": eperm}, missing: map[string]bool{"unshare": true}}
	if err := nftCheck(context.Background(), run, f); err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		t.Fatalf("without unshare: %v", err)
	}
	run = &fakeRunner{fail: map[string]string{"nft": "x.nft:1:1: Error: syntax error"}}
	if err := nftCheck(context.Background(), run, f); err == nil || len(run.calls) != 1 {
		t.Fatalf("a syntax error: %v %q", err, run.calls)
	}
}

// TestNetnsCheckWithoutRoot: Kea's check in the data-plane namespace falls back to a namespace
// of its own with dummy interfaces of the configuration's names when the agent may not enter it.
func TestNetnsCheckWithoutRoot(t *testing.T) {
	eperm := `setting the network namespace "dataplane" failed: Operation not permitted`
	out := &Output{Files: []File{{Content: []byte(`{"Dhcp4": {"interfaces-config": {"interfaces": ["lan", "lan.20/10.20.0.1", "lan"]}}}`)}}}
	ifaces := keaInterfaces(out, "Dhcp4")
	if !slices.Equal(ifaces, []string{"lan", "lan.20"}) {
		t.Fatalf("interfaces %q", ifaces)
	}
	f := filepath.Join(t.TempDir(), "kea-dhcp4.conf")
	if err := os.WriteFile(f, out.Files[0].Content, 0o644); err != nil {
		t.Fatal(err)
	}
	run := &fakeRunner{fail: map[string]string{"ip": eperm}}
	if err := netnsCheck(context.Background(), run, "dataplane", ifaces, "kea-dhcp4", "-t", f); err != nil {
		t.Fatalf("eperm then a passing check: %v", err)
	}
	if len(run.calls) != 2 || !strings.HasPrefix(run.calls[1], "unshare --user --map-root-user --net sh -c ") ||
		!strings.HasSuffix(run.calls[1], " sh lan lan.20 -- kea-dhcp4 -t "+f) {
		t.Fatalf("calls %q", run.calls)
	}
	run = &fakeRunner{fail: map[string]string{"ip": eperm, "unshare": "DHCP4_CONFIG_LOAD_FAIL: interface lan.30 does not exist"}}
	if err := netnsCheck(context.Background(), run, "dataplane", ifaces, "kea-dhcp4", "-t", f); err == nil || !strings.Contains(err.Error(), "lan.30") {
		t.Fatalf("the fallback's error: %v", err)
	}
	run = &fakeRunner{fail: map[string]string{"ip": "DHCP4_CONFIG_LOAD_FAIL: syntax"}}
	if err := netnsCheck(context.Background(), run, "dataplane", ifaces, "kea-dhcp4", "-t", f); err == nil || len(run.calls) != 1 {
		t.Fatalf("a configuration error: %v %q", err, run.calls)
	}
}

// TestDPFilterTLSInspection: with TLS inspection, HTTPS arriving on the proxy's TAP is
// redirected to the proxy's port, which accepts it from that interface only; nft accepts the
// file (ADR-0181 §3). IPv6 is translated to the proxy's IPv6 address (addendum 2026-12-31).
func TestDPFilterTLSInspection(t *testing.T) {
	cfg := example(t)
	cfg.Security.TLSInspection = appconfig.TLSInspection{Enabled: true, NoticeAccepted: true, Sources: []string{"10.0.1.0/24"}}
	f := dpFilter()
	f.TLSAddr6 = netip.MustParseAddr("fd67:6374:6c73::2")
	out, err := f.Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	text := string(out.Files[0].Content)
	for _, want := range []string{
		"\t\tiifname \"gc-tls\" tcp dport 8443 accept\n",
		"\tchain tls-redirect {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n" +
			"\t\tiifname \"gc-tls\" meta nfproto ipv4 tcp dport 443 redirect to :8443\n" +
			"\t\tiifname \"gc-tls\" meta nfproto ipv6 tcp dport 443 dnat ip6 to [fd67:6374:6c73::2]:8443\n\t}\n}\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in\n%s", want, text)
		}
	}
	cfg.Security.TLSInspection.Enabled = false
	out, _ = dpFilter().Render(&Context{Config: cfg, Net: NewNetInfo(cfg)})
	if strings.Contains(string(out.Files[0].Content), "gc-tls") {
		t.Fatal("TLS rules without TLS inspection")
	}
	if _, err := exec.LookPath("nft"); err != nil || os.Geteuid() != 0 {
		t.Skip("nft -c needs nft and root")
	}
	file := filepath.Join(t.TempDir(), "dataplane.nft")
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := (DPFilter{Path: file}).Validate(t.Context(), ExecRunner{}, "", nil); err != nil {
		t.Fatalf("nft -c: %v", err)
	}
}
