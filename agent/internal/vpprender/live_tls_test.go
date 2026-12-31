package vpprender

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/x509"
	"encoding/pem"
	"net/http"

	"github.com/gencore/ngfw/agent/internal/tlsproxy"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveTLSSteer is ADR-0181 §3's spike on the dev VPP: the renderer steers the LAN host's
// HTTPS through the proxy's TAP; in the dataplane netns, the kernel redirects it to the proxy (run here,
// its sockets in that namespace; nftables redirect, conntrack keeping the original server),
// whose replies (by their source address) go back through the TAP and VPP; IPv4 and IPv6 (addendum 2026-12-31). Its IPv4
// connections to servers enter VPP from the TAP too (the masquerade translates them), in v1 and in v2. The "Internet" server (h2, 198.51.100.1:443) is
// openssl s_server. curl on h1 trusts only the inspection CA: a response proves the connection
// was decrypted, and the proxy's record holds its full URL.
func TestLiveTLSSteer(t *testing.T) {
	for _, engine := range []string{"v1", "v2"} {
		t.Run(engine, func(t *testing.T) { liveTLSSteer(t, engine) })
	}
}

func liveTLSSteer(t *testing.T, engine string) {
	ctx, vpp, _, sh := liveWANHosts(t)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	ns := liveNetns(t)
	shOut := func(script string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return string(out), err
	}

	// Certificates: the server's (its own CA, which the proxy trusts) and the inspection CA
	// (which curl trusts).
	srvCA, err := tlsproxy.NewCA("server", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srvMint, _ := tlsproxy.NewMinter(srvCA, nil)
	leaf, err := srvMint.Leaf("test.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	inspCA, _ := tlsproxy.NewCA("inspection", time.Now())
	put := func(path string, data []byte) {
		t.Helper()
		c := exec.Command("docker", "exec", "-i", ctr, "sh", "-c", "cat > "+path)
		c.Stdin = strings.NewReader(string(data))
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", path, err, out)
		}
	}
	leafPEM := pemBlock("CERTIFICATE", leaf.Certificate[0])
	lk, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	put("/tmp/tls-srv.pem", leafPEM)
	put("/tmp/tls-srv.key", pemBlock("PRIVATE KEY", lk))
	inspPEM, _, _ := inspCA.PEM()
	put("/tmp/tls-insp.pem", inspPEM)

	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := &appconfig.Config{}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24", "2001:db8:1::1/64"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"100.64.1.1/24", "2001:db8:64::1/64"}}},
	}
	c.Network.StaticRoutes = []appconfig.StaticRoute{{Prefix: "0.0.0.0/0", NextHop: "100.64.1.2"}, {Prefix: "::/0", NextHop: "2001:db8:64::2"}}
	c.Security.FirewallEngine = engine
	c.Security.TLSInspection = appconfig.TLSInspection{Enabled: true, NoticeAccepted: true, Sources: []string{"10.0.1.0/24", "2001:db8:1::/64"}}
	c.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		Rules: []policy.Rule{{ID: "out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow}},
		NATRules: []policy.NATRule{{ID: "masq", Name: "masquerade", Enabled: true, Type: policy.NATSource,
			Match: policy.NATMatch{FromZone: "lan", ToZone: "wan"}, Translate: policy.NATTranslate{Interface: "eth2"}}},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}

	// The namespace side (ADR-0181 §3), as privd will set it up. The proxy's own connections
	// leave by the WAN's linux-cp interface, as the appliance's services do: by the default
	// route, VPP's own (a more specific kernel route would be mirrored into VPP, and gdpi pins
	// only connections bound for the default route).
	// IPv6 (addendum 2026-12-31): h1 2001:db8:1::10, h2 the ISP (2001:db8:64::2) holding the
	// "Internet server" 2001:db8:5100::1, routed back to the LAN (no NPTv6 here).
	sh(`ip -n h1 addr replace 2001:db8:1::10/64 dev veth-ap nodad; ip -n h1 -6 route replace default via 2001:db8:1::1
		ip -n h2 addr replace 2001:db8:64::2/64 dev veth-bp nodad; ip -n h2 addr replace 2001:db8:5100::1/128 dev lo
		ip -n h2 -6 route replace 2001:db8:1::/64 via 2001:db8:64::1`)
	// As the agent renders them (DPFilter, wanHostRoutes): the redirect (IPv4), the
	// translation to the proxy's IPv6 address, and the replies' source rules.
	sh(`ip netns exec dataplane sh -c '
		ip link set lo up
		sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.gc-tls.rp_filter=0
		nft -f - <<EOF
table inet gctls {}
delete table inet gctls
table inet gctls {
	chain pre {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "gc-tls" meta nfproto ipv4 tcp dport 443 counter redirect to :8443
		iifname "gc-tls" meta nfproto ipv6 tcp dport 443 counter dnat ip6 to [fd67:6374:6c73::2]:8443
	}
}
EOF
		ip rule del from 169.254.45.2 lookup 102 2>/dev/null; ip rule add from 169.254.45.2 lookup 102
		ip route replace default via 169.254.45.1 dev gc-tls table 102
		ip -6 rule del from fd67:6374:6c73::2 lookup 102 2>/dev/null; ip -6 rule add from fd67:6374:6c73::2 lookup 102
		ip -6 route replace default via fd67:6374:6c73::1 dev gc-tls table 102
		ip route replace default via 100.64.1.2 dev eth2
		ip -6 route replace default via 2001:db8:64::2 dev eth2'`)
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", `ip netns exec dataplane sh -c 'nft delete table inet gctls; ip rule del from 169.254.45.2 lookup 102; ip route flush table 102
			ip -6 rule del from fd67:6374:6c73::2 lookup 102; ip -6 route flush table 102'
			ip netns exec dataplane ip route del default via 100.64.1.2; ip netns exec dataplane ip -6 route del default via 2001:db8:64::2
			ip -n h1 addr del 2001:db8:1::10/64 dev veth-ap; ip -n h2 addr del 2001:db8:64::2/64 dev veth-bp; ip -n h2 addr del 2001:db8:5100::1/128 dev lo
			# The routes too: h2's to the LAN outlives its address and took the replies of
			# TestLiveConformanceIPv6, run after this test in CI (live workflow, 2026-12-31).
			ip -n h2 -6 route del 2001:db8:1::/64 via 2001:db8:64::1; ip -n h1 -6 route del default via 2001:db8:1::1
			pkill -x openssl`).Run()
	})
	for _, accept := range []string{"198.51.100.1:443", "[2001:db8:5100::1]:443"} {
		if out, err := exec.Command("docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2", "openssl", "s_server", "-quiet",
			"-accept", accept, "-cert", "/tmp/tls-srv.pem", "-key", "/tmp/tls-srv.key", "-www").CombinedOutput(); err != nil {
			t.Fatalf("s_server: %v %s", err, out)
		}
	}

	// The proxy, its sockets in the dataplane namespace.
	m, _ := tlsproxy.NewMinter(inspCA, nil)
	roots := x509.NewCertPool()
	roots.AddCert(srvCA.Cert)
	var mu sync.Mutex
	var recs []tlsproxy.Record
	p := &tlsproxy.Proxy{Minter: m, Policy: decryptAll{}, Roots: roots,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var conn net.Conn
			err := inNetns(ns, func() error {
				// IPv4 servers from the source the agent gives the proxy: the TAP's address, as
				// the masquerade translates the default route's egress (addendum 2026-12-31).
				var d net.Dialer
				if ap, err := netip.ParseAddrPort(addr); err == nil && ap.Addr().Is4() {
					if s := r.TLSUpstreamSource(); s.IsValid() {
						d.LocalAddr = &net.TCPAddr{IP: s.AsSlice()}
					}
				}
				var err error
				conn, err = d.DialContext(ctx, network, addr)
				return err
			})
			return conn, err
		},
		Log: func(r tlsproxy.Record) { mu.Lock(); recs = append(recs, r); mu.Unlock() }}
	if s := r.TLSUpstreamSource(); s != TLSHostAddr.Addr() {
		t.Fatalf("the proxy's IPv4 source is %v, want the TAP's address (masquerade on the default route's egress)", s)
	}
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for _, a := range [][2]string{{"tcp4", "169.254.45.2:8443"}, {"tcp6", "[fd67:6374:6c73::2]:8443"}} {
		var l net.Listener
		var err error
		for range 10 { // the TAP's IPv6 address: until duplicate address detection is done
			if err = inNetns(ns, func() error {
				var err error
				l, err = net.Listen(a[0], a[1])
				return err
			}); err == nil {
				break
			}
			time.Sleep(time.Second)
		}
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = p.Serve(pctx, l) }()
	}

	for _, server := range []string{"198.51.100.1", "[2001:db8:5100::1]"} {
		liveTLSCurl(t, shOut, server)
	}
	// VPP's router advertisements on the TAP must not give the namespace a default route
	// through it (the proxy's own connections would loop back into VPP's proxy table).
	if out, _ := shOut(`ip netns exec dataplane ip -6 route show default`); strings.Contains(out, "gc-tls") {
		t.Fatalf("a default route through the proxy's TAP: %s", out)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, server := range []string{"198.51.100.1:443", "[2001:db8:5100::1]:443"} {
		found := false
		for _, r := range recs {
			if r.URL == "https://test.example/inspected?q=1" && r.Status == 200 && r.Server == netip.MustParseAddrPort(server) {
				found = true
			}
		}
		if !found {
			t.Fatalf("no record of the decrypted request to %s: %+v", server, recs)
		}
	}
}

// liveTLSCurl fetches https://test.example/ from h1 at server, trusting only the inspection CA.
func liveTLSCurl(t *testing.T, shOut func(string) (string, error), server string) {
	t.Helper()
	var out string
	var err error
	for range 5 {
		out, err = shOut(`ip netns exec h1 curl -sS -m 8 --cacert /tmp/tls-insp.pem --resolve test.example:443:` + server + ` https://test.example/inspected?q=1`)
		if err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil || !strings.Contains(out, "s_server") {
		tr, _ := shOut(`vppctl clear trace; vppctl trace add virtio-input 20; vppctl trace add af-packet-input 20
			ip netns exec h1 curl -sS -m 3 --cacert /tmp/tls-insp.pem --resolve test.example:443:` + server + ` https://test.example/x
			vppctl show trace | grep -E "^Packet|^[0-9:.]+: |TCP: |->|drop|error|acl|deny" | head -120; vppctl show gdpi wan
			ip netns exec dataplane ip -s link show gc-tls; ip netns exec dataplane ss -tan | head
			ip netns exec dataplane sh -c 'nft list table inet gctls; ip rule; ip -6 rule; ip route show table 102; ip -6 route show table 102; ip -6 route; ip -br a; nstat -az | grep -i -E "drop|InNoRoutes|TCPListen|InAddrErr|InDiscard|Martian" | grep -v " 0 "'`)
		if os.Getenv("GC_TLS_HOLD") != "" {
			time.Sleep(90 * time.Second) // debugging: the setup stays while held
		}
		t.Fatalf("curl %s: %v %.400s\n%s", server, err, out, tr)
	}
}

type decryptAll struct{}

func (decryptAll) Connection(_, _ netip.AddrPort, _ *tlsproxy.Hello) tlsproxy.Decision {
	return tlsproxy.Decision{Action: tlsproxy.Decrypt}
}

func (decryptAll) Request(netip.AddrPort, *http.Request) tlsproxy.Decision {
	return tlsproxy.Decision{Action: tlsproxy.Allow}
}

func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}
