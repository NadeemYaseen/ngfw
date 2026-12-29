package vpprender

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"crypto/x509"
	"encoding/pem"
	"net/http"

	"golang.org/x/sys/unix"

	"github.com/gencore/ngfw/agent/internal/tlsproxy"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveTLSSteer is ADR-0181 §3's spike on the dev VPP: the renderer steers the LAN host's
// HTTPS through the proxy's TAP; in the dataplane netns, the kernel redirects it to the proxy (run here,
// its sockets in that namespace; nftables redirect, conntrack keeping the original server),
// whose replies carry mark 2 and go back through the TAP and VPP. The "Internet" server (h2, 198.51.100.1:443) is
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
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"100.64.1.1/24"}}},
	}
	c.Network.StaticRoutes = []appconfig.StaticRoute{{Prefix: "0.0.0.0/0", NextHop: "100.64.1.2"}}
	c.Security.FirewallEngine = engine
	c.Security.TLSInspection = appconfig.TLSInspection{Enabled: true, NoticeAccepted: true, Sources: []string{"10.0.1.0/24"}}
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
	sh(`ip netns exec dataplane sh -c '
		ip link set lo up
		sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.gc-tls.rp_filter=0
		nft -f - <<EOF
table ip gctls {}
delete table ip gctls
table ip gctls {
	chain pre {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "gc-tls" tcp dport 443 counter redirect to :8443
	}
}
EOF
		ip rule del fwmark 2 lookup 102 2>/dev/null; ip rule add fwmark 2 lookup 102
		ip route replace default via 169.254.45.1 dev gc-tls table 102
		ip route replace default via 100.64.1.2 dev eth2'`)
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", ctr, "sh", "-c", `ip netns exec dataplane sh -c 'nft delete table ip gctls; ip rule del fwmark 2 lookup 102; ip route flush table 102'
			ip netns exec dataplane ip route del default via 100.64.1.2; pkill -x openssl`).Run()
	})
	if out, err := exec.Command("docker", "exec", "-d", ctr, "ip", "netns", "exec", "h2", "openssl", "s_server", "-quiet",
		"-accept", "198.51.100.1:443", "-cert", "/tmp/tls-srv.pem", "-key", "/tmp/tls-srv.key", "-www").CombinedOutput(); err != nil {
		t.Fatalf("s_server: %v %s", err, out)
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
				var d net.Dialer
				var err error
				conn, err = d.DialContext(ctx, network, addr)
				return err
			})
			return conn, err
		},
		Log: func(r tlsproxy.Record) { mu.Lock(); recs = append(recs, r); mu.Unlock() }}
	var l net.Listener
	if err := inNetns(ns, func() error {
		lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
			var se error
			if err := rc.Control(func(fd uintptr) {
				se = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, 2)
			}); err != nil {
				return err
			}
			return se
		}}
		var err error
		l, err = lc.Listen(ctx, "tcp4", "0.0.0.0:8443")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _ = p.Serve(pctx, l) }()

	var out string
	for range 5 {
		out, err = shOut(`ip netns exec h1 curl -sS -m 8 --cacert /tmp/tls-insp.pem --resolve test.example:443:198.51.100.1 https://test.example/inspected?q=1`)
		if err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil || !strings.Contains(out, "s_server") {
		tr, _ := shOut(`vppctl clear trace; vppctl trace add virtio-input 20; vppctl trace add af-packet-input 20
			ip netns exec h1 curl -sS -m 3 --cacert /tmp/tls-insp.pem --resolve test.example:443:198.51.100.1 https://test.example/x
			vppctl show trace | grep -E "^Packet|^[0-9:.]+: |TCP: |->|drop|error|acl|deny" | head -120; vppctl show gdpi wan
			ip netns exec dataplane ip -s link show gc-tls; ip netns exec dataplane ss -tan | head
			ip netns exec dataplane sh -c 'nft list table ip gctls; ip rule; ip route show table 101; ip route show table 102; ip -br a; sysctl net.ipv4.conf.gc-tls.rp_filter net.ipv4.conf.all.rp_filter net.ipv4.ip_forward; nstat -az | grep -i -E "drop|InNoRoutes|TCPListen|InAddrErr|InDiscard|Martian" | grep -v " 0 "'`)
		if os.Getenv("GC_TLS_HOLD") != "" {
			time.Sleep(90 * time.Second) // debugging: the setup stays while held
		}
		t.Fatalf("curl: %v %.400s\n%s", err, out, tr)
	}
	mu.Lock()
	defer mu.Unlock()
	found := false
	for _, r := range recs {
		if r.URL == "https://test.example/inspected?q=1" && r.Status == 200 && r.Server == netip.MustParseAddrPort("198.51.100.1:443") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no record of the decrypted request: %+v", recs)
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
