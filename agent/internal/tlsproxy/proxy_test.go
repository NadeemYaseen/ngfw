package tlsproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// testPolicy decides by name: bypass.example.com passes through, block.example.com is refused,
// requests under /bad are blocked; everything else is decrypted.
type testPolicy struct{}

func (testPolicy) Connection(_, _ netip.AddrPort, h *Hello) Decision {
	switch h.ServerName {
	case "bypass.example.com":
		return Decision{Action: Bypass, Reason: "exception", Category: "finance"}
	case "block.example.com":
		return Decision{Action: Block, Reason: "rule", Category: "malware"}
	}
	return Decision{Action: Decrypt}
}

func (testPolicy) Request(_ netip.AddrPort, r *http.Request) Decision {
	if strings.HasPrefix(r.URL.Path, "/bad") {
		return Decision{Action: Block, Reason: "rule", Category: "adult"}
	}
	return Decision{Action: Allow}
}

type harness struct {
	t        *testing.T
	ca       *CA
	upstream *httptest.Server
	proxy    *Proxy
	addr     string
	mu       sync.Mutex
	records  []Record
	hits     int
}

func newHarness(t *testing.T, h2 bool, trustUpstream bool, opts ...func(*Proxy)) *harness {
	t.Helper()
	ca, err := NewCA("test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	hs := &harness{t: t, ca: ca}
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hs.mu.Lock()
		hs.hits++
		hs.mu.Unlock()
		_, _ = io.WriteString(w, "hello from "+r.Host+r.URL.Path+" over "+r.Proto)
	}))
	up.EnableHTTP2 = h2
	up.StartTLS()
	t.Cleanup(up.Close)
	hs.upstream = up
	m, err := NewMinter(ca, nil)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if trustUpstream {
		roots.AddCert(up.Certificate())
	}
	dst := netip.MustParseAddrPort(up.Listener.Addr().String())
	hs.proxy = &Proxy{Minter: m, Policy: testPolicy{}, Roots: roots,
		Destination: func(net.Conn) netip.AddrPort { return dst },
		Log: func(r Record) {
			hs.mu.Lock()
			hs.records = append(hs.records, r)
			hs.mu.Unlock()
		}}
	for _, o := range opts {
		o(hs.proxy)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = hs.proxy.Serve(ctx, l) }()
	hs.addr = l.Addr().String()
	return hs
}

// client returns an HTTP client whose connections all reach the proxy, trusting roots.
func (hs *harness) client(roots *x509.CertPool, h2 bool) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2: h2,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", hs.addr)
		},
	}
	hs.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func (hs *harness) caPool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(hs.ca.Cert)
	return p
}

func (hs *harness) get(c *http.Client, url string) (int, string, *tls.ConnectionState, error) {
	resp, err := c.Get(url)
	if err != nil {
		return 0, "", nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.TLS, nil
}

func (hs *harness) logged(match func(Record) bool) *Record {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	for i := range hs.records {
		if match(hs.records[i]) {
			return &hs.records[i]
		}
	}
	return nil
}

func TestDecryptHTTP1AndHTTP2(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		hs := newHarness(t, h2, true)
		st, body, cs, err := hs.get(hs.client(hs.caPool(), h2), "https://example.com/path?q=1")
		if err != nil {
			t.Fatal(err)
		}
		want := "HTTP/1.1"
		if h2 {
			want = "HTTP/2.0"
		}
		if st != 200 || body != "hello from example.com/path over "+want {
			t.Fatalf("h2=%v: %d %q", h2, st, body)
		}
		// The client saw a certificate from the inspection CA, for the server's names.
		if cs.PeerCertificates[0].Issuer.CommonName != hs.ca.Cert.Subject.CommonName || cs.PeerCertificates[0].VerifyHostname("example.com") != nil {
			t.Fatalf("leaf %v", cs.PeerCertificates[0].Subject)
		}
		if (cs.NegotiatedProtocol == "h2") != h2 {
			t.Fatalf("client protocol %q", cs.NegotiatedProtocol)
		}
		r := hs.logged(func(r Record) bool { return r.Method == "GET" })
		if r == nil || r.URL != "https://example.com/path?q=1" || r.Status != 200 || r.Action != Allow || r.Bytes == 0 {
			t.Fatalf("record %+v", r)
		}
	}
}

func TestRequestBlocked(t *testing.T) {
	hs := newHarness(t, false, true)
	st, body, _, err := hs.get(hs.client(hs.caPool(), false), "https://example.com/bad/thing")
	if err != nil {
		t.Fatal(err)
	}
	if st != 403 || !strings.Contains(body, "category adult") || hs.hits != 0 {
		t.Fatalf("%d %q, server hit %d times", st, body, hs.hits)
	}
	if r := hs.logged(func(r Record) bool { return r.Method == "GET" }); r == nil || r.Action != Block || r.Status != 403 {
		t.Fatalf("record %+v", r)
	}
}

func TestBypassAndConnectionBlock(t *testing.T) {
	hs := newHarness(t, false, true)
	// Passed through: the client sees the server's own certificate.
	up := x509.NewCertPool()
	up.AddCert(hs.upstream.Certificate())
	// (httptest's certificate also names *.example.com.)
	st, _, cs, err := hs.get(hs.client(up, false), "https://bypass.example.com/")
	if err != nil || st != 200 || cs.PeerCertificates[0].Issuer.CommonName == hs.ca.Cert.Subject.CommonName {
		t.Fatalf("%d %v", st, err)
	}
	if r := hs.logged(func(r Record) bool { return r.SNI == "bypass.example.com" }); r == nil || r.Action != Bypass || r.Category != "finance" {
		t.Fatalf("record %+v", r)
	}
	// Refused by name: the block page, over a certificate from the CA.
	st, body, _, err := hs.get(hs.client(hs.caPool(), false), "https://block.example.com/")
	if err != nil || st != 403 || !strings.Contains(body, "block.example.com") {
		t.Fatalf("%d %q %v", st, body, err)
	}
}

func TestUpstreamCertificateNotValid(t *testing.T) {
	hs := newHarness(t, false, false)
	st, body, _, err := hs.get(hs.client(hs.caPool(), false), "https://example.com/")
	if err != nil || st != 403 || !strings.Contains(body, "server certificate not valid") || hs.hits != 0 {
		t.Fatalf("%d %q %v", st, body, err)
	}
}

func TestPinnedClientPassesThrough(t *testing.T) {
	hs := newHarness(t, false, true)
	up := x509.NewCertPool()
	up.AddCert(hs.upstream.Certificate())
	// The client trusts only the server: it refuses the proxy's certificate.
	if _, _, _, err := hs.get(hs.client(up, false), "https://example.com/"); err == nil {
		t.Fatal("the inspection certificate was accepted by a client without the CA")
	}
	deadline := time.Now().Add(2 * time.Second)
	for hs.logged(func(r Record) bool { return strings.HasPrefix(r.Reason, "the client refused") }) == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	// Its next connection to the name passes through, with the server's certificate.
	st, body, cs, err := hs.get(hs.client(up, false), "https://example.com/again")
	if err != nil || st != 200 || cs.PeerCertificates[0].Issuer.CommonName == hs.ca.Cert.Subject.CommonName {
		t.Fatalf("%d %q %v", st, body, err)
	}
}

func TestNotTLSPassesThrough(t *testing.T) {
	ca, _ := NewCA("test", time.Now())
	m, _ := NewMinter(ca, nil)
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echo.Close() }()
	go func() {
		c, err := echo.Accept()
		if err == nil {
			_, _ = io.Copy(c, c)
			_ = c.Close()
		}
	}()
	dst := netip.MustParseAddrPort(echo.Addr().String())
	var mu sync.Mutex
	var recs []Record
	p := &Proxy{Minter: m, Policy: testPolicy{}, Destination: func(net.Conn) netip.AddrPort { return dst },
		Log: func(r Record) { mu.Lock(); recs = append(recs, r); mu.Unlock() }}
	a, b := net.Pipe()
	go p.Handle(context.Background(), b)
	_, _ = a.Write([]byte("PING not tls at all\n"))
	line, err := bufio.NewReader(a).ReadString('\n')
	_ = a.Close()
	if err != nil || line != "PING not tls at all\n" {
		t.Fatalf("%q %v", line, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(recs) == 0 || recs[0].Reason != "not TLS" {
		t.Fatalf("records %+v", recs)
	}
}

func TestLeafLifetimeAndCache(t *testing.T) {
	now := time.Now()
	ca, _ := NewCA("test", now)
	m, _ := NewMinter(ca, func() time.Time { return now })
	up := &x509.Certificate{Raw: []byte("x"), DNSNames: []string{"a.example", "*.a.example"}, NotAfter: now.Add(48 * time.Hour)}
	l1, err := m.Leaf("a.example", up)
	if err != nil {
		t.Fatal(err)
	}
	if !l1.Leaf.NotAfter.Equal(up.NotAfter.Truncate(time.Second)) && l1.Leaf.NotAfter.After(up.NotAfter) {
		t.Fatalf("leaf outlives the server's: %s > %s", l1.Leaf.NotAfter, up.NotAfter)
	}
	if l1.Leaf.VerifyHostname("b.a.example") != nil {
		t.Fatal("the wildcard was not copied")
	}
	if _, err := l1.Leaf.Verify(x509.VerifyOptions{Roots: func() *x509.CertPool { p := x509.NewCertPool(); p.AddCert(ca.Cert); return p }(), CurrentTime: now}); err != nil {
		t.Fatal(err)
	}
	if l2, _ := m.Leaf("a.example", up); l2 != l1 {
		t.Fatal("not cached")
	}
	// A CA round-trips through PEM, as the secret store keeps it.
	c, k, err := ca.PEM()
	if err != nil {
		t.Fatal(err)
	}
	if back, err := LoadCA(c, k); err != nil || !back.Cert.Equal(ca.Cert) {
		t.Fatalf("LoadCA: %v", err)
	}
	if _, err := LoadCA(l1Pem(t, l1), k); err == nil {
		t.Fatal("a leaf was accepted as a CA")
	}
}

func l1Pem(t *testing.T, c *tls.Certificate) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]})
}

func FuzzPeekHello(f *testing.F) {
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00})
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		a, b := net.Pipe()
		go func() {
			_, _ = a.Write(in)
			_ = a.Close()
		}()
		_, _, _ = PeekHello(b, time.Second)
		_ = b.Close()
	})
}
