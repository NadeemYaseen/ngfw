package tlsproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Action is what the proxy does with a connection or a request.
type Action uint8

const (
	// Decrypt terminates the client's TLS and inspects each request.
	Decrypt Action = iota
	// Bypass passes the connection through unchanged (not decrypted).
	Bypass
	// Block refuses it: a decrypted connection gets a block page, a request a 403.
	Block
	// Allow lets a decrypted request through.
	Allow = Decrypt
)

func (a Action) String() string {
	switch a {
	case Decrypt:
		return "decrypt"
	case Bypass:
		return "bypass"
	case Block:
		return "block"
	}
	return "unknown"
}

// Decision is a policy's answer, with why (a category, an exception, a rule).
type Decision struct {
	Action   Action
	Reason   string
	Category string
}

// Policy decides per connection (before decryption, by the ClientHello) and per request.
type Policy interface {
	Connection(client, server netip.AddrPort, h *Hello) Decision
	Request(client netip.AddrPort, r *http.Request) Decision
}

// Record is one log entry: a connection passed through or refused, or a decrypted request.
type Record struct {
	Time           time.Time
	Client, Server netip.AddrPort
	SNI            string
	Action         Action
	Reason         string
	Category       string
	// Decrypted requests.
	Method, URL string
	Status      int
	Bytes       int64
}

// Proxy is the inspection proxy. Its zero value is not usable: set Minter and Policy.
type Proxy struct {
	Minter *Minter
	Policy Policy
	// Log receives a record per connection and per decrypted request (nil: none).
	Log func(Record)
	// Roots verifies servers (nil: the system's roots).
	Roots *x509.CertPool
	// Dial reaches servers (nil: a net.Dialer, from Source4 for IPv4 servers). The proxy
	// connects from its own address.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Source4 is the address the default Dial connects to IPv4 servers from (nil, or invalid:
	// the kernel's choice). On the appliance, the agent's answer (ADR-0181 addendum 2026-12-31).
	Source4 func() netip.Addr
	// Destination is the connection's original server (nil: conntrack's original destination
	// of a redirected connection, else its local address).
	Destination func(net.Conn) netip.AddrPort
	// MaxConns bounds concurrent client connections (0: 10000).
	MaxConns int
	// Copy sends a copy of each decrypted exchange to the IDS/IPS (nil: none; ADR-0182).
	Copy *Copier
	// PinnedFor is how long a client's pinned site is passed through after it refused the
	// proxy's certificate (0: an hour).
	PinnedFor time.Duration
	Logger    *slog.Logger
	Now       func() time.Time

	once    sync.Once
	sem     chan struct{}
	pinMu   sync.Mutex
	pinned  map[pinKey]time.Time
	Active  atomic.Int64
	Refused atomic.Int64
}

type pinKey struct {
	client netip.Addr
	sni    string
}

const (
	helloTimeout     = 10 * time.Second
	handshakeTimeout = 15 * time.Second
	dialTimeout      = 10 * time.Second
)

func (p *Proxy) init() {
	p.once.Do(func() {
		n := p.MaxConns
		if n <= 0 {
			n = 10000
		}
		p.sem = make(chan struct{}, n)
		p.pinned = map[pinKey]time.Time{}
		if p.Logger == nil {
			p.Logger = slog.Default()
		}
		if p.Now == nil {
			p.Now = time.Now
		}
		if p.PinnedFor == 0 {
			p.PinnedFor = time.Hour
		}
		if p.Dial == nil {
			p.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				d := net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
				if p.Source4 != nil {
					if ap, err := netip.ParseAddrPort(addr); err == nil && ap.Addr().Unmap().Is4() {
						if s := p.Source4(); s.Is4() {
							d.LocalAddr = &net.TCPAddr{IP: s.AsSlice()}
						}
					}
				}
				return d.DialContext(ctx, network, addr)
			}
		}
		if p.Destination == nil {
			p.Destination = func(c net.Conn) netip.AddrPort {
				if d, err := OriginalDst(c); err == nil {
					return d
				}
				return addrPort(c.LocalAddr())
			}
		}
	})
}

// Serve accepts client connections on l until it fails or ctx ends.
func (p *Proxy) Serve(ctx context.Context, l net.Listener) error {
	p.init()
	go func() { <-ctx.Done(); _ = l.Close() }()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return err
		}
		select {
		case p.sem <- struct{}{}:
		default:
			p.Refused.Add(1)
			_ = c.Close()
			continue
		}
		go func() {
			defer func() { <-p.sem }()
			p.Handle(ctx, c)
		}()
	}
}

func addrPort(a net.Addr) netip.AddrPort {
	if t, ok := a.(*net.TCPAddr); ok {
		ap := t.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}

func (p *Proxy) log(r Record) {
	if p.Log != nil {
		r.Time = p.Now()
		p.Log(r)
	}
}

// Handle serves one client connection and closes it.
func (p *Proxy) Handle(ctx context.Context, c net.Conn) {
	p.init()
	p.Active.Add(1)
	defer p.Active.Add(-1)
	defer func() { _ = c.Close() }()
	client, server := addrPort(c.RemoteAddr()), p.Destination(c)
	h, conn, err := PeekHello(c, helloTimeout)
	if err != nil {
		// Not TLS on an inspected port: passed through (the firewall, IDS and DPI still see
		// it), and logged.
		p.log(Record{Client: client, Server: server, Action: Bypass, Reason: "not TLS"})
		p.splice(ctx, conn, server)
		return
	}
	d := p.Policy.Connection(client, server, h)
	if d.Action == Decrypt && h.ECH {
		// The real name is encrypted: a certificate for the outer name would fail.
		d = Decision{Action: Bypass, Reason: "encrypted client hello"}
	}
	if d.Action == Decrypt && p.isPinned(client.Addr(), h.ServerName) {
		d = Decision{Action: Bypass, Reason: "pinned: the client refused the inspection certificate"}
	}
	switch d.Action {
	case Bypass:
		p.log(Record{Client: client, Server: server, SNI: h.ServerName, Action: Bypass, Reason: d.Reason, Category: d.Category})
		p.splice(ctx, conn, server)
	case Block:
		p.log(Record{Client: client, Server: server, SNI: h.ServerName, Action: Block, Reason: d.Reason, Category: d.Category})
		p.blockPage(conn, h, d)
	default:
		p.decrypt(ctx, conn, client, server, h)
	}
}

func (p *Proxy) isPinned(client netip.Addr, sni string) bool {
	if sni == "" {
		return false
	}
	p.pinMu.Lock()
	defer p.pinMu.Unlock()
	until, ok := p.pinned[pinKey{client, strings.ToLower(sni)}]
	if ok && p.Now().After(until) {
		delete(p.pinned, pinKey{client, strings.ToLower(sni)})
		return false
	}
	return ok
}

func (p *Proxy) pin(client netip.Addr, sni string) {
	if sni == "" {
		return
	}
	p.pinMu.Lock()
	defer p.pinMu.Unlock()
	if len(p.pinned) > 100000 {
		now := p.Now()
		for k, t := range p.pinned {
			if now.After(t) {
				delete(p.pinned, k)
			}
		}
	}
	p.pinned[pinKey{client, strings.ToLower(sni)}] = p.Now().Add(p.PinnedFor)
}

// splice passes the connection to the server unchanged.
func (p *Proxy) splice(ctx context.Context, client net.Conn, server netip.AddrPort) {
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	up, err := p.Dial(dctx, "tcp", server.String())
	cancel()
	if err != nil {
		return
	}
	defer func() { _ = up.Close() }()
	pipe(client, up)
}

func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
}

// upstreamConfig verifies the server by the name the client asked for (or its address).
func (p *Proxy) upstreamConfig(h *Hello, server netip.AddrPort, alpn []string) *tls.Config {
	name := h.ServerName
	if name == "" {
		name = server.Addr().String()
	}
	return &tls.Config{ServerName: name, RootCAs: p.Roots, NextProtos: alpn, MinVersion: tls.VersionTLS12}
}

// clientALPN keeps the protocols the proxy speaks, in the client's order.
func clientALPN(offered []string) []string {
	var out []string
	for _, a := range offered {
		if a == "h2" || a == "http/1.1" {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		out = []string{"http/1.1"}
	}
	return out
}

func (p *Proxy) decrypt(ctx context.Context, conn net.Conn, client, server netip.AddrPort, h *Hello) {
	alpn := clientALPN(h.ALPN)
	cfg := p.upstreamConfig(h, server, alpn)
	dial := func(ctx context.Context) (*tls.Conn, error) {
		dctx, cancel := context.WithTimeout(ctx, dialTimeout+handshakeTimeout)
		defer cancel()
		raw, err := p.Dial(dctx, "tcp", server.String())
		if err != nil {
			return nil, err
		}
		tc := tls.Client(raw, cfg.Clone())
		if err := tc.HandshakeContext(dctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return tc, nil
	}
	up, err := dial(ctx)
	if err != nil {
		var verr *tls.CertificateVerificationError
		reason := "server unreachable"
		if errors.As(err, &verr) {
			// Never re-sign a certificate the client would have refused itself.
			reason = "server certificate not valid: " + verr.Err.Error()
		}
		d := Decision{Action: Block, Reason: reason}
		p.log(Record{Client: client, Server: server, SNI: h.ServerName, Action: Block, Reason: reason})
		p.blockPage(conn, h, d)
		return
	}
	st := up.ConnectionState()
	leaf, err := p.Minter.Leaf(h.ServerName, st.PeerCertificates[0])
	if err != nil {
		_ = up.Close()
		p.Logger.Warn("tls inspection: minting a certificate failed", "sni", h.ServerName, "err", err)
		return
	}
	proto := st.NegotiatedProtocol
	if proto == "" {
		proto = "http/1.1"
	}
	tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*leaf}, NextProtos: []string{proto}, MinVersion: tls.VersionTLS12})
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err = tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		_ = up.Close()
		if strings.Contains(err.Error(), "remote error") {
			// The client refused the certificate: an app that pins its server's key, or a client
			// without the inspection CA. Its connections to this name pass through for a while.
			p.pin(client.Addr(), h.ServerName)
			p.log(Record{Client: client, Server: server, SNI: h.ServerName, Action: Bypass, Reason: "the client refused the inspection certificate: " + err.Error()})
		}
		return
	}
	p.log(Record{Client: client, Server: server, SNI: h.ServerName, Action: Decrypt})
	first := make(chan *tls.Conn, 1)
	first <- up
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			select {
			case c := <-first:
				return c, nil
			default:
				return dial(ctx)
			}
		},
		ForceAttemptHTTP2:     proto == "h2",
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	if proto != "h2" {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	defer tr.CloseIdleConnections()
	defer func() {
		select {
		case c := <-first:
			_ = c.Close()
		default:
		}
	}()
	cs := p.Copy.Stream(client, server)
	defer cs.Close()
	srv := &http.Server{
		Handler:           p.handler(client, server, h, tr, cs),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(p.Logger.Handler(), slog.LevelDebug),
	}
	if proto == "h2" {
		srv.Protocols = new(http.Protocols)
		srv.Protocols.SetHTTP2(true)
		srv.Protocols.SetHTTP1(true)
	}
	serveOne(srv, tc)
}

// handler checks each request against the policy, forwards it and logs it, and copies what it
// forwarded to cs (nil: no copy).
func (p *Proxy) handler(client, server netip.AddrPort, h *Hello, tr http.RoundTripper, cs *CopyStream) http.Handler {
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme = "https"
			r.Out.URL.Host = r.In.Host
			r.Out.Host = r.In.Host
		},
		Transport: tr,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := Record{Client: client, Server: server, SNI: h.ServerName, Method: r.Method, URL: "https://" + r.Host + r.URL.RequestURI()}
		// The request must be for the server the connection reached: a different host (domain
		// fronting) is judged by its own name, and logged as such.
		d := p.Policy.Request(client, r)
		rec.Action, rec.Reason, rec.Category = d.Action, d.Reason, d.Category
		if d.Action == Block {
			rec.Status = http.StatusForbidden
			p.log(rec)
			writeBlock(w, r.Host, d)
			return
		}
		cw := &countWriter{ResponseWriter: w}
		if cs != nil {
			cw.copy = newExchangeCopy(cs, r)
			defer cw.copy.emit()
		}
		rp.ServeHTTP(cw, r)
		cw.copy.drainRequest(w)
		rec.Status, rec.Bytes = cw.status, cw.n
		if rec.Status == 0 {
			rec.Status = http.StatusOK
		}
		p.log(rec)
	})
}

// blockPage completes the TLS handshake with a certificate for the asked name and answers every
// request with the block page: the user sees why, not a connection error.
func (p *Proxy) blockPage(conn net.Conn, h *Hello, d Decision) {
	name := h.ServerName
	if name == "" {
		return
	}
	leaf, err := p.Minter.Leaf(name, nil)
	if err != nil {
		return
	}
	tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*leaf}, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		return
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writeBlock(w, name, d) }),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       10 * time.Second,
		ErrorLog:          slog.NewLogLogger(p.Logger.Handler(), slog.LevelDebug),
	}
	serveOne(srv, tc)
}

func writeBlock(w http.ResponseWriter, host string, d Decision) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	why := d.Reason
	if d.Category != "" {
		why = "category " + d.Category
	}
	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>Blocked</title></head>`+
		`<body style="font-family:sans-serif;max-width:40em;margin:4em auto"><h1>This site is blocked</h1>`+
		`<p>%s was blocked by the network's firewall (%s).</p><p>Ask your network administrator if you need it.</p></body></html>`,
		html.EscapeString(host), html.EscapeString(why))
}

type countWriter struct {
	http.ResponseWriter
	status int
	n      int64
	copy   *exchangeCopy // nil: not copied
}

func (c *countWriter) WriteHeader(s int) {
	if c.status == 0 {
		c.status = s
	}
	c.copy.header(s, c.Header())
	c.ResponseWriter.WriteHeader(s)
}

func (c *countWriter) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	c.copy.header(http.StatusOK, c.Header())
	n, err := c.ResponseWriter.Write(b)
	c.n += int64(n)
	c.copy.body(b[:n])
	return n, err
}

// Flush keeps streaming responses (server-sent events) flowing.
func (c *countWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the connection (WebSocket upgrades).
func (c *countWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// oneConnListener hands out one connection, then blocks until the server says it closed or was
// taken over (a WebSocket upgrade).
type oneConnListener struct {
	c    net.Conn
	once sync.Once
	end  sync.Once
	done chan struct{}
}

func newOneConnListener(c net.Conn) *oneConnListener {
	return &oneConnListener{c: c, done: make(chan struct{})}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.c })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

// state is the server's ConnState hook.
func (l *oneConnListener) state(_ net.Conn, st http.ConnState) {
	if st == http.StateClosed || st == http.StateHijacked {
		l.end.Do(func() { close(l.done) })
	}
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.c.LocalAddr() }

// serveOne serves HTTP on one decrypted connection and returns when it is done, handlers that
// took the connection over included.
func serveOne(srv *http.Server, c net.Conn) {
	l := newOneConnListener(c)
	var wg sync.WaitGroup
	h := srv.Handler
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wg.Add(1)
		defer wg.Done()
		h.ServeHTTP(w, r)
	})
	srv.ConnState = l.state
	_ = srv.Serve(l)
	wg.Wait()
}
