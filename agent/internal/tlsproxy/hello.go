package tlsproxy

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"time"
)

// Hello is what the client's ClientHello says, read before anything is decided.
type Hello struct {
	// ServerName is the SNI (empty: none, as with a bare IP address).
	ServerName string
	// ALPN lists the application protocols the client offers (h2, http/1.1).
	ALPN []string
	// ECH: the client sent an Encrypted Client Hello; the outer name is not the real one.
	ECH bool
}

// maxHello bounds the bytes read for a ClientHello (a post-quantum key share makes it about
// 1.8 KB; this leaves room for large extension sets).
const maxHello = 64 << 10

var errHelloRead = errors.New("client hello read")

// PeekHello reads the client's ClientHello with Go's own parser (no hand-written TLS parsing)
// and stops the handshake there. It returns the hello and a connection that replays every byte
// read, so the caller can still decrypt it or pass it through unchanged. A client that sends
// something other than a TLS handshake gets an error, with the replaying connection all the same
// (to pass it through).
func PeekHello(c net.Conn, timeout time.Duration) (*Hello, net.Conn, error) {
	rec := &recordConn{Conn: c, max: maxHello}
	var hello *Hello
	srv := tls.Server(rec, &tls.Config{
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			hello = &Hello{ServerName: chi.ServerName, ALPN: append([]string(nil), chi.SupportedProtos...)}
			for _, e := range chi.Extensions {
				if e == 0xfe0d { // encrypted_client_hello
					hello.ECH = true
				}
			}
			return nil, errHelloRead
		},
	})
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	err := srv.Handshake()
	_ = c.SetReadDeadline(time.Time{})
	replay := &replayConn{Conn: c, r: io.MultiReader(bytes.NewReader(rec.buf.Bytes()), c)}
	if hello == nil {
		if err == nil {
			err = errors.New("no client hello")
		}
		return nil, replay, err
	}
	return hello, replay, nil
}

// recordConn keeps what is read and swallows what is written (the TLS stack's alert after the
// hello is refused must not reach the client).
type recordConn struct {
	net.Conn
	buf bytes.Buffer
	max int
}

func (r *recordConn) Read(p []byte) (int, error) {
	if r.buf.Len() >= r.max {
		return 0, errors.New("client hello too large")
	}
	if len(p) > r.max-r.buf.Len() {
		p = p[:r.max-r.buf.Len()]
	}
	n, err := r.Conn.Read(p)
	r.buf.Write(p[:n])
	return n, err
}

func (r *recordConn) Write(p []byte) (int, error) { return len(p), nil }

// replayConn reads the recorded bytes first, then the connection.
type replayConn struct {
	net.Conn
	r io.Reader
}

// NetConn returns the client's connection.
func (r *replayConn) NetConn() net.Conn { return r.Conn }

func (r *replayConn) Read(p []byte) (int, error) { return r.r.Read(p) }

// CloseWrite half-closes the underlying TCP connection when it can.
func (r *replayConn) CloseWrite() error {
	if cw, ok := r.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
