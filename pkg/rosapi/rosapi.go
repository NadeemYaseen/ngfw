// Package rosapi is a small client of the MikroTik RouterOS API (ADR-0183 §10): it signs in and
// runs commands that print. The protocol is documented by MikroTik; sign-in is that of RouterOS
// 6.43 and later, which sends the password, so the API should be reached over TLS (api-ssl) or a
// management network.
package rosapi

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Options say where the router is.
type Options struct {
	Addr     string // host:port
	TLS      bool
	User     string
	Password string
	// Pin is the SHA-256 of the router's certificate; "" accepts any and Client.Pin tells which.
	Pin     string
	Timeout time.Duration // of the whole session; default 30 s
}

// Client is a signed-in session.
type Client struct {
	c net.Conn
	r *bufio.Reader
	// Pin is the SHA-256 of the certificate the router showed.
	Pin string
}

// Errors of Dial and Print.
var (
	ErrCertificate = errors.New("the router shows another certificate than before")
	errProtocol    = errors.New("the router's answer is not the RouterOS API")
)

const (
	maxWord = 1 << 20
	maxRows = 500000
)

// Dial connects and signs in.
func Dial(ctx context.Context, o Options) (*Client, error) {
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Second
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	nc, err := d.DialContext(ctx, "tcp", o.Addr)
	if err != nil {
		return nil, err
	}
	_ = nc.SetDeadline(time.Now().Add(o.Timeout))
	c := &Client{c: nc}
	if o.TLS {
		// Routers have self-signed certificates: the certificate itself is pinned instead.
		tc := tls.Client(nc, &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}) // #nosec G402 -- verified by the pin below
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = nc.Close()
			return nil, fmt.Errorf("TLS: %w (the api-ssl service needs a certificate)", err)
		}
		sum := sha256.Sum256(tc.ConnectionState().PeerCertificates[0].Raw)
		c.Pin, c.c = hex.EncodeToString(sum[:]), tc
		if o.Pin != "" && o.Pin != c.Pin {
			_ = nc.Close()
			return nil, ErrCertificate
		}
	}
	c.r = bufio.NewReaderSize(c.c, 64<<10)
	if _, err := c.run("/login", "=name="+o.User, "=password="+o.Password); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("sign-in: %w", err)
	}
	return c, nil
}

// Close ends the session.
func (c *Client) Close() error { return c.c.Close() }

// Print runs a print command, such as /ppp/active, and returns its rows with the named
// properties (all when none is named).
func (c *Client) Print(path string, props ...string) ([]map[string]string, error) {
	words := []string{path + "/print"}
	if len(props) > 0 {
		words = append(words, "=.proplist="+strings.Join(props, ","))
	}
	return c.run(words...)
}

func (c *Client) run(words ...string) ([]map[string]string, error) {
	var b []byte
	for _, w := range words {
		b = append(appendLen(b, len(w)), w...)
	}
	if _, err := c.c.Write(append(b, 0)); err != nil {
		return nil, err
	}
	var rows []map[string]string
	var failed error
	for {
		s, err := c.sentence()
		if err != nil {
			return nil, err
		}
		if len(s) == 0 {
			continue
		}
		v := map[string]string{}
		for _, w := range s[1:] {
			if k, x, ok := strings.Cut(strings.TrimPrefix(w, "="), "="); ok && w[0] == '=' {
				v[k] = x
			}
		}
		switch s[0] {
		case "!re":
			if len(rows) >= maxRows {
				return nil, errors.New("the router sent too many rows")
			}
			rows = append(rows, v)
		case "!trap":
			failed = errors.New(v["message"])
		case "!fatal":
			return nil, errors.New(strings.Join(s[1:], " "))
		case "!done":
			if _, old := v["ret"]; old && words[0] == "/login" {
				return nil, errors.New("RouterOS before 6.43 is not supported")
			}
			return rows, failed
		case "!empty":
		default:
			return nil, errProtocol
		}
	}
}

func (c *Client) sentence() ([]string, error) {
	var out []string
	for {
		n, err := readLen(c.r)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return out, nil
		}
		if n > maxWord || len(out) > 1000 {
			return nil, errProtocol
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(c.r, b); err != nil {
			return nil, err
		}
		out = append(out, string(b))
	}
}

// appendLen encodes a word's length: one to five bytes, the first says how many.
func appendLen(b []byte, n int) []byte {
	switch {
	case n < 0x80:
		return append(b, byte(n))
	case n < 0x4000:
		return append(b, byte(n>>8)|0x80, byte(n))
	case n < 0x200000:
		return append(b, byte(n>>16)|0xC0, byte(n>>8), byte(n))
	case n < 0x10000000:
		return append(b, byte(n>>24)|0xE0, byte(n>>16), byte(n>>8), byte(n))
	}
	return append(b, 0xF0, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}

func readLen(r *bufio.Reader) (int, error) {
	f, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	n, more := int(f), 0
	switch {
	case f < 0x80:
	case f < 0xC0:
		n, more = int(f&0x3F), 1
	case f < 0xE0:
		n, more = int(f&0x1F), 2
	case f < 0xF0:
		n, more = int(f&0x0F), 3
	case f == 0xF0:
		n, more = 0, 4
	default:
		return 0, errProtocol
	}
	for range more {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		n = n<<8 | int(b)
	}
	return n, nil
}

// Duration reads RouterOS times such as 1w2d03:04:05, 3d4h5m6s or 04:05:06.
func Duration(s string) (time.Duration, bool) {
	var d time.Duration
	unit := map[byte]time.Duration{'w': 7 * 24 * time.Hour, 'd': 24 * time.Hour, 'h': time.Hour, 'm': time.Minute, 's': time.Second}
	n, digits := 0, 0
	var clock []int
	for i := range len(s) {
		ch := s[i]
		switch {
		case ch >= '0' && ch <= '9':
			if digits++; digits > 9 {
				return 0, false
			}
			n = n*10 + int(ch-'0')
			continue
		case digits == 0:
			return 0, false
		case ch == ':':
			clock = append(clock, n)
		case ch == 'm' && i+1 < len(s) && s[i+1] == 's':
			return d, s[i+2:] == "" // milliseconds do not matter
		case unit[ch] != 0:
			d += time.Duration(n) * unit[ch]
		default:
			return 0, false
		}
		n, digits = 0, 0
	}
	if len(clock) > 0 {
		if digits == 0 || len(clock) > 2 {
			return 0, false
		}
		f := 0
		for _, v := range append(clock, n) {
			f = f*60 + v
		}
		if len(clock) == 1 { // mm:ss does not occur; hh:mm
			f *= 60
		}
		return d + time.Duration(f)*time.Second, true
	}
	return d, s != "" && digits == 0
}
