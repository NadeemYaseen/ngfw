// Package radclient checks a user's password against external RADIUS servers (RFC 2865, PAP)
// for the captive portal (ADR-0112 §1). Every request carries a Message-Authenticator (RFC
// 3579), and every answer must carry a valid one besides the Response Authenticator: the
// BlastRADIUS mitigation (CVE-2024-3596), which forged answers without it cannot pass.
package radclient

import (
	"context"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // RFC 2865 defines the authenticators and PAP hiding with MD5
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// Server is one RADIUS authentication server.
type Server struct {
	Addr   netip.AddrPort
	Secret []byte
}

// Request is one login to check.
type Request struct {
	User     string
	Password string
	// NASIdentifier names the appliance (its host name).
	NASIdentifier string
	// CallingStation is the client's MAC address (Calling-Station-Id), if known.
	CallingStation string
	// Framed is the client's address (Framed-IP-Address, IPv4 only).
	Framed netip.Addr
}

// Errors of Authenticate.
var (
	// ErrRejected: a server answered Access-Reject (wrong password, unknown user).
	ErrRejected = errors.New("radius: access rejected")
	// ErrNoAnswer: no server gave a valid answer.
	ErrNoAnswer = errors.New("radius: no server answered")
	// ErrChallenge: a server asked for more (Access-Challenge), which PAP logins do not support.
	ErrChallenge = errors.New("radius: the server asked for a challenge response")
)

const (
	codeAccessRequest   = 1
	codeAccessAccept    = 2
	codeAccessReject    = 3
	codeAccessChallenge = 11

	attrUserName         = 1
	attrUserPassword     = 2
	attrNASIPAddress     = 4
	attrServiceType      = 6
	attrFramedIPAddress  = 8
	attrCallingStationID = 31
	attrNASIdentifier    = 32
	attrMessageAuth      = 80

	serviceLogin = 1
)

// Client sends requests; Dial and Timeout may be replaced in tests.
type Client struct {
	// Dial opens the UDP socket to a server (default: net.Dialer in the agent's namespace).
	Dial func(ctx context.Context, addr string) (net.Conn, error)
	// Timeout per try (default 3 s); each server is tried Tries times (default 2).
	Timeout time.Duration
	Tries   int
}

// Authenticate asks the servers in order; the first valid answer decides. A server that does
// not answer passes the question to the next.
func (c *Client) Authenticate(ctx context.Context, servers []Server, r Request) error {
	if len(r.User) == 0 || len(r.User) > 253 || len(r.Password) == 0 || len(r.Password) > 128 {
		return ErrRejected
	}
	for _, s := range servers {
		err := c.ask(ctx, s, r)
		if errors.Is(err, ErrNoAnswer) {
			continue
		}
		return err
	}
	return ErrNoAnswer
}

func (c *Client) ask(ctx context.Context, s Server, r Request) error {
	timeout, tries := c.Timeout, c.Tries
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if tries <= 0 {
		tries = 2
	}
	dial := c.Dial
	if dial == nil {
		dial = func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", addr)
		}
	}
	conn, err := dial(ctx, s.Addr.String())
	if err != nil {
		return ErrNoAnswer
	}
	defer conn.Close()
	req, auth, err := Encode(r, s.Secret, conn.LocalAddr())
	if err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for try := 0; try < tries && ctx.Err() == nil; try++ {
		if _, err := conn.Write(req); err != nil {
			return ErrNoAnswer
		}
		deadline := time.Now().Add(timeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = conn.SetReadDeadline(deadline)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				break // timeout: the next try
			}
			code, ok := Verify(buf[:n], req[1], auth, s.Secret)
			if !ok {
				continue // not the answer, or forged: keep waiting
			}
			switch code {
			case codeAccessAccept:
				return nil
			case codeAccessReject:
				return ErrRejected
			case codeAccessChallenge:
				return ErrChallenge
			}
		}
	}
	return ErrNoAnswer
}

// Encode builds an Access-Request with a random identifier and Request Authenticator.
func Encode(r Request, secret []byte, local net.Addr) (pkt []byte, auth [16]byte, err error) {
	var id [1]byte
	if _, err = rand.Read(id[:]); err != nil {
		return nil, auth, err
	}
	if _, err = rand.Read(auth[:]); err != nil {
		return nil, auth, err
	}
	b := []byte{codeAccessRequest, id[0], 0, 0}
	b = append(b, auth[:]...)
	add := func(t byte, v []byte) {
		b = append(b, t, byte(len(v)+2))
		b = append(b, v...)
	}
	// Message-Authenticator first (draft-ietf-radext-deprecating-radius: before any other).
	maOff := len(b) + 2
	add(attrMessageAuth, make([]byte, 16))
	add(attrUserName, []byte(r.User))
	add(attrUserPassword, hidePassword([]byte(r.Password), auth, secret))
	add(attrServiceType, binary.BigEndian.AppendUint32(nil, serviceLogin))
	nas := r.NASIdentifier
	if nas == "" {
		nas = "gencore"
	}
	if len(nas) > 253 {
		nas = nas[:253]
	}
	add(attrNASIdentifier, []byte(nas))
	if u, ok := local.(*net.UDPAddr); ok {
		if a, ok := netip.AddrFromSlice(u.IP); ok && a.Unmap().Is4() {
			v := a.Unmap().As4()
			add(attrNASIPAddress, v[:])
		}
	}
	if r.CallingStation != "" && len(r.CallingStation) <= 253 {
		add(attrCallingStationID, []byte(r.CallingStation))
	}
	if r.Framed.Unmap().Is4() {
		v := r.Framed.Unmap().As4()
		add(attrFramedIPAddress, v[:])
	}
	if len(b) > 4096 {
		return nil, auth, fmt.Errorf("radius: request too long")
	}
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	m := hmac.New(md5.New, secret)
	m.Write(b)
	copy(b[maOff:maOff+16], m.Sum(nil))
	return b, auth, nil
}

// hidePassword is RFC 2865 §5.2: the password padded to 16 octets, XORed with
// MD5(secret + previous block), the first block chained to the Request Authenticator.
func hidePassword(pw []byte, auth [16]byte, secret []byte) []byte {
	n := (len(pw) + 15) / 16 * 16
	out := make([]byte, n)
	copy(out, pw)
	prev := auth[:]
	for i := 0; i < n; i += 16 {
		h := md5.New() //nolint:gosec // RFC 2865
		h.Write(secret)
		h.Write(prev)
		x := h.Sum(nil)
		for j := 0; j < 16; j++ {
			out[i+j] ^= x[j]
		}
		prev = out[i : i+16]
	}
	return out
}

// Verify checks an answer to the request with identifier id and authenticator auth: its
// length, the Response Authenticator, and a Message-Authenticator that must be present and
// valid. It returns the answer's code.
func Verify(b []byte, id byte, auth [16]byte, secret []byte) (code byte, ok bool) {
	if len(b) < 20 || b[1] != id {
		return 0, false
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if n < 20 || n > len(b) {
		return 0, false
	}
	b = b[:n]
	h := md5.New() //nolint:gosec // RFC 2865
	h.Write(b[:4])
	h.Write(auth[:])
	h.Write(b[20:])
	h.Write(secret)
	if !hmac.Equal(h.Sum(nil), b[4:20]) {
		return 0, false
	}
	// Message-Authenticator: HMAC-MD5 over the packet with the Request Authenticator in place of
	// the Response Authenticator and the attribute's value zeroed (RFC 3579 §3.2).
	maOff := -1
	for i := 20; i < n; {
		if i+2 > n || b[i+1] < 2 || i+int(b[i+1]) > n {
			return 0, false
		}
		if b[i] == attrMessageAuth {
			if b[i+1] != 18 || maOff >= 0 {
				return 0, false
			}
			maOff = i + 2
		}
		i += int(b[i+1])
	}
	if maOff < 0 {
		return 0, false
	}
	c := append([]byte(nil), b...)
	copy(c[4:20], auth[:])
	got := append([]byte(nil), c[maOff:maOff+16]...)
	clear(c[maOff : maOff+16])
	m := hmac.New(md5.New, secret)
	m.Write(c)
	if !hmac.Equal(m.Sum(nil), got) {
		return 0, false
	}
	return b[0], true
}
