package radclient

import (
	"context"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // RFC 2865
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// answer builds a reply to req; withMA adds a valid Message-Authenticator.
func answer(req []byte, code byte, secret []byte, withMA bool) []byte {
	b := []byte{code, req[1], 0, 0}
	b = append(b, make([]byte, 16)...)
	maOff := -1
	if withMA {
		maOff = len(b) + 2
		b = append(b, attrMessageAuth, 18)
		b = append(b, make([]byte, 16)...)
	}
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	if withMA {
		c := append([]byte(nil), b...)
		copy(c[4:20], req[4:20])
		m := hmac.New(md5.New, secret)
		m.Write(c)
		copy(b[maOff:], m.Sum(nil))
	}
	h := md5.New() //nolint:gosec // RFC 2865
	h.Write(b[:4])
	h.Write(req[4:20])
	h.Write(b[20:])
	h.Write(secret)
	copy(b[4:20], h.Sum(nil))
	return b
}

// fakeServer accepts alice/s3cret and rejects others; it checks the request's
// Message-Authenticator and recovers the PAP password as a real server does.
func fakeServer(t *testing.T, secret []byte, forgeFirst bool) netip.AddrPort {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			var user, hidden []byte
			maOK := false
			for i := 20; i+2 <= n; i += int(req[i+1]) {
				v := req[i+2 : i+int(req[i+1])]
				switch req[i] {
				case attrUserName:
					user = v
				case attrUserPassword:
					hidden = v
				case attrMessageAuth:
					cp := append([]byte(nil), req...)
					clear(cp[i+2 : i+18])
					m := hmac.New(md5.New, secret)
					m.Write(cp)
					maOK = hmac.Equal(m.Sum(nil), v)
				}
			}
			var auth [16]byte
			copy(auth[:], req[4:20])
			// Un-hide (RFC 2865 §5.2): each block XOR MD5(secret + previous cipher block).
			plain := make([]byte, len(hidden))
			prev := auth[:]
			for k := 0; k < len(hidden); k += 16 {
				h := md5.New() //nolint:gosec // RFC 2865
				h.Write(secret)
				h.Write(prev)
				x := h.Sum(nil)
				for j := 0; j < 16; j++ {
					plain[k+j] = hidden[k+j] ^ x[j]
				}
				prev = hidden[k : k+16]
			}
			for len(plain) > 0 && plain[len(plain)-1] == 0 {
				plain = plain[:len(plain)-1]
			}
			if forgeFirst {
				// A forged Accept without Message-Authenticator (BlastRADIUS): must be ignored.
				_, _ = c.WriteToUDP(answer(req, codeAccessAccept, secret, false), from)
			}
			code := byte(codeAccessReject)
			if maOK && string(user) == "alice" && string(plain) == "s3cret" {
				code = codeAccessAccept
			}
			_, _ = c.WriteToUDP(answer(req, code, secret, true), from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

func TestAuthenticate(t *testing.T) {
	secret := []byte("testing123")
	ctx := context.Background()
	cl := &Client{Timeout: 300 * time.Millisecond, Tries: 1}
	srv := []Server{{Addr: fakeServer(t, secret, false), Secret: secret}}
	if err := cl.Authenticate(ctx, srv, Request{User: "alice", Password: "s3cret"}); err != nil {
		t.Fatalf("right password: %v", err)
	}
	if err := cl.Authenticate(ctx, srv, Request{User: "alice", Password: "wrong-and-longer-than-16"}); !errors.Is(err, ErrRejected) {
		t.Fatalf("wrong password: %v", err)
	}
	// A wrong shared secret: the answers fail the authenticators, so it counts as no answer.
	if err := cl.Authenticate(ctx, []Server{{Addr: srv[0].Addr, Secret: []byte("other")}}, Request{User: "alice", Password: "s3cret"}); !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("wrong secret: %v", err)
	}
	// A forged Accept without Message-Authenticator arrives first and is ignored: the real
	// Reject decides.
	forged := []Server{{Addr: fakeServer(t, secret, true), Secret: secret}}
	if err := cl.Authenticate(ctx, forged, Request{User: "bob", Password: "x"}); !errors.Is(err, ErrRejected) {
		t.Fatalf("forged accept: %v", err)
	}
	// A dead first server: the second answers.
	dead := netip.MustParseAddrPort("127.0.0.1:9")
	if err := cl.Authenticate(ctx, append([]Server{{Addr: dead, Secret: secret}}, srv...), Request{User: "alice", Password: "s3cret"}); err != nil {
		t.Fatalf("failover: %v", err)
	}
}

func FuzzRADIUSReply(f *testing.F) {
	secret := []byte("s")
	var auth [16]byte
	req := append([]byte{codeAccessRequest, 7, 0, 20}, auth[:]...)
	f.Add(answer(req, codeAccessAccept, secret, true))
	f.Add(answer(req, codeAccessReject, secret, false))
	f.Fuzz(func(t *testing.T, b []byte) {
		code, ok := Verify(b, 7, auth, secret)
		if ok && code != b[0] {
			t.Fatal("code mismatch")
		}
	})
}
