package pppoesrv

import (
	"crypto/des"  //nolint:gosec // RFC 2759 defines the MS-CHAPv2 response with DES
	"crypto/sha1" //nolint:gosec // RFC 2759 defines the challenge hash with SHA-1
	"crypto/subtle"
	"encoding/hex"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // RFC 2759: the NT password hash is MD4
)

// MS-CHAPv2 (RFC 2759) for the PPPoE server's RADIUS (ADR-0092 §3). pppd's radius plugin sends
// the authenticator's challenge and the peer's response; the agent checks the response with the
// user's password and returns the authenticator response the peer checks in turn.

// ntPasswordHash is MD4 of the UTF-16LE password (RFC 2759 §8.3).
func ntPasswordHash(password string) []byte {
	u := utf16.Encode([]rune(password))
	b := make([]byte, 0, 2*len(u))
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	h := md4.New()
	h.Write(b)
	return h.Sum(nil)
}

// challengeHash is the first 8 bytes of SHA-1(peer challenge, authenticator challenge, user)
// (RFC 2759 §8.2). The user name is without a domain.
func challengeHash(peer, auth []byte, user string) []byte {
	if i := strings.LastIndexByte(user, '\\'); i >= 0 {
		user = user[i+1:]
	}
	h := sha1.New() //nolint:gosec // RFC 2759
	h.Write(peer)
	h.Write(auth)
	h.Write([]byte(user))
	return h.Sum(nil)[:8]
}

// desKey spreads 7 key bytes over 8, leaving the parity bits clear (RFC 2759 §8.6).
func desKey(k []byte) []byte {
	out := make([]byte, 8)
	out[0] = k[0]
	out[1] = k[0]<<7 | k[1]>>1
	out[2] = k[1]<<6 | k[2]>>2
	out[3] = k[2]<<5 | k[3]>>3
	out[4] = k[3]<<4 | k[4]>>4
	out[5] = k[4]<<3 | k[5]>>5
	out[6] = k[5]<<2 | k[6]>>6
	out[7] = k[6] << 1
	return out
}

// challengeResponse encrypts the challenge with three DES keys from the zero-padded hash
// (RFC 2759 §8.5).
func challengeResponse(challenge, hash []byte) []byte {
	z := make([]byte, 21)
	copy(z, hash)
	out := make([]byte, 0, 24)
	for i := 0; i < 3; i++ {
		c, _ := des.NewCipher(desKey(z[7*i : 7*i+7])) //nolint:gosec // RFC 2759
		block := make([]byte, 8)
		c.Encrypt(block, challenge)
		out = append(out, block...)
	}
	return out
}

// ntResponse is the peer's expected NT-Response (RFC 2759 §8.1).
func ntResponse(auth, peer []byte, user, password string) []byte {
	return challengeResponse(challengeHash(peer, auth, user), ntPasswordHash(password))
}

var (
	magic1 = []byte("Magic server to client signing constant")
	magic2 = []byte("Pad to make it do more than one iteration")
)

// authenticatorResponse is the "S=" string proving the authenticator knows the password
// (RFC 2759 §8.7).
func authenticatorResponse(password string, nt, peer, auth []byte, user string) string {
	h := md4.New()
	h.Write(ntPasswordHash(password))
	hashHash := h.Sum(nil)
	d := sha1.New() //nolint:gosec // RFC 2759
	d.Write(hashHash)
	d.Write(nt)
	d.Write(magic1)
	digest := d.Sum(nil)
	d = sha1.New() //nolint:gosec // RFC 2759
	d.Write(digest)
	d.Write(challengeHash(peer, auth, user))
	d.Write(magic2)
	return "S=" + strings.ToUpper(hex.EncodeToString(d.Sum(nil)))
}

// verifyMSCHAPv2 checks a peer's MS-CHAP2-Response (ident, flags, 16-byte peer challenge, 8
// reserved, 24-byte NT-Response) against the authenticator challenge and returns the
// MS-CHAP2-Success value (ident, then "S=" and 40 hex digits).
func verifyMSCHAPv2(auth, resp []byte, user, password string) ([]byte, bool) {
	if len(auth) != 16 || len(resp) != 50 {
		return nil, false
	}
	ident, peer, nt := resp[0], resp[2:18], resp[26:50]
	want := ntResponse(auth, peer, user, password)
	if subtle.ConstantTimeCompare(want, nt) != 1 {
		return nil, false
	}
	return append([]byte{ident}, authenticatorResponse(password, nt, peer, auth, user)...), true
}
