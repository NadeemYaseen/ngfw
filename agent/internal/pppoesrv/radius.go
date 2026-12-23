package pppoesrv

import (
	"crypto/md5" //nolint:gosec // RFC 2865 defines the authenticators and CHAP with MD5
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"net/netip"
)

// A small RADIUS (RFC 2865/2866) codec for pppd's radius plugin, which is the only client: it
// runs on the appliance and reaches the agent on the data-plane namespace's loopback.

// RADIUS codes.
const (
	codeAccessRequest      = 1
	codeAccessAccept       = 2
	codeAccessReject       = 3
	codeAccountingRequest  = 4
	codeAccountingResponse = 5
)

// Attributes (RFC 2865, 2866, 2869; Microsoft's RFC 2548).
const (
	attrUserName         = 1
	attrUserPassword     = 2
	attrCHAPPassword     = 3
	attrFramedIPAddress  = 8
	attrReplyMessage     = 18
	attrVendorSpecific   = 26
	attrSessionTimeout   = 27
	attrCallingStationID = 31
	attrAcctStatusType   = 40
	attrAcctSessionID    = 44
	attrCHAPChallenge    = 60

	vendorMicrosoft      = 311
	msCHAPError          = 2
	msCHAPChallenge      = 11
	msCHAP2Response      = 25
	msCHAP2Success       = 26
	msPrimaryDNSServer   = 28
	msSecondaryDNSServer = 29
)

// packet is a decoded RADIUS packet.
type packet struct {
	code  byte
	id    byte
	auth  [16]byte
	attrs []attr
}

type attr struct {
	typ    byte
	vendor uint32 // Vendor-Specific: the vendor and its own type in typ
	value  []byte
}

var errMalformed = errors.New("malformed RADIUS packet")

func parse(b []byte) (*packet, error) {
	if len(b) < 20 {
		return nil, errMalformed
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if n < 20 || n > len(b) || n > 4096 {
		return nil, errMalformed
	}
	p := &packet{code: b[0], id: b[1]}
	copy(p.auth[:], b[4:20])
	rest := b[20:n]
	for len(rest) > 0 {
		if len(rest) < 2 || int(rest[1]) < 2 || int(rest[1]) > len(rest) {
			return nil, errMalformed
		}
		t, v := rest[0], rest[2:rest[1]]
		rest = rest[rest[1]:]
		if t != attrVendorSpecific {
			p.attrs = append(p.attrs, attr{typ: t, value: v})
			continue
		}
		if len(v) < 4 {
			return nil, errMalformed
		}
		vendor := binary.BigEndian.Uint32(v[:4])
		for sub := v[4:]; len(sub) > 0; {
			if len(sub) < 2 || int(sub[1]) < 2 || int(sub[1]) > len(sub) {
				return nil, errMalformed
			}
			p.attrs = append(p.attrs, attr{typ: sub[0], vendor: vendor, value: sub[2:sub[1]]})
			sub = sub[sub[1]:]
		}
	}
	return p, nil
}

// get returns the first attribute of a type (vendor 0: standard).
func (p *packet) get(vendor uint32, typ byte) ([]byte, bool) {
	for _, a := range p.attrs {
		if a.vendor == vendor && a.typ == typ {
			return a.value, true
		}
	}
	return nil, false
}

func (p *packet) add(typ byte, v []byte) { p.attrs = append(p.attrs, attr{typ: typ, value: v}) }

func (p *packet) addVendor(vendor uint32, typ byte, v []byte) {
	p.attrs = append(p.attrs, attr{typ: typ, vendor: vendor, value: v})
}

func (p *packet) addUint32(typ byte, n uint32) {
	p.add(typ, binary.BigEndian.AppendUint32(nil, n))
}

func (p *packet) addAddr(typ byte, a netip.Addr) {
	b := a.As4()
	p.add(typ, b[:])
}

// reply encodes a response to req, signed with the Response Authenticator
// MD5(code, id, length, request authenticator, attributes, secret).
func (p *packet) reply(req *packet, secret []byte) []byte {
	b := (&packet{code: p.code, id: req.id, auth: req.auth, attrs: p.attrs}).encode()
	h := md5.New() //nolint:gosec // RFC 2865
	h.Write(b)
	h.Write(secret)
	copy(b[4:20], h.Sum(nil))
	return b
}

// encode encodes the packet with its authenticator field as is (zero for a new request).
func (p *packet) encode() []byte {
	b := []byte{p.code, p.id, 0, 0}
	b = append(b, p.auth[:]...)
	for _, a := range p.attrs {
		v := a.value
		if len(v) > 247 {
			v = v[:247]
		}
		if a.vendor == 0 {
			b = append(b, a.typ, byte(2+len(v)))
		} else {
			b = append(b, attrVendorSpecific, byte(8+len(v)))
			b = binary.BigEndian.AppendUint32(b, a.vendor)
			b = append(b, a.typ, byte(2+len(v)))
		}
		b = append(b, v...)
	}
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	return b
}

// papPassword decodes User-Password (RFC 2865 §5.2).
func papPassword(enc []byte, auth [16]byte, secret []byte) (string, bool) {
	if len(enc) == 0 || len(enc)%16 != 0 || len(enc) > 128 {
		return "", false
	}
	out := make([]byte, len(enc))
	prev := auth[:]
	for i := 0; i < len(enc); i += 16 {
		h := md5.New() //nolint:gosec // RFC 2865
		h.Write(secret)
		h.Write(prev)
		x := h.Sum(nil)
		for j := 0; j < 16; j++ {
			out[i+j] = enc[i+j] ^ x[j]
		}
		prev = enc[i : i+16]
	}
	for len(out) > 0 && out[len(out)-1] == 0 {
		out = out[:len(out)-1]
	}
	return string(out), true
}

// checkCHAP verifies CHAP-Password (ident, MD5(ident, password, challenge)); the challenge is
// CHAP-Challenge or, without it, the Request Authenticator (RFC 2865 §5.3).
func checkCHAP(p *packet, password string) bool {
	cp, ok := p.get(0, attrCHAPPassword)
	if !ok || len(cp) != 17 {
		return false
	}
	challenge, ok := p.get(0, attrCHAPChallenge)
	if !ok {
		challenge = p.auth[:]
	}
	h := md5.New() //nolint:gosec // RFC 1994
	h.Write(cp[:1])
	h.Write([]byte(password))
	h.Write(challenge)
	return subtle.ConstantTimeCompare(h.Sum(nil), cp[1:]) == 1
}

func md5New() hash.Hash { return md5.New() } //nolint:gosec // RFC 2865/2866 authenticators
