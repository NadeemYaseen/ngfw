// Package radacct reads RADIUS Accounting-Requests (RFC 2866, RFC 2869, RFC 3162, RFC 4818) and
// answers them. The appliance's login table (ADR-0050) and Gencore Central's IPDR collection
// (ADR-0183) share it. Nothing here authenticates users.
package radacct

import (
	"crypto/md5" //nolint:gosec // RFC 2866 defines the authenticators with MD5
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gencore/ngfw/pkg/logins"
)

const (
	codeRequest  = 4
	codeResponse = 5

	attrUserName        = 1
	attrNASIPAddress    = 4
	attrNASPort         = 5
	attrFramedIPAddress = 8
	attrFilterID        = 11
	attrClass           = 25
	attrCallingStation  = 31
	attrNASIdentifier   = 32
	attrStatusType      = 40
	attrDelayTime       = 41
	attrInputOctets     = 42
	attrOutputOctets    = 43
	attrSessionID       = 44
	attrSessionTime     = 46
	attrTerminateCause  = 49
	attrInputGigawords  = 52
	attrOutputGigawords = 53
	attrEventTimestamp  = 55
	attrNASPortID       = 87
	attrFramedPrefix6   = 97
	attrDelegated6      = 123
	attrFramedAddress6  = 168
)

// Status is the Acct-Status-Type.
type Status uint32

// Status values used here.
const (
	Start   Status = 1
	Stop    Status = 2
	Interim Status = 3
	On      Status = 7 // the access server restarted: its sessions are gone
	Off     Status = 8
)

// Request is an accounting request as far as we use it.
type Request struct {
	Status     Status
	SessionID  string
	User       string
	Groups     []string // Class and Filter-Id, sorted
	Addr       netip.Addr
	Prefix6    string
	PD6        string
	MAC        string // Calling-Station-Id as it came
	NASAddr    netip.Addr
	NASID      string
	NASPort    string
	Seconds    uint32 // Acct-Session-Time
	HasSeconds bool
	Delay      time.Duration
	In, Out    uint64
	Cause      string
	// Time is the Event-Timestamp, zero when absent.
	Time time.Time
}

// Errors of Decode; a request that fails is dropped without an answer (RFC 2866 §2).
var (
	ErrMalformed     = errors.New("radius: malformed packet")
	ErrAuthenticator = errors.New("radius: wrong request authenticator (shared secret mismatch)")
)

var causes = map[uint32]string{1: "User-Request", 2: "Lost-Carrier", 3: "Lost-Service", 4: "Idle-Timeout", 5: "Session-Timeout", 6: "Admin-Reset", 7: "Admin-Reboot", 8: "Port-Error",
	9: "NAS-Error", 10: "NAS-Request", 11: "NAS-Reboot", 12: "Port-Unneeded", 13: "Port-Preempted", 14: "Port-Suspended", 15: "Service-Unavailable", 16: "Callback", 17: "User-Error", 18: "Host-Request"}

// Decode checks and reads one Accounting-Request.
func Decode(pkt, secret []byte) (*Request, error) {
	if len(pkt) < 20 || pkt[0] != codeRequest {
		return nil, ErrMalformed
	}
	n := int(binary.BigEndian.Uint16(pkt[2:4]))
	if n < 20 || n > len(pkt) || n > 4096 {
		return nil, ErrMalformed
	}
	pkt = pkt[:n]
	// Request Authenticator = MD5(Code+Identifier+Length+16 zero octets+Attributes+Secret).
	h := md5.New() //nolint:gosec // RFC 2866
	h.Write(pkt[:4])
	h.Write(make([]byte, 16))
	h.Write(pkt[20:])
	h.Write(secret)
	if subtle.ConstantTimeCompare(h.Sum(nil), pkt[4:20]) != 1 {
		return nil, ErrAuthenticator
	}
	r := &Request{}
	var inHi, outHi, inLo, outLo uint32
	for b := pkt[20:]; len(b) > 0; b = b[b[1]:] {
		if len(b) < 2 || int(b[1]) < 2 || int(b[1]) > len(b) {
			return nil, fmt.Errorf("%w: attribute overruns the packet", ErrMalformed)
		}
		v := b[2:b[1]]
		num := uint32(0)
		if len(v) == 4 {
			num = binary.BigEndian.Uint32(v)
		}
		switch b[0] {
		case attrUserName:
			r.User = first(r.User, Printable(v))
		case attrNASIPAddress:
			r.NASAddr = addr4(v)
		case attrNASPort:
			if r.NASPort == "" && len(v) == 4 {
				r.NASPort = fmt.Sprint(num)
			}
		case attrNASPortID:
			r.NASPort = Printable(v)
		case attrFramedIPAddress:
			if !r.Addr.Is4() {
				r.Addr = addr4(v)
			}
		case attrFramedAddress6:
			if a, ok := netip.AddrFromSlice(v); ok && len(v) == 16 && !r.Addr.IsValid() {
				r.Addr = a
			}
		case attrFramedPrefix6:
			r.Prefix6 = prefix6(v)
		case attrDelegated6:
			r.PD6 = prefix6(v)
		case attrFilterID, attrClass:
			if g := Printable(v); g != "" && !slices.Contains(r.Groups, g) {
				r.Groups = append(r.Groups, g)
			}
		case attrCallingStation:
			r.MAC = Printable(v)
		case attrNASIdentifier:
			r.NASID = Printable(v)
		case attrStatusType:
			if r.Status == 0 {
				r.Status = Status(num)
			}
		case attrDelayTime:
			if num <= 7*86400 {
				r.Delay = time.Duration(num) * time.Second
			}
		case attrSessionID:
			r.SessionID = Printable(v)
		case attrSessionTime:
			r.Seconds, r.HasSeconds = num, len(v) == 4
		case attrTerminateCause:
			if r.Cause = causes[num]; r.Cause == "" {
				r.Cause = fmt.Sprintf("cause %d", num)
			}
		case attrEventTimestamp:
			if num != 0 {
				r.Time = time.Unix(int64(num), 0)
			}
		case attrInputOctets:
			inLo = num
		case attrOutputOctets:
			outLo = num
		case attrInputGigawords:
			inHi = num
		case attrOutputGigawords:
			outHi = num
		}
	}
	slices.Sort(r.Groups)
	r.In, r.Out = uint64(inHi)<<32|uint64(inLo), uint64(outHi)<<32|uint64(outLo)
	return r, nil
}

// Response is the Accounting-Response to a request Decode accepted.
func Response(pkt, secret []byte) []byte {
	// Response Authenticator = MD5(Code+Identifier+Length+RequestAuth+Attributes+Secret).
	resp := make([]byte, 20)
	resp[0], resp[1] = codeResponse, pkt[1]
	binary.BigEndian.PutUint16(resp[2:4], 20)
	h := md5.New() //nolint:gosec // RFC 2866
	h.Write(resp[:4])
	h.Write(pkt[4:20])
	h.Write(secret)
	copy(resp[4:20], h.Sum(nil))
	return resp
}

// maxSkew is how far an access server's clock may be off before the time of arrival is used.
const maxSkew = 10 * time.Minute

// Track records the request in the login history. nas names the access server.
func (r *Request) Track(t *logins.Tracker, device, source, nas string, arrived time.Time) {
	at := arrived.Add(-r.Delay)
	if !r.Time.IsZero() && arrived.Sub(r.Time) < 7*24*time.Hour && r.Time.Sub(arrived) < maxSkew && at.Sub(r.Time).Abs() < maxSkew {
		at = r.Time
	}
	l := logins.Login{Session: r.SessionID, User: r.User, MAC: r.MAC, Addr: r.Addr, Prefix6: r.Prefix6, PD6: r.PD6, NASPort: r.NASPort, In: r.In, Out: r.Out}
	if r.HasSeconds && r.Status != Start {
		l.Start = at.Add(-time.Duration(r.Seconds) * time.Second)
	}
	switch r.Status {
	case Start:
		l.Start = at
		t.Confirm(device, source, nas, l, at)
	case Interim:
		t.Confirm(device, source, nas, l, at)
	case Stop:
		t.End(device, source, nas, l, at, r.Cause)
	case On, Off:
		t.EndAll(device, source, nas, at, "access server restarted")
	}
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func addr4(v []byte) netip.Addr {
	if len(v) != 4 {
		return netip.Addr{}
	}
	a := netip.AddrFrom4([4]byte(v))
	if a.IsUnspecified() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || a == netip.AddrFrom4([4]byte{255, 255, 255, 254}) {
		return netip.Addr{} // "the user chooses", "the NAS chooses" (RFC 2865 §5.8)
	}
	return a
}

// prefix6 reads Framed-IPv6-Prefix and Delegated-IPv6-Prefix: a reserved octet, the length and
// the prefix's octets, trailing zeros may be left out.
func prefix6(v []byte) string {
	if len(v) < 2 || len(v) > 18 || v[1] > 128 {
		return ""
	}
	var b [16]byte
	copy(b[:], v[2:])
	p := netip.PrefixFrom(netip.AddrFrom16(b), int(v[1])).Masked()
	if p.Addr().IsUnspecified() {
		return ""
	}
	return p.String()
}

// Printable is an attribute as text: valid UTF-8 without control characters, trimmed. User and
// group names reach logs, the UI and rule matching; a client cannot put escape sequences there.
func Printable(b []byte) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return -1
		}
		return r
	}, string(b)))
}
