// Package ipdr answers "who used this address, and when" from the NAT log, the login history and
// the NAT mappings, and keeps the cases those questions belong to (ADR-0183). The appliance and
// Gencore Central both host it: each supplies where the records are (a Querier and a Scope), where
// cases are kept (a Store) and how operations are served (Service.Ops).
package ipdr

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Querier runs a read-only ClickHouse query with {name:Type} parameters and decodes its rows.
type Querier interface {
	Query(ctx context.Context, sql string, params map[string]string, dst any) error
}

// Scope is the appliances and routers a caller may search.
type Scope struct {
	// Devices are the device_id values of their records.
	Devices []string
	// Names are their display names, by device id.
	Names map[string]string
	// Former are devices that send nothing any more, such as an appliance's earlier installation.
	Former map[string]bool
}

func (s Scope) name(id string) string {
	if n := s.Names[id]; n != "" {
		return n
	}
	return id
}

// array is the scope as a ClickHouse Array(String) parameter.
func (s Scope) array() string { return ArrayParam(s.Devices) }

// ArrayParam is vs as the value of an {x:Array(String)} parameter.
func ArrayParam(vs []string) string {
	q := make([]string, len(vs))
	for i, v := range vs {
		q[i] = "'" + strings.ReplaceAll(strings.ReplaceAll(v, `\`, `\\`), `'`, `\'`) + "'"
	}
	return "[" + strings.Join(q, ",") + "]"
}

// Error is a failed operation as the API reports it.
type Error struct {
	Status int
	Code   string
	Detail string
}

func (e *Error) Error() string { return e.Code + ": " + e.Detail }

func errf(status int, code, format string, a ...any) *Error {
	return &Error{Status: status, Code: code, Detail: fmt.Sprintf(format, a...)}
}

func bad(format string, a ...any) *Error {
	return errf(http.StatusBadRequest, "ipdr.bad_request", format, a...)
}

// Lookup kinds.
const (
	KindPublic      = "public"      // who held a public address (and port) at a time
	KindPrivate     = "private"     // who held an inside or IPv6 address at a time
	KindUser        = "user"        // a subscriber's logins over a period
	KindMAC         = "mac"         // a device's logins over a period
	KindDestination = "destination" // which subscribers contacted a server over a period
)

// Request is one question.
type Request struct {
	Kind string `json:"kind" jsonschema:"required,enum=public,enum=private,enum=user,enum=mac,enum=destination"`
	// Address is the public address (public), the inside or IPv6 address (private) or the
	// server (destination).
	Address string `json:"address,omitempty" jsonschema:"maxLength=64"`
	Port    uint16 `json:"port,omitempty" jsonschema:"description=Public port (public) or server port (destination)"`
	Proto   string `json:"proto,omitempty" jsonschema:"enum=,enum=tcp,enum=udp,enum=icmp"`
	// At is the moment asked about (public, private). Until, when set, makes it a period.
	At    int64 `json:"at,omitempty" jsonschema:"description=Unix ms"`
	Until int64 `json:"until,omitempty" jsonschema:"description=Unix ms; end of the period"`
	// From and To are the period of the other kinds.
	From int64 `json:"from,omitempty" jsonschema:"description=Unix ms"`
	To   int64 `json:"to,omitempty" jsonschema:"description=Unix ms"`
	// Dst and DstPort, when the request names the server, confirm a public lookup.
	Dst     string `json:"dst,omitempty" jsonschema:"maxLength=64"`
	DstPort uint16 `json:"dst_port,omitempty"`
	User    string `json:"user,omitempty" jsonschema:"maxLength=128"`
	MAC     string `json:"mac,omitempty" jsonschema:"maxLength=32"`
	// Window is how far from At a record may lie, in seconds (default 120).
	Window int `json:"window,omitempty" jsonschema:"minimum=0,maximum=3600"`
	// Ref is the requester's own reference of this line (bulk).
	Ref string `json:"ref,omitempty" jsonschema:"maxLength=200"`
}

// Answer statuses.
const (
	StatusMatch    = "match"    // one subscriber, named
	StatusSeveral  = "several"  // more than one subscriber fits
	StatusAddress  = "address"  // the inside address is known, the subscriber is not
	StatusNone     = "none"     // no record
	StatusRejected = "rejected" // the question could not be searched
)

// Candidate certainty.
const (
	CertainExact  = "exact"  // the record covers the moment asked about
	CertainNear   = "near"   // the record starts or ends within the window around it
	CertainLikely = "likely" // the source logs only the start of a connection
)

// Candidate is one subscriber who fits the question, and the record that says so.
type Candidate struct {
	DeviceID  string `json:"device_id"`
	Device    string `json:"device"`
	Method    string `json:"method" jsonschema:"enum=nat_log,enum=port_block,enum=deterministic,enum=login"`
	Certainty string `json:"certainty" jsonschema:"enum=exact,enum=near,enum=likely"`

	User       string `json:"user"`
	MAC        string `json:"mac"`
	Hostname   string `json:"hostname"`
	Inside     string `json:"inside"`
	InsidePort uint16 `json:"inside_port,omitempty"`
	Public     string `json:"public,omitempty"`
	PublicPort uint16 `json:"public_port,omitempty"`
	FirstPort  uint16 `json:"first_port,omitempty"`
	LastPort   uint16 `json:"last_port,omitempty"`
	Proto      uint8  `json:"proto,omitempty"`
	Dst        string `json:"dst,omitempty"`
	DstPort    uint16 `json:"dst_port,omitempty"`
	SNI        string `json:"sni,omitempty"`
	// Start and End bound the record (unix ms); End 0: still open, or the end is not known.
	Start int64 `json:"start"`
	End   int64 `json:"end"`
	// Login is the login that named the subscriber.
	Login *Login `json:"login,omitempty"`
	// Contact is what the configuration knows about the subscriber.
	Contact *Contact `json:"contact,omitempty"`
	// Flags are remarks about this candidate.
	Flags []string `json:"flags,omitempty"`
}

// Login is one login of a subscriber, or one DHCP lease (no user).
type Login struct {
	DeviceID string `json:"device_id"`
	Device   string `json:"device"`
	LoginID  string `json:"login_id"`
	User     string `json:"user"`
	MAC      string `json:"mac"`
	Address  string `json:"address"`
	Prefix6  string `json:"prefix6,omitempty"`
	PD6      string `json:"pd6,omitempty" jsonschema:"description=Delegated IPv6 prefix"`
	Source   string `json:"source"`
	NAS      string `json:"nas"`
	NASPort  string `json:"nas_port,omitempty"`
	Profile  string `json:"profile,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	Start    int64  `json:"start"`
	Stop     int64  `json:"stop" jsonschema:"description=0 while the login lasts"`
	LastSeen int64  `json:"last_seen"`
	// StartExact is false when the start was first observed or derived, not reported.
	StartExact bool   `json:"start_exact"`
	StopCause  string `json:"stop_cause,omitempty"`
	BytesIn    uint64 `json:"bytes_in"`
	BytesOut   uint64 `json:"bytes_out"`
}

// Contact is the customer behind a subscriber name.
type Contact struct {
	Name     string `json:"name,omitempty"`
	Phone    string `json:"phone,omitempty"`
	Email    string `json:"email,omitempty"`
	Address  string `json:"address,omitempty"`
	ID       string `json:"id,omitempty" jsonschema:"description=Customer number or identity document"`
	Note     string `json:"note,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
}

// DestinationUser is one subscriber of a destination lookup.
type DestinationUser struct {
	DeviceID    string   `json:"device_id"`
	Device      string   `json:"device"`
	User        string   `json:"user"`
	Inside      string   `json:"inside"`
	MAC         string   `json:"mac"`
	Connections uint64   `json:"connections"`
	Bytes       uint64   `json:"bytes"`
	First       int64    `json:"first"`
	Last        int64    `json:"last"`
	Contact     *Contact `json:"contact,omitempty"`
}

// Answer is the result of one question.
type Answer struct {
	Request      Request           `json:"request"`
	Status       string            `json:"status" jsonschema:"enum=match,enum=several,enum=address,enum=none,enum=rejected"`
	Candidates   []Candidate       `json:"candidates"`
	Logins       []Login           `json:"logins,omitempty"`
	Destinations []DestinationUser `json:"destinations,omitempty"`
	// Notes are what the reader must know about the answer.
	Notes []string `json:"notes"`
	// Searched are the appliances and routers whose records were searched.
	Searched []string `json:"searched"`
}

// ParseAddr reads an address in the forms people paste: spaces, [v6], v4-mapped.
func ParseAddr(s string) (netip.Addr, error) {
	s = strings.Trim(strings.TrimSpace(s), "[]")
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%q is not an IP address", s)
	}
	return a.Unmap(), nil
}

// NormalizeMAC writes a MAC address as aa:bb:cc:dd:ee:ff; "" when s is not one.
func NormalizeMAC(s string) string {
	h := strings.Map(func(r rune) rune {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f':
			return r
		case r >= 'A' && r <= 'F':
			return r + 32
		case r == ':' || r == '-' || r == '.' || r == ' ':
			return -1
		}
		return 'x'
	}, s)
	if len(h) != 12 || strings.Contains(h, "x") {
		return ""
	}
	return h[:2] + ":" + h[2:4] + ":" + h[4:6] + ":" + h[6:8] + ":" + h[8:10] + ":" + h[10:]
}

// IP6 is an address in the form ClickHouse IPv6 columns take (IPv4 mapped).
func IP6(a netip.Addr) string {
	if !a.IsValid() {
		return "::"
	}
	return netip.AddrFrom16(a.As16()).String()
}

// Show is a stored address as people read it ("" for ::).
func Show(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	if a.IsUnspecified() {
		return ""
	}
	return a.Unmap().String()
}

// ProtoNumber is a protocol name's number, 0 for "".
func ProtoNumber(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return 0, nil
	case "tcp", "6":
		return 6, nil
	case "udp", "17":
		return 17, nil
	case "icmp", "1":
		return 1, nil
	}
	return 0, fmt.Errorf("protocol %q: use tcp, udp or icmp", s)
}

// ProtoName is a protocol number's name.
func ProtoName(p uint8) string {
	switch p {
	case 0:
		return ""
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	}
	return strconv.Itoa(int(p))
}

// Stamp is a time as ClickHouse DateTime64(3) text.
func Stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000") }

func ms(t time.Time) int64 { return t.UnixMilli() }

func itoa[T ~int | ~int64 | ~uint8 | ~uint16 | ~uint32 | ~uint64](v T) string {
	return strconv.FormatInt(int64(v), 10)
}
