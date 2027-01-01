// Package natsyslog reads the NAT log messages of MikroTik and Juniper routers (ADR-0183 §10).
//
// The patterns come from a parser that has read the logs of production routers: RouterOS
// firewall logging, Junos RT_FLOW sessions and port block allocation (MX-SPC3, SRX), MS-MPC
// "JSERVICES" sessions, and the periodic description of deterministic NAT.
package natsyslog

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/ipdr"
)

// Kind is what a message says.
type Kind int

// Kinds of messages.
const (
	// Ignored messages say nothing about a subscriber: another topic, a session without NAT.
	Ignored Kind = iota
	// Unreadable messages should have said something: their format is not known.
	Unreadable
	// Start and End are those of one translated connection.
	Start
	End
	// BlockStart, BlockLasts and BlockEnd are about a block of public ports.
	BlockStart
	BlockLasts
	BlockEnd
	// Mapping describes deterministic NAT.
	Mapping
)

// Event is one message.
type Event struct {
	Kind Kind
	// StartOnly: the router logs no ends.
	StartOnly bool

	Proto                           uint8
	Inside, Public, Dst             netip.Addr
	InsidePort, PublicPort, DstPort uint16
	User                            string

	// First and Last are a block's ports; Since is when it was given out, when the message says.
	First, Last uint16
	Since       time.Time

	Map MapEvent
}

// MapEvent is a router's description of one deterministic mapping.
type MapEvent struct {
	Pool                string
	HostFirst, HostLast netip.Addr
	Public              []ipdr.Range
	PortFirst, PortLast uint16
	BlockSize           uint16
}

// Vendors whose messages are read.
const (
	MikroTik = "mikrotik"
	Juniper  = "juniper"
)

// Parse reads one message of a vendor's router.
func Parse(vendor, line string) Event {
	switch vendor {
	case MikroTik:
		return parseMikroTik(line)
	case Juniper:
		return parseJuniper(line)
	}
	return Event{}
}

// public reports whether a can be a NAT's public address: anything else is hairpin or internal
// translation, which no request asks about.
func public(a netip.Addr) bool {
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && !cgn.Contains(a)
}

var cgn = netip.MustParsePrefix("100.64.0.0/10")

var protoNumbers = map[string]uint8{"icmp": 1, "igmp": 2, "tcp": 6, "udp": 17, "ipv6-encap": 41, "gre": 47, "ipsec-esp": 50, "esp": 50, "ipsec-ah": 51, "icmpv6": 58, "sctp": 132, "udp-lite": 136}

func protoOf(s string) uint8 {
	if n, ok := protoNumbers[strings.ToLower(s)]; ok {
		return n
	}
	n, _ := strconv.ParseUint(s, 10, 8)
	return uint8(n)
}

// endpoint reads "a.b.c.d" or "a.b.c.d:port" (sep ':'), or "addr/port" (sep '/').
func endpoint(s string, sep byte) (netip.Addr, uint16, bool) {
	s = strings.TrimRight(s, ",")
	host, port := s, ""
	if i := strings.LastIndexByte(s, sep); i >= 0 {
		host, port = s[:i], s[i+1:]
	}
	a, err := netip.ParseAddr(host)
	if err != nil || a.Zone() != "" {
		return a, 0, false
	}
	if port == "" {
		return a.Unmap(), 0, host == s
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return a.Unmap(), uint16(n), err == nil
}

func cut2(s string, sep byte) (a netip.Addr, ap uint16, b netip.Addr, bp uint16, ok bool) {
	l, r, found := strings.Cut(s, "->")
	if !found {
		return
	}
	var o1, o2 bool
	a, ap, o1 = endpoint(l, sep)
	b, bp, o2 = endpoint(r, sep)
	return a, ap, b, bp, o1 && o2
}

// ---- MikroTik RouterOS

// parseMikroTik reads a firewall log line:
//
//	forward: in:<pppoe-alice> out:wan, connection-state:new,snat proto TCP (SYN),
//	  100.64.1.2:5000->198.51.100.7:443, NAT (100.64.1.2:5000->203.0.113.9:5000)->198.51.100.7:443, len 60
//
// Everything before "in:" depends on the version and the log format and is not read.
func parseMikroTik(line string) Event {
	i := strings.Index(line, "in:")
	p := strings.Index(line, "proto ")
	if i < 0 || p < i || !strings.Contains(line, "->") {
		return Event{}
	}
	n := strings.Index(line, "NAT (")
	if n < p {
		return Event{} // not translated, or the destination is ("NAT a->(b->c)")
	}
	body := line[n+len("NAT ("):]
	end := strings.Index(body, ")->")
	if end < 0 {
		return Event{Kind: Unreadable}
	}
	in, inPort, pub, pubPort, ok := cut2(body[:end], ':')
	rest := body[end+3:]
	if j := strings.IndexAny(rest, ", \t\r\n"); j >= 0 {
		rest = rest[:j]
	}
	dst, dstPort, ok2 := endpoint(rest, ':')
	if !ok || !ok2 {
		return Event{Kind: Unreadable}
	}
	if !public(pub) {
		return Event{}
	}
	proto := line[p+len("proto "):]
	if j := strings.IndexAny(proto, " ,("); j >= 0 {
		proto = proto[:j]
	}
	iface := line[i+3:]
	if j := strings.Index(iface, " out:"); j >= 0 {
		iface = iface[:j]
	}
	return Event{Kind: Start, StartOnly: true, Proto: protoOf(proto), Inside: in, InsidePort: inPort, Public: pub, PublicPort: pubPort, Dst: dst, DstPort: dstPort, User: mikroTikUser(iface)}
}

// mikroTikUser is the user of a dynamic interface: RouterOS names it <pppoe-alice>.
func mikroTikUser(iface string) string {
	s, ok := strings.CutPrefix(strings.TrimSpace(iface), "<")
	if !ok {
		return ""
	}
	s = strings.TrimSuffix(s, ">")
	for _, p := range []string{"pppoe-", "l2tp-", "pptp-", "sstp-", "ovpn-"} {
		if u, ok := strings.CutPrefix(s, p); ok {
			return u
		}
	}
	return ""
}

// ---- Juniper Junos

func parseJuniper(line string) Event {
	switch {
	case strings.Contains(line, "RT_FLOW_SESSION_"):
		return junosSession(line)
	case strings.Contains(line, "JSERVICES_SESSION_"):
		return jservicesSession(line)
	case strings.Contains(line, "RT_SRC_NAT_PBA_"), strings.Contains(line, "JSERVICES_NAT_PORT_BLOCK_"):
		return junosBlock(line)
	case strings.Contains(line, "RT_SRC_NAT_DETERM_INTERIM"):
		return junosMapping(line)
	}
	return Event{}
}

// junosSession reads RT_FLOW_SESSION_CREATE and _CLOSE (also _USF), plain or structured:
//
//	RT_FLOW: RT_FLOW_SESSION_CREATE_USF: Tag svc-set-name CGN: session created
//	  100.64.1.2/5000->198.51.100.7/443 0x0 junos-https 203.0.113.9/6000->198.51.100.7/443 0x0
//	  source rule R1 N/A N/A 6 permit-all CGN-ZoneIn CGN-ZoneOut 1234 ...
func junosSession(line string) Event {
	i := strings.Index(line, "RT_FLOW_SESSION_")
	body := line[i+len("RT_FLOW_SESSION_"):]
	e := Event{}
	switch {
	case strings.HasPrefix(body, "CREATE"):
		e.Kind = Start
	case strings.HasPrefix(body, "CLOSE"):
		e.Kind = End
	default:
		return Event{} // DENY
	}
	if k := strings.IndexByte(body, '['); k >= 0 && strings.Contains(body, `nat-source-address="`) {
		return structured(body[k:], e)
	}
	// The first two words with an arrow are the connection as the subscriber and as the server
	// see it.
	f := strings.Fields(body)
	a, b := -1, -1
	for k, w := range f {
		if strings.Contains(w, "->") {
			if a < 0 {
				a = k
			} else {
				b = k
				break
			}
		}
	}
	if b < 0 {
		return Event{Kind: Unreadable}
	}
	src, sp, dst, dp, ok := cut2(f[a], '/')
	pub, pp, _, _, ok2 := cut2(f[b], '/')
	if !ok || !ok2 {
		return Event{Kind: Unreadable}
	}
	if src == pub && sp == pp || !public(pub) {
		return Event{} // not translated: an unsolicited packet from outside, or plain routing
	}
	// The protocol is the number that is followed by the policy, two zones and the session id.
	for k := b + 1; k+4 < len(f); k++ {
		n, err := strconv.ParseUint(f[k], 10, 8)
		if err != nil || f[k-1] == "rule" {
			continue
		}
		if _, err := strconv.ParseUint(f[k+4], 10, 64); err == nil {
			e.Proto = uint8(n)
			break
		}
	}
	if e.Proto == 0 {
		return Event{Kind: Unreadable}
	}
	e.Inside, e.InsidePort, e.Public, e.PublicPort, e.Dst, e.DstPort = src, sp, pub, pp, dst, dp
	return e
}

var rePair = regexp.MustCompile(`([a-z-]+)="([^"]*)"`)

// structured reads the key="value" form of a session message (format sd-syslog).
func structured(s string, e Event) Event {
	v := map[string]string{}
	for _, m := range rePair.FindAllStringSubmatch(s, -1) {
		v[m[1]] = m[2]
	}
	var ok [3]bool
	e.Inside, e.InsidePort, ok[0] = endpoint(v["source-address"]+"/"+v["source-port"], '/')
	e.Public, e.PublicPort, ok[1] = endpoint(v["nat-source-address"]+"/"+v["nat-source-port"], '/')
	e.Dst, e.DstPort, ok[2] = endpoint(v["destination-address"]+"/"+v["destination-port"], '/')
	e.Proto = protoOf(v["protocol-id"])
	if !ok[0] || !ok[1] || !ok[2] || e.Proto == 0 {
		return Event{Kind: Unreadable}
	}
	if e.Inside == e.Public && e.InsidePort == e.PublicPort || !public(e.Public) {
		return Event{}
	}
	return e
}

// jservicesSession reads the sessions of MS-MPC and MS-MIC cards:
//
//	JSERVICES_SESSION_OPEN: application:none, demux0.3221 100.64.0.1:42686 [203.0.113.3:57446] -> 192.0.2.50:443 (TCP)
func jservicesSession(line string) Event {
	_, body, _ := strings.Cut(line, "JSERVICES_SESSION_")
	e := Event{}
	switch {
	case strings.HasPrefix(body, "OPEN"):
		e.Kind = Start
	case strings.HasPrefix(body, "CLOSE"):
		e.Kind = End
	default:
		return Event{}
	}
	left, right, ok := strings.Cut(body, "->")
	if !ok {
		return Event{Kind: Unreadable}
	}
	open := strings.IndexByte(left, '[')
	if open < 0 {
		return Event{} // not translated
	}
	in := strings.Fields(left[:open])
	out := strings.Fields(right)
	if len(in) == 0 || len(out) < 2 {
		return Event{Kind: Unreadable}
	}
	var o [3]bool
	e.Inside, e.InsidePort, o[0] = endpoint(in[len(in)-1], ':')
	e.Public, e.PublicPort, o[1] = endpoint(strings.TrimRight(strings.TrimSpace(left[open+1:]), "] "), ':')
	e.Dst, e.DstPort, o[2] = endpoint(out[0], ':')
	e.Proto = protoOf(strings.Trim(out[1], "()"))
	if !o[0] || !o[1] || !o[2] {
		return Event{Kind: Unreadable}
	}
	if !public(e.Public) {
		return Event{}
	}
	return e
}

const ip = `[0-9A-Fa-f.:]+`

// RT_SRC_NAT_PBA_ALLOC: Subscriber 100.64.0.74 used/maximum [10/15] blocks, allocates port block
// [24064-24191] from 203.0.113.20 in source pool P lsys_id: 0 epoch 0x6a44007a
var reBlock = regexp.MustCompile(`RT_SRC_NAT_PBA_(ALLOC|RELEASE|INTERIM):\s*Subscriber\s+(` + ip + `)\s.*?port\s+block\s+\[(\d+)-(\d+)\]\s+from\s+(` + ip + `)(?:.*?\sepoch\s+(0x[0-9a-fA-F]+))?`)

// JSERVICES_NAT_PORT_BLOCK_ALLOC: 100.64.0.74 -> 203.0.113.20:1024-1151 0x5a3b...
var reJSBlock = regexp.MustCompile(`JSERVICES_NAT_PORT_BLOCK_(ALLOC|RELEASE|ACTIVE):\s*(` + ip + `)\s+->\s+(\d+\.\d+\.\d+\.\d+):(\d+)-(\d+)(?:\s+(0x[0-9a-fA-F]+))?`)

func junosBlock(line string) Event {
	var verb, inside, pub, first, last, epoch string
	if m := reBlock.FindStringSubmatch(line); m != nil {
		verb, inside, first, last, pub, epoch = m[1], m[2], m[3], m[4], m[5], m[6]
	} else if m := reJSBlock.FindStringSubmatch(line); m != nil {
		verb, inside, pub, first, last, epoch = m[1], m[2], m[3], m[4], m[5], m[6]
	} else {
		return Event{Kind: Unreadable}
	}
	e := Event{Kind: map[string]Kind{"ALLOC": BlockStart, "RELEASE": BlockEnd, "INTERIM": BlockLasts, "ACTIVE": BlockLasts}[verb]}
	in, err1 := netip.ParseAddr(inside)
	p, err2 := netip.ParseAddr(pub)
	a, err3 := strconv.ParseUint(first, 10, 16)
	z, err4 := strconv.ParseUint(last, 10, 16)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || a > z {
		return Event{Kind: Unreadable}
	}
	e.Inside, e.Public, e.First, e.Last = in.Unmap(), p.Unmap(), uint16(a), uint16(z)
	if n, err := strconv.ParseInt(epoch, 0, 64); err == nil && n > 1e9 {
		e.Since = time.Unix(n, 0).UTC()
	}
	return e
}

// RT_SRC_NAT_DETERM_INTERIM: Service-set <S> with detnat source pool <P> host ip range
// [[100.64.0.0-100.64.31.255]] pool ip range=[[203.0.113.0-203.0.113.191]] port range=[[1024-65535],[0-0]]
// block size [1344] interim log cycle= [86400]
var (
	reMapping = regexp.MustCompile(`RT_SRC_NAT_DETERM_INTERIM:\s*Service-set\s+<[^>]*>\s+with\s+detnat\s+source\s+pool\s+<([^>]*)>\s+host\s+ip\s+range\s+\[\[([\d.]+)-([\d.]+)\]\]\s+` +
		`pool\s+ip\s+range=\[(.+?)\]\s+port\s+range=\[\[(\d+)-(\d+)\](?:,\[\d+-\d+\])*\]\s+block\s+size\s+\[(\d+)\]`)
	reRange = regexp.MustCompile(`\[([\d.]+-[\d.]+)\]`)
)

func junosMapping(line string) Event {
	bad := Event{Kind: Unreadable}
	m := reMapping.FindStringSubmatch(line)
	if m == nil {
		return bad
	}
	var rs []string
	for _, r := range reRange.FindAllStringSubmatch(m[4], -1) {
		rs = append(rs, r[1])
	}
	pub, err := ipdr.ParseRanges(strings.Join(rs, ","))
	if err != nil || len(pub) == 0 {
		return bad
	}
	x := MapEvent{Pool: m[1], Public: pub}
	if x.HostFirst, err = netip.ParseAddr(m[2]); err != nil {
		return bad
	}
	if x.HostLast, err = netip.ParseAddr(m[3]); err != nil {
		return bad
	}
	var n [3]uint16
	for i, s := range m[5:8] {
		v, err := strconv.ParseUint(s, 10, 16)
		if err != nil {
			return bad
		}
		n[i] = uint16(v)
	}
	x.PortFirst, x.PortLast, x.BlockSize = n[0], n[1], n[2]
	if x.BlockSize == 0 || x.PortFirst > x.PortLast || x.HostLast.Less(x.HostFirst) {
		return bad
	}
	return Event{Kind: Mapping, Map: x}
}
