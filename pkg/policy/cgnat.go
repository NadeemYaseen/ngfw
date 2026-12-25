package policy

import (
	"fmt"
	"net/netip"
)

// CGNAT bounds (ADR-0140). det44, VPP's deterministic NAT44, gives every subscriber an equal
// share of ports 1024–65535 on one pool address and keeps at most 1000 sessions per subscriber
// (DET44_SES_PER_USER), about 20 KB of the data plane's heap per subscriber.
const (
	CGNATFirstPort      = 1024
	CGNATPorts          = 65535 - 1023
	CGNATMaxSessions    = 1000
	CGNATMaxRatio       = 1024 // subscribers per pool address: 63 ports each
	CGNATMaxSubscribers = 1 << 14
	// CGNATHeapPerSubscriber is det44's heap per subscriber, measured on VPP 26.10: a /18
	// mapping (16384 subscribers) took 375 MB of the main heap, and crashed a VPP with a 512 MB
	// heap (ADR-0140).
	CGNATHeapPerSubscriber = 23 << 10
)

// CGNATBlock is one subscriber's share of a cgnat mapping: the pool address and the port block.
type CGNATBlock struct {
	Subscriber netip.Addr
	Address    netip.Addr
	First      uint16
	Last       uint16
}

// CGNATMapping is a deterministic subscriber prefix → pool prefix mapping (RFC 7422), computed
// exactly as det44 does (`snat_det_forward`, `snat_det_reverse`).
type CGNATMapping struct {
	Inside  netip.Prefix
	Outside netip.Prefix
}

// NewCGNATMapping checks the two prefixes and returns their mapping.
func NewCGNATMapping(inside, outside netip.Prefix) (CGNATMapping, error) {
	m := CGNATMapping{Inside: inside.Masked(), Outside: outside.Masked()}
	if !inside.Addr().Is4() || !outside.Addr().Is4() {
		return m, fmt.Errorf("CGNAT maps IPv4 prefixes")
	}
	if outside.Bits() < inside.Bits() {
		return m, fmt.Errorf("the pool %s has more addresses than the subscriber prefix %s", outside, inside)
	}
	if r := m.Ratio(); r > CGNATMaxRatio {
		return m, fmt.Errorf("%d subscribers per pool address leave %d ports each; at most %d share an address (a pool of at least /%d)", r, CGNATPorts/r, CGNATMaxRatio, inside.Bits()+10)
	}
	return m, nil
}

// Subscribers is the number of subscriber addresses.
func (m CGNATMapping) Subscribers() int { return 1 << (32 - m.Inside.Bits()) }

// Ratio is the number of subscribers sharing one pool address.
func (m CGNATMapping) Ratio() int { return 1 << (m.Outside.Bits() - m.Inside.Bits()) }

// Ports is the size of each subscriber's port block.
func (m CGNATMapping) Ports() int { return CGNATPorts / m.Ratio() }

func u32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func addr4(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Forward is a subscriber's block; ok is false when the address is not a subscriber's.
func (m CGNATMapping) Forward(sub netip.Addr) (b CGNATBlock, ok bool) {
	if !sub.Is4() || !m.Inside.Contains(sub) {
		return b, false
	}
	off := u32(sub) - u32(m.Inside.Addr())
	r, ports := uint32(m.Ratio()), uint32(m.Ports())
	first := CGNATFirstPort + ports*(off%r)
	return CGNATBlock{Subscriber: sub, Address: addr4(u32(m.Outside.Addr()) + off/r), First: uint16(first), Last: uint16(first + ports - 1)}, true
}

// Reverse is the subscriber owning an outside address and port; ok is false when none does
// (not a pool address, a port below 1024, or a port past the last block).
func (m CGNATMapping) Reverse(a netip.Addr, port uint16) (b CGNATBlock, ok bool) {
	if !a.Is4() || !m.Outside.Contains(a) || port < CGNATFirstPort {
		return b, false
	}
	slot := (uint32(port) - CGNATFirstPort) / uint32(m.Ports())
	if slot >= uint32(m.Ratio()) {
		return b, false
	}
	sub := addr4(u32(m.Inside.Addr()) + (u32(a)-u32(m.Outside.Addr()))*uint32(m.Ratio()) + slot)
	return m.Forward(sub)
}
