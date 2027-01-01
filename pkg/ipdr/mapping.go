package ipdr

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

// Range is an inclusive IPv4 range.
type Range struct{ First, Last netip.Addr }

// Mapping is a deterministic NAT mapping (RFC 7422): each host of HostFirst to HostLast owns one
// block of BlockSize ports, filled address by address through Public. VPP's det44 and Juniper's
// deterministic NAPT allocate in this same order.
type Mapping struct {
	DeviceID  string
	Name      string
	HostFirst netip.Addr
	HostLast  netip.Addr
	Public    []Range
	PortFirst uint16
	PortLast  uint16
	BlockSize uint16
	Start     int64 // unix ms
	Stop      int64 // 0 while in force
}

// Block is one host's ports.
type Block struct {
	Host, Public netip.Addr
	First, Last  uint16
}

func u32(a netip.Addr) uint32 { b := a.As4(); return binary.BigEndian.Uint32(b[:]) }

func addr4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

// blocksPerAddress is how many hosts share a public address (0 when the mapping is malformed).
func (m Mapping) blocksPerAddress() uint64 {
	if m.BlockSize == 0 || m.PortLast < m.PortFirst {
		return 0
	}
	return (uint64(m.PortLast) - uint64(m.PortFirst) + 1) / uint64(m.BlockSize)
}

// Hosts is the number of subscriber addresses.
func (m Mapping) Hosts() uint64 {
	if !m.HostFirst.Is4() || !m.HostLast.Is4() || m.HostLast.Less(m.HostFirst) {
		return 0
	}
	return uint64(u32(m.HostLast)) - uint64(u32(m.HostFirst)) + 1
}

// Capacity is the number of blocks the public ranges hold.
func (m Mapping) Capacity() uint64 {
	var n uint64
	for _, r := range m.Public {
		n += uint64(u32(r.Last)) - uint64(u32(r.First)) + 1
	}
	return n * m.blocksPerAddress()
}

// Reverse is the host owning a public address and port.
func (m Mapping) Reverse(pub netip.Addr, port uint16) (Block, bool) {
	per := m.blocksPerAddress()
	if !pub.Is4() || per == 0 || port < m.PortFirst || port > m.PortLast {
		return Block{}, false
	}
	slot := (uint64(port) - uint64(m.PortFirst)) / uint64(m.BlockSize)
	if slot >= per {
		return Block{}, false
	}
	var off uint64
	for _, r := range m.Public {
		if r.First.Compare(pub) <= 0 && pub.Compare(r.Last) <= 0 {
			n := (off+uint64(u32(pub))-uint64(u32(r.First)))*per + slot
			if n >= m.Hosts() {
				return Block{}, false
			}
			return m.block(n, pub, slot), true
		}
		off += uint64(u32(r.Last)) - uint64(u32(r.First)) + 1
	}
	return Block{}, false
}

// Forward is a host's block.
func (m Mapping) Forward(host netip.Addr) (Block, bool) {
	per := m.blocksPerAddress()
	if !host.Is4() || per == 0 || host.Less(m.HostFirst) || m.HostLast.Less(host) {
		return Block{}, false
	}
	n := uint64(u32(host)) - uint64(u32(m.HostFirst))
	idx := n / per
	for _, r := range m.Public {
		size := uint64(u32(r.Last)) - uint64(u32(r.First)) + 1
		if idx < size {
			return m.block(n, addr4(u32(r.First)+uint32(idx)), n%per), true
		}
		idx -= size
	}
	return Block{}, false
}

func (m Mapping) block(host uint64, pub netip.Addr, slot uint64) Block {
	first := uint64(m.PortFirst) + slot*uint64(m.BlockSize)
	return Block{Host: addr4(u32(m.HostFirst) + uint32(host)), Public: pub, First: uint16(first), Last: uint16(first + uint64(m.BlockSize) - 1)}
}

// FormatRanges writes ranges as nat_mappings.public_ranges keeps them.
func FormatRanges(rs []Range) string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.First.String() + "-" + r.Last.String()
	}
	return strings.Join(out, ",")
}

// ParseRanges reads FormatRanges' form.
func ParseRanges(s string) ([]Range, error) {
	var out []Range
	for _, p := range strings.Split(s, ",") {
		a, b, ok := strings.Cut(strings.TrimSpace(p), "-")
		first, err1 := netip.ParseAddr(a)
		last, err2 := netip.ParseAddr(b)
		if !ok || err1 != nil || err2 != nil || !first.Is4() || !last.Is4() || last.Less(first) {
			return nil, fmt.Errorf("address range %q", p)
		}
		out = append(out, Range{first, last})
	}
	return out, nil
}

// PrefixRange is an IPv4 prefix as a range.
func PrefixRange(p netip.Prefix) Range {
	p = p.Masked()
	return Range{p.Addr(), addr4(u32(p.Addr()) | uint32(1<<(32-p.Bits())-1))}
}
