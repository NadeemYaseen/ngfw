package hasync

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// Packed messages (AGT-11, ADR-0180) carry connections and NAT sessions in a compact binary
// form: about a fifth of the JSON's size, and far cheaper to build and read. A node sends them
// only once the peer's ack has said it reads them, so a pair in a rolling upgrade keeps
// syncing in JSON.
//
//	u8 version (1)
//	u8 zones, then per zone: u8 length, name
//	u32 connections, then per connection: u8 zone, u8 protocol, u8 flags (1: IPv6),
//	    source and destination (4 or 16 bytes each), u16 source port, u16 destination port
//	u32 NAT sessions, then per session: u8 protocol, u8 flags (1: established, 2: VRF follows),
//	    inside, outside, remote (IPv4 address, u16 port each), [u32 VRF]
const packedVersion = 1

const (
	packedIPv6        = 1
	packedEstablished = 1
	packedVRF         = 2
)

var errPacked = errors.New("malformed packed session message")

func pack(ss []Session, nat []NATSession) ([]byte, error) {
	zones := map[string]byte{}
	var names []string
	for _, s := range ss {
		if _, ok := zones[s.Zone]; ok {
			continue
		}
		if len(names) == 255 || len(s.Zone) > 255 {
			return nil, fmt.Errorf("zone %q: too many zones or too long a name to pack", s.Zone)
		}
		zones[s.Zone] = byte(len(names))
		names = append(names, s.Zone)
	}
	b := make([]byte, 0, 2+len(names)*16+8+len(ss)*15+len(nat)*24)
	b = append(b, packedVersion, byte(len(names)))
	for _, z := range names {
		b = append(b, byte(len(z)))
		b = append(b, z...)
	}
	b = binary.BigEndian.AppendUint32(b, uint32(len(ss)))
	for _, s := range ss {
		var flags byte
		switch {
		case s.Src.Is4() && s.Dst.Is4():
		case s.Src.Is6() && s.Dst.Is6() && !s.Src.Is4In6() && !s.Dst.Is4In6():
			flags = packedIPv6
		default:
			return nil, fmt.Errorf("connection %s > %s: addresses of two families", s.Src, s.Dst)
		}
		b = append(b, zones[s.Zone], s.Proto, flags)
		b = append(b, s.Src.AsSlice()...)
		b = append(b, s.Dst.AsSlice()...)
		b = binary.BigEndian.AppendUint16(b, s.SPort)
		b = binary.BigEndian.AppendUint16(b, s.DPort)
	}
	b = binary.BigEndian.AppendUint32(b, uint32(len(nat)))
	for _, x := range nat {
		if !x.Inside.Addr().Is4() || !x.Outside.Addr().Is4() || !x.Remote.Addr().Is4() {
			return nil, fmt.Errorf("NAT session %s: not IPv4", x.Inside)
		}
		var flags byte
		if x.Established {
			flags |= packedEstablished
		}
		if x.VRF != 0 {
			flags |= packedVRF
		}
		b = append(b, x.Proto, flags)
		for _, ap := range []netip.AddrPort{x.Inside, x.Outside, x.Remote} {
			a := ap.Addr().As4()
			b = append(b, a[:]...)
			b = binary.BigEndian.AppendUint16(b, ap.Port())
		}
		if x.VRF != 0 {
			b = binary.BigEndian.AppendUint32(b, x.VRF)
		}
	}
	return b, nil
}

// unpacker reads a packed message; any read past its end sets bad.
type unpacker struct {
	b   []byte
	bad bool
}

func (u *unpacker) take(n int) []byte {
	if u.bad || n > len(u.b) {
		u.bad = true
		return make([]byte, n)
	}
	out := u.b[:n]
	u.b = u.b[n:]
	return out
}

func (u *unpacker) u8() byte    { return u.take(1)[0] }
func (u *unpacker) u16() uint16 { return binary.BigEndian.Uint16(u.take(2)) }
func (u *unpacker) u32() uint32 { return binary.BigEndian.Uint32(u.take(4)) }

func (u *unpacker) addr(n int) netip.Addr {
	a, _ := netip.AddrFromSlice(u.take(n))
	return a
}

func unpack(b []byte) ([]Session, []NATSession, error) {
	u := &unpacker{b: b}
	if v := u.u8(); v != packedVersion {
		return nil, nil, fmt.Errorf("packed session message version %d unknown", v)
	}
	names := make([]string, u.u8())
	for k := range names {
		names[k] = string(u.take(int(u.u8())))
	}
	// A count is checked against what is left, so a forged one cannot make a huge slice.
	n := int(u.u32())
	if u.bad || n > len(u.b)/15 {
		return nil, nil, errPacked
	}
	ss := make([]Session, n)
	for k := range ss {
		z, proto, flags := u.u8(), u.u8(), u.u8()
		if int(z) >= len(names) {
			return nil, nil, errPacked
		}
		al := 4
		if flags&packedIPv6 != 0 {
			al = 16
		}
		ss[k] = Session{Zone: names[z], Proto: proto, Src: u.addr(al), Dst: u.addr(al), SPort: u.u16(), DPort: u.u16()}
	}
	m := int(u.u32())
	if u.bad || m > len(u.b)/20 {
		return nil, nil, errPacked
	}
	nat := make([]NATSession, m)
	for k := range nat {
		proto, flags := u.u8(), u.u8()
		var eps [3]netip.AddrPort
		for e := range eps {
			eps[e] = netip.AddrPortFrom(u.addr(4), u.u16())
		}
		nat[k] = NATSession{Proto: proto, Inside: eps[0], Outside: eps[1], Remote: eps[2], Established: flags&packedEstablished != 0}
		if flags&packedVRF != 0 {
			nat[k].VRF = u.u32()
		}
	}
	if u.bad || len(u.b) != 0 {
		return nil, nil, errPacked
	}
	return ss, nat, nil
}
