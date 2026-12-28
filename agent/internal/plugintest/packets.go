package plugintest

import (
	"bytes"
	"encoding/binary"
	"net/netip"
)

// Packet builders for the node tests: IPv4 headers with valid checksums (ip4-input checks
// them) and the transport payloads gdpi classifies.

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// IP4 is an IPv4 packet: Options pads the header (a multiple of 4 bytes), FragOffset is in
// 8-byte units, TotalLen overrides the length field (0: the real length).
type IP4 struct {
	Src, Dst   netip.Addr
	Proto      uint8
	Options    []byte
	FragOffset uint16
	TotalLen   uint16
	Payload    []byte
}

// Bytes encodes the packet.
func (p IP4) Bytes() []byte {
	hl := 20 + len(p.Options)
	b := make([]byte, hl+len(p.Payload))
	b[0] = 0x40 | byte(hl/4)
	n := uint16(len(b))
	if p.TotalLen != 0 {
		n = p.TotalLen
	}
	binary.BigEndian.PutUint16(b[2:], n)
	binary.BigEndian.PutUint16(b[4:], 1)
	binary.BigEndian.PutUint16(b[6:], p.FragOffset&0x1fff)
	b[8] = 64
	b[9] = p.Proto
	s, d := p.Src.As4(), p.Dst.As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	copy(b[20:], p.Options)
	binary.BigEndian.PutUint16(b[10:], checksum(b[:hl]))
	copy(b[hl:], p.Payload)
	return b
}

// IP6 is an IPv6 packet. Ext is the extension headers' bytes, the first one's type in Next
// (Proto when there are none); each header's own next-header byte must lead to Proto.
type IP6 struct {
	Src, Dst netip.Addr
	Proto    uint8
	Next     uint8
	Ext      []byte
	Payload  []byte
}

// Bytes encodes the packet.
func (p IP6) Bytes() []byte {
	b := make([]byte, 40, 40+len(p.Ext)+len(p.Payload))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:], uint16(len(p.Ext)+len(p.Payload)))
	b[6] = p.Proto
	if len(p.Ext) > 0 {
		b[6] = p.Next
	}
	b[7] = 64
	s, d := p.Src.As16(), p.Dst.As16()
	copy(b[8:], s[:])
	copy(b[24:], d[:])
	return append(append(b, p.Ext...), p.Payload...)
}

// DestOpts is an IPv6 destination options header of 8 bytes (PadN) followed by next.
func DestOpts(next uint8) []byte { return []byte{next, 0, 1, 4, 0, 0, 0, 0} }

// Fragment is an IPv6 fragment header followed by next: offset in 8-byte units, more fragments.
func Fragment(next uint8, offset uint16, more bool) []byte {
	b := []byte{next, 0, 0, 0, 0, 0, 0, 7}
	v := offset << 3
	if more {
		v |= 1
	}
	binary.BigEndian.PutUint16(b[2:], v)
	return b
}

// ICMP6Echo is an echo request (the checksum is not checked on the way through).
func ICMP6Echo() []byte { return []byte{128, 0, 0, 0, 0, 1, 0, 1, 'g', 'c'} }

// TCP is a segment without options (the checksum is not checked on the way through).
func TCP(sport, dport uint16, flags uint8, seq, ack uint32, payload []byte) []byte {
	b := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint32(b[4:], seq)
	binary.BigEndian.PutUint32(b[8:], ack)
	b[12] = 5 << 4
	b[13] = flags
	binary.BigEndian.PutUint16(b[14:], 65535)
	copy(b[20:], payload)
	return b
}

// UDP is a datagram.
func UDP(sport, dport uint16, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	copy(b[8:], payload)
	return b
}

// ICMPEcho is an echo request.
func ICMPEcho() []byte {
	b := []byte{8, 0, 0, 0, 0, 1, 0, 1, 'g', 'c'}
	binary.BigEndian.PutUint16(b[2:], checksum(b))
	return b
}

// ClientHello is a TLS 1.2 record with a ClientHello naming sni.
func ClientHello(sni string) []byte {
	name := []byte(sni)
	var ext bytes.Buffer
	_ = binary.Write(&ext, binary.BigEndian, []uint16{0, uint16(len(name) + 5), uint16(len(name) + 3)})
	ext.WriteByte(0)
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(name)))
	ext.Write(name)
	ext.Write([]byte{0, 10, 0, 4, 0, 2, 0, 0x1d})                 // supported groups: x25519
	ext.Write([]byte{0, 16, 0, 5, 0, 3, 2, 'h', '2'})             // ALPN h2
	ext.Write([]byte{0, 13, 0, 4, 0, 2, 4, 3})                    // signature algorithms
	ext.Write([]byte{0, 43, 0, 3, 2, 3, 3})                       // supported versions: TLS 1.2
	body := append([]byte{3, 3}, make([]byte, 32)...)             // version, random
	body = append(body, 0)                                        // session id
	body = append(body, 0, 4, 0x13, 0x01, 0xc0, 0x2f, 1, 0)       // ciphers, compression
	body = binary.BigEndian.AppendUint16(body, uint16(ext.Len())) // extensions
	body = append(body, ext.Bytes()...)
	hs := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	rec := append([]byte{0x16, 3, 1}, byte(len(hs)>>8), byte(len(hs)))
	return append(rec, hs...)
}

// ServerHello is a TLS 1.2 record with a ServerHello choosing ECDHE-RSA-AES128-GCM-SHA256.
func ServerHello() []byte {
	body := append([]byte{3, 3}, make([]byte, 32)...) // version, random
	body = append(body, 0, 0xc0, 0x2f, 0, 0, 0)       // session id, cipher, compression, no extensions
	hs := append([]byte{2, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 3, 3, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

// Eth is an Ethernet frame from src to dst carrying an IPv4 or IPv6 packet.
func Eth(dst, src [6]byte, pkt []byte) []byte {
	b := append(append(dst[:], src[:]...), 0x08, 0x00)
	if len(pkt) > 0 && pkt[0]>>4 == 6 {
		b[12], b[13] = 0x86, 0xdd
	}
	return append(b, pkt...)
}

// Pcap writes packets as a pcap file (LINKTYPE_RAW: IPv4 or IPv6); the packet generator
// replays the bytes into the node it is given.
func Pcap(pkts ...[]byte) []byte { return pcapLink(101, pkts) }

// PcapEth writes Ethernet frames as a pcap file (LINKTYPE_ETHERNET).
func PcapEth(frames ...[]byte) []byte { return pcapLink(1, frames) }

func pcapLink(link uint32, pkts [][]byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, []uint32{0xa1b2c3d4})
	_ = binary.Write(&b, binary.LittleEndian, []uint16{2, 4})
	_ = binary.Write(&b, binary.LittleEndian, []uint32{0, 0, 65535, link})
	for i, p := range pkts {
		_ = binary.Write(&b, binary.LittleEndian, []uint32{uint32(1 + i), 0, uint32(len(p)), uint32(len(p))})
		b.Write(p)
	}
	return b.Bytes()
}
