// Package snmp is the agent's AgentX subagent (RFC 2741, ADR-0080): it serves IF-MIB from VPP's
// interface counters to net-snmp's snmpd, which handles SNMP itself (v2c, v3 USM).
//
// Only what a read-only subagent needs is implemented: Open, Close, Register, Get, GetNext,
// GetBulk, Response and Ping. Set requests are refused.
package snmp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// OID is an object identifier.
type OID []uint32

// ParseOID parses dotted notation ("1.3.6.1.2.1.2.2" or ".1.3.6...").
func ParseOID(s string) (OID, error) {
	s = strings.TrimPrefix(s, ".")
	if s == "" {
		return OID{}, nil
	}
	parts := strings.Split(s, ".")
	o := make(OID, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("oid %q: %w", s, err)
		}
		o[i] = uint32(n)
	}
	return o, nil
}

// MustOID is ParseOID for constants.
func MustOID(s string) OID {
	o, err := ParseOID(s)
	if err != nil {
		panic(err)
	}
	return o
}

func (o OID) String() string {
	var b strings.Builder
	for i, n := range o {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.FormatUint(uint64(n), 10))
	}
	return b.String()
}

// Compare orders OIDs lexicographically (RFC 2741 §5.1).
func (o OID) Compare(p OID) int { return slices.Compare(o, p) }

// HasPrefix reports whether p is a prefix of o (o is in the subtree p).
func (o OID) HasPrefix(p OID) bool { return len(o) >= len(p) && slices.Equal(o[:len(p)], p) }

// Append returns o followed by subids, without aliasing o.
func (o OID) Append(subids ...uint32) OID {
	out := make(OID, 0, len(o)+len(subids))
	return append(append(out, o...), subids...)
}

// PDU types (RFC 2741 §6.1).
const (
	pduOpen     = 1
	pduClose    = 2
	pduRegister = 3
	pduGet      = 5
	pduGetNext  = 6
	pduGetBulk  = 7
	pduTestSet  = 8
	pduCommit   = 9
	pduUndo     = 10
	pduCleanup  = 11
	pduPing     = 13
	pduResponse = 18
)

// Header flags.
const (
	flagNonDefaultContext = 0x08
	flagNetworkByteOrder  = 0x10
)

// Variable types (RFC 2741 §5.4).
const (
	TypeInteger        = 2
	TypeOctetString    = 4
	TypeNull           = 5
	TypeOID            = 6
	TypeIPAddress      = 64
	TypeCounter32      = 65
	TypeGauge32        = 66
	TypeTimeTicks      = 67
	TypeCounter64      = 70
	TypeNoSuchObject   = 128
	TypeNoSuchInstance = 129
	TypeEndOfMibView   = 130
)

// Response errors (RFC 2741 §6.2.16).
const (
	errNoError       = 0
	errGenErr        = 5
	errNotWritable   = 17
	errProcessing    = 268
	errParseError    = 266
	errRequestDenied = 267
)

// Close reasons (RFC 2741 §6.2.2).
const closeShutdown = 5

// Value is a typed variable value.
type Value struct {
	Type uint16
	Int  int64  // Integer, Counter32, Gauge32, TimeTicks, Counter64
	Str  []byte // OctetString, IpAddress
	OID  OID    // ObjectIdentifier
}

// Integer, Counter32, Gauge32, Counter64, String and TimeTicks build values.
func Integer(v int64) Value    { return Value{Type: TypeInteger, Int: v} }
func Counter32(v uint32) Value { return Value{Type: TypeCounter32, Int: int64(v)} }
func Gauge32(v uint32) Value   { return Value{Type: TypeGauge32, Int: int64(v)} }
func TimeTicks(v uint32) Value { return Value{Type: TypeTimeTicks, Int: int64(v)} }
func Counter64(v uint64) Value { return Value{Type: TypeCounter64, Int: int64(v)} }
func String(s string) Value    { return Value{Type: TypeOctetString, Str: []byte(s)} }
func Bytes(b []byte) Value     { return Value{Type: TypeOctetString, Str: b} }
func ObjectID(o OID) Value     { return Value{Type: TypeOID, OID: o} }
func exception(t uint16) Value { return Value{Type: t} }
func (v Value) isNumber() bool {
	return v.Type == TypeInteger || v.Type == TypeCounter32 || v.Type == TypeGauge32 || v.Type == TypeTimeTicks
}
func (v Value) isStringy() bool { return v.Type == TypeOctetString || v.Type == TypeIPAddress }

// VarBind is a name and its value.
type VarBind struct {
	Name  OID
	Value Value
}

// searchRange is a request's start (inclusive when include) and end (exclusive; empty = none).
type searchRange struct {
	Start   OID
	Include bool
	End     OID
}

// header is the fixed 20-byte PDU header.
type header struct {
	Version     uint8
	Type        uint8
	Flags       uint8
	Session     uint32
	Transaction uint32
	Packet      uint32
	Length      uint32
}

const headerLen = 20

// encoder writes PDU payloads in network byte order (the subagent always sets the flag).
type encoder struct{ b []byte }

func (e *encoder) u8(v uint8)   { e.b = append(e.b, v) }
func (e *encoder) u16(v uint16) { e.b = binary.BigEndian.AppendUint16(e.b, v) }
func (e *encoder) u32(v uint32) { e.b = binary.BigEndian.AppendUint32(e.b, v) }
func (e *encoder) u64(v uint64) { e.b = binary.BigEndian.AppendUint64(e.b, v) }

func (e *encoder) oid(o OID, include bool) {
	prefix := uint8(0)
	// 1.3.6.1.x.… is sent as prefix x (RFC 2741 §5.1), x in 1..255.
	if len(o) >= 5 && o[0] == 1 && o[1] == 3 && o[2] == 6 && o[3] == 1 && o[4] > 0 && o[4] < 256 {
		prefix, o = uint8(o[4]), o[5:]
	}
	e.u8(uint8(len(o)))
	e.u8(prefix)
	if include {
		e.u8(1)
	} else {
		e.u8(0)
	}
	e.u8(0)
	for _, n := range o {
		e.u32(n)
	}
}

func (e *encoder) octets(s []byte) {
	e.u32(uint32(len(s)))
	e.b = append(e.b, s...)
	for len(e.b)%4 != 0 {
		e.b = append(e.b, 0)
	}
}

func (e *encoder) varbind(v VarBind) {
	e.u16(v.Value.Type)
	e.u16(0)
	e.oid(v.Name, false)
	switch {
	case v.Value.isNumber():
		e.u32(uint32(v.Value.Int))
	case v.Value.Type == TypeCounter64:
		e.u64(uint64(v.Value.Int))
	case v.Value.isStringy():
		e.octets(v.Value.Str)
	case v.Value.Type == TypeOID:
		e.oid(v.Value.OID, false)
	}
}

// pdu frames a payload with its header.
func pdu(typ uint8, flags uint8, session, transaction, packet uint32, payload []byte) []byte {
	b := make([]byte, headerLen, headerLen+len(payload))
	b[0], b[1], b[2] = 1, typ, flags|flagNetworkByteOrder
	binary.BigEndian.PutUint32(b[4:], session)
	binary.BigEndian.PutUint32(b[8:], transaction)
	binary.BigEndian.PutUint32(b[12:], packet)
	binary.BigEndian.PutUint32(b[16:], uint32(len(payload)))
	return append(b, payload...)
}

func parseHeader(b []byte) (header, error) {
	if len(b) < headerLen {
		return header{}, errors.New("agentx: short header")
	}
	h := header{Version: b[0], Type: b[1], Flags: b[2]}
	if h.Version != 1 {
		return h, fmt.Errorf("agentx: version %d", h.Version)
	}
	bo := byteOrder(h.Flags)
	h.Session, h.Transaction, h.Packet, h.Length = bo.Uint32(b[4:]), bo.Uint32(b[8:]), bo.Uint32(b[12:]), bo.Uint32(b[16:])
	if h.Length%4 != 0 || h.Length > 1<<20 {
		return h, fmt.Errorf("agentx: payload length %d", h.Length)
	}
	return h, nil
}

func byteOrder(flags uint8) binary.ByteOrder {
	if flags&flagNetworkByteOrder != 0 {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

// decoder reads a payload in the sender's byte order.
type decoder struct {
	b   []byte
	bo  binary.ByteOrder
	err error
}

func (d *decoder) need(n int) bool {
	if d.err != nil {
		return false
	}
	if len(d.b) < n {
		d.err = errors.New("agentx: truncated payload")
		return false
	}
	return true
}

func (d *decoder) u8() uint8 {
	if !d.need(1) {
		return 0
	}
	v := d.b[0]
	d.b = d.b[1:]
	return v
}

func (d *decoder) u16() uint16 {
	if !d.need(2) {
		return 0
	}
	v := d.bo.Uint16(d.b)
	d.b = d.b[2:]
	return v
}

func (d *decoder) u32() uint32 {
	if !d.need(4) {
		return 0
	}
	v := d.bo.Uint32(d.b)
	d.b = d.b[4:]
	return v
}

func (d *decoder) u64() uint64 {
	if !d.need(8) {
		return 0
	}
	v := d.bo.Uint64(d.b)
	d.b = d.b[8:]
	return v
}

func (d *decoder) oid() (OID, bool) {
	n, prefix, include := d.u8(), d.u8(), d.u8()
	d.u8()
	var o OID
	if prefix != 0 {
		o = OID{1, 3, 6, 1, uint32(prefix)}
	}
	if !d.need(4 * int(n)) {
		return nil, false
	}
	for range n {
		o = append(o, d.u32())
	}
	if o == nil {
		o = OID{}
	}
	return o, include != 0
}

func (d *decoder) octets() []byte {
	n := d.u32()
	padded := int(n+3) &^ 3
	if !d.need(padded) || int(n) > padded {
		return nil
	}
	s := slices.Clone(d.b[:n])
	d.b = d.b[padded:]
	return s
}

func (d *decoder) varbind() VarBind {
	t := d.u16()
	d.u16()
	name, _ := d.oid()
	v := VarBind{Name: name, Value: Value{Type: t}}
	switch {
	case v.Value.isNumber():
		v.Value.Int = int64(d.u32())
	case t == TypeCounter64:
		v.Value.Int = int64(d.u64())
	case v.Value.isStringy():
		v.Value.Str = d.octets()
	case t == TypeOID:
		v.Value.OID, _ = d.oid()
	}
	return v
}

// ranges reads a SearchRangeList up to the end of the payload.
func (d *decoder) ranges() []searchRange {
	var out []searchRange
	for d.err == nil && len(d.b) > 0 {
		start, inc := d.oid()
		end, _ := d.oid()
		out = append(out, searchRange{Start: start, Include: inc, End: end})
	}
	return out
}

// skipContext skips the optional context octet string of a request.
func (d *decoder) skipContext(flags uint8) {
	if flags&flagNonDefaultContext != 0 {
		d.octets()
	}
}
