package snmp

import (
	"context"
	"testing"
)

// FuzzHandle feeds arbitrary PDUs from the master to the subagent's request handler and the
// header parser (SEC-08 item 5): no panic, and every answered request is a well-formed
// Response.
func FuzzHandle(f *testing.F) {
	var e encoder
	e.oid(MustOID("1.3.6.1.2.1.2.2.1.2"), false)
	e.oid(MustOID("1.3.6.1.2.1.2.2.1.3"), false)
	f.Add(uint8(pduGetNext), uint8(flagNetworkByteOrder), e.b)
	f.Add(uint8(pduGet), uint8(0), e.b)
	bulk := append([]byte{0, 0, 0, 10}, e.b...)
	f.Add(uint8(pduGetBulk), uint8(flagNetworkByteOrder|flagNonDefaultContext), bulk)
	f.Add(uint8(pduTestSet), uint8(0), []byte{})
	sa := New(Options{Source: func(context.Context) ([]VarBind, error) {
		return IFMIB(testIfs(), func(n string) int32 { return map[string]int32{"wan0": 1, "lan0": 2}[n] }), nil
	}})
	f.Fuzz(func(t *testing.T, typ, flags uint8, payload []byte) {
		h := header{Version: 1, Type: typ, Flags: flags, Session: 1, Transaction: 2, Packet: 3, Length: uint32(len(payload))}
		resp, send := sa.handle(t.Context(), h, payload)
		if !send {
			return
		}
		rh, err := parseHeader(resp)
		if err != nil || rh.Type != pduResponse || int(rh.Length) != len(resp)-headerLen || rh.Packet != 3 {
			t.Fatalf("bad response header %+v: %v", rh, err)
		}
		d := decoder{b: resp[headerLen:], bo: byteOrder(rh.Flags)}
		d.u32()
		d.u16()
		d.u16()
		for d.err == nil && len(d.b) > 0 {
			d.varbind()
		}
		if d.err != nil {
			t.Fatalf("response does not decode: %v", d.err)
		}
		// The header parser on the raw bytes too.
		raw := pdu(typ, flags, 1, 2, 3, payload)
		_, _ = parseHeader(raw)
	})
}
