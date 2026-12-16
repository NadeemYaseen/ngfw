package snmp

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestOIDEncoding(t *testing.T) {
	for _, s := range []string{"1.3.6.1.2.1.2.2.1.10.3", "1.3.6", "", "1.3.6.1.4.1.2021.10.1.3.1", "1.3.6.1.300.5"} {
		var e encoder
		e.oid(MustOID(s), true)
		d := decoder{b: e.b, bo: binary.BigEndian}
		o, inc := d.oid()
		if d.err != nil || o.String() != s || !inc || len(d.b) != 0 {
			t.Errorf("%q: %v %v %v", s, o, inc, d.err)
		}
	}
	// The prefix form: 1.3.6.1.2.… is 4 sub-identifiers shorter on the wire.
	var e encoder
	e.oid(MustOID("1.3.6.1.2.1.2.1.0"), false)
	if e.b[0] != 4 || e.b[1] != 2 || len(e.b) != 4+16 {
		t.Fatalf("prefix form: % x", e.b)
	}
}

func TestVarBindRoundTrip(t *testing.T) {
	vbs := []VarBind{
		{MustOID("1.3.6.1.2.1.2.2.1.2.1"), String("wan0")},
		{MustOID("1.3.6.1.2.1.2.2.1.6.1"), Bytes([]byte{2, 0, 0, 0, 0, 1})},
		{MustOID("1.3.6.1.2.1.2.2.1.10.1"), Counter32(4000000000)},
		{MustOID("1.3.6.1.2.1.31.1.1.1.6.1"), Counter64(1 << 40)},
		{MustOID("1.3.6.1.2.1.2.2.1.3.1"), Integer(6)},
		{MustOID("1.3.6.1.2.1.1.2.0"), ObjectID(MustOID("1.3.6.1.4.1.8072"))},
		{MustOID("1.3.6.1.2.1.2.2.1.99.1"), exception(TypeNoSuchObject)},
	}
	var e encoder
	for _, v := range vbs {
		e.varbind(v)
	}
	if len(e.b)%4 != 0 {
		t.Fatal("not 4-byte aligned")
	}
	d := decoder{b: e.b, bo: binary.BigEndian}
	for _, want := range vbs {
		got := d.varbind()
		if got.Name.Compare(want.Name) != 0 || got.Value.Type != want.Value.Type || got.Value.Int != want.Value.Int ||
			string(got.Value.Str) != string(want.Value.Str) || got.Value.OID.Compare(want.Value.OID) != 0 {
			t.Errorf("got %+v, want %+v", got, want)
		}
	}
	if d.err != nil || len(d.b) != 0 {
		t.Fatal(d.err, len(d.b))
	}
	// A truncated payload is an error, not a panic.
	d = decoder{b: e.b[:len(e.b)-3], bo: binary.BigEndian}
	for d.err == nil && len(d.b) > 0 {
		d.varbind()
	}
	if d.err == nil {
		t.Fatal("truncation not detected")
	}
}

func testIfs() []Interface {
	return []Interface{
		{Name: "wan0", Alias: "Fibre", Type: IfTypeEthernet, MTU: 1500, SpeedBps: 10_000_000_000, MAC: []byte{2, 0, 0, 0, 0, 1}, AdminUp: true, OperUp: true,
			Physical: true, InOctets: 1<<32 + 5, InUcast: 10, OutOctets: 7},
		{Name: "lan0", Type: IfTypeL2VLAN, MTU: 1500, AdminUp: true},
	}
}

func TestTree(t *testing.T) {
	idx := map[string]int32{"wan0": 3, "lan0": 7}
	tr := NewTree(IFMIB(testIfs(), func(n string) int32 { return idx[n] }))
	get := func(s string) VarBind { return tr.Get(MustOID(s)) }
	if v := get("1.3.6.1.2.1.2.1.0"); v.Value.Int != 2 {
		t.Fatalf("ifNumber %+v", v)
	}
	if v := get("1.3.6.1.2.1.2.2.1.10.3"); v.Value.Type != TypeCounter32 || v.Value.Int != 5 {
		t.Fatalf("ifInOctets wraps at 32 bits: %+v", v)
	}
	if v := get("1.3.6.1.2.1.31.1.1.1.6.3"); v.Value.Type != TypeCounter64 || v.Value.Int != 1<<32+5 {
		t.Fatalf("ifHCInOctets %+v", v)
	}
	if v := get("1.3.6.1.2.1.2.2.1.5.3"); uint32(v.Value.Int) != 4294967295 {
		t.Fatalf("ifSpeed caps at 2^32-1: %+v", v)
	}
	if v := get("1.3.6.1.2.1.31.1.1.1.15.3"); v.Value.Int != 10000 {
		t.Fatalf("ifHighSpeed %+v", v)
	}
	if v := get("1.3.6.1.2.1.31.1.1.1.18.3"); string(v.Value.Str) != "Fibre" {
		t.Fatalf("ifAlias %+v", v)
	}
	if v := get("1.3.6.1.2.1.2.2.1.2.4"); v.Value.Type != TypeNoSuchInstance {
		t.Fatalf("missing row: %+v", v)
	}
	if v := get("1.3.6.1.2.1.2.2.1.12.3"); v.Value.Type != TypeNoSuchObject {
		t.Fatalf("deprecated column: %+v", v)
	}
	// A walk of ifDescr: the rows in ifIndex order, then the next column.
	r := searchRange{Start: MustOID("1.3.6.1.2.1.2.2.1.2")}
	var names []string
	for {
		v := tr.Next(r)
		if !v.Name.HasPrefix(MustOID("1.3.6.1.2.1.2.2.1.2")) {
			if v.Name.Compare(MustOID("1.3.6.1.2.1.2.2.1.3.3")) != 0 {
				t.Fatalf("after ifDescr: %v", v.Name)
			}
			break
		}
		names = append(names, string(v.Value.Str))
		r.Start = v.Name
	}
	if !slices.Equal(names, []string{"wan0", "lan0"}) {
		t.Fatalf("walk %v", names)
	}
	// Include, end of range, end of view.
	if v := tr.Next(searchRange{Start: MustOID("1.3.6.1.2.1.2.1.0"), Include: true}); v.Name.String() != "1.3.6.1.2.1.2.1.0" {
		t.Fatalf("include: %v", v.Name)
	}
	if v := tr.Next(searchRange{Start: MustOID("1.3.6.1.2.1.2.1.0"), End: MustOID("1.3.6.1.2.1.2.2")}); v.Value.Type != TypeEndOfMibView || v.Name.String() != "1.3.6.1.2.1.2.1.0" {
		t.Fatalf("end of range: %+v", v)
	}
	if v := tr.Next(searchRange{Start: MustOID("1.3.6.1.2.1.31.1.1.1.19.7")}); v.Value.Type != TypeEndOfMibView {
		t.Fatalf("end of view: %+v", v)
	}
	// GetBulk: ifNumber once, then rows of ifDescr and ifType.
	b := tr.Bulk(1, 3, []searchRange{{Start: MustOID("1.3.6.1.2.1.2.1")}, {Start: MustOID("1.3.6.1.2.1.2.2.1.2")}, {Start: MustOID("1.3.6.1.2.1.2.2.1.3")}})
	var got []string
	for _, v := range b {
		got = append(got, v.Name.String())
	}
	if !slices.Equal(got, []string{"1.3.6.1.2.1.2.1.0",
		"1.3.6.1.2.1.2.2.1.2.3", "1.3.6.1.2.1.2.2.1.3.3",
		"1.3.6.1.2.1.2.2.1.2.7", "1.3.6.1.2.1.2.2.1.3.7",
		"1.3.6.1.2.1.2.2.1.3.3", "1.3.6.1.2.1.2.2.1.4.3"}) {
		t.Fatalf("bulk %v", got)
	}
}

func TestIndexStore(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "ifindex.json")
	s, err := OpenIndexStore(p)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Index("wan0")
	b, _ := s.Index("lan0")
	if a2, _ := s.Index("wan0"); a != 1 || b != 2 || a2 != 1 {
		t.Fatal(a, b, a2)
	}
	s2, err := OpenIndexStore(p)
	if err != nil {
		t.Fatal(err)
	}
	if b2, _ := s2.Index("lan0"); b2 != 2 {
		t.Fatal("not persisted", b2)
	}
	if c, _ := s2.Index("dmz0"); c != 3 {
		t.Fatal("index reused", c)
	}
}

// master is a minimal AgentX master for the session test.
type master struct {
	t  *testing.T
	c  net.Conn
	id uint32
}

func (m *master) recv() (header, decoder) {
	m.t.Helper()
	hb := make([]byte, headerLen)
	_ = m.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(m.c, hb); err != nil {
		m.t.Fatal(err)
	}
	h, err := parseHeader(hb)
	if err != nil {
		m.t.Fatal(err)
	}
	p := make([]byte, h.Length)
	if _, err := io.ReadFull(m.c, p); err != nil {
		m.t.Fatal(err)
	}
	return h, decoder{b: p, bo: byteOrder(h.Flags)}
}

func (m *master) respond(h header, code uint16) {
	var e encoder
	e.u32(0)
	e.u16(code)
	e.u16(0)
	if _, err := m.c.Write(pdu(pduResponse, 0, 42, h.Transaction, h.Packet, e.b)); err != nil {
		m.t.Fatal(err)
	}
}

func (m *master) ask(typ uint8, payload []byte) []VarBind {
	m.t.Helper()
	m.id++
	if _, err := m.c.Write(pdu(typ, 0, 42, m.id, m.id, payload)); err != nil {
		m.t.Fatal(err)
	}
	for {
		h, d := m.recv()
		if h.Type != pduResponse || h.Packet != m.id {
			continue // a keepalive ping
		}
		d.u32()
		if code := d.u16(); code != errNoError {
			m.t.Fatalf("response error %d", code)
		}
		d.u16()
		var out []VarBind
		for len(d.b) > 0 && d.err == nil {
			out = append(out, d.varbind())
		}
		return out
	}
}

func TestSession(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "agentx")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	reads := 0
	sa := New(Options{Socket: sock, Subtrees: IFMIBTrees, Source: func(context.Context) ([]VarBind, error) {
		reads++
		return IFMIB(testIfs(), func(n string) int32 { return map[string]int32{"wan0": 1, "lan0": 2}[n] }), nil
	}})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { sa.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	m := &master{t: t, c: c}
	h, d := m.recv()
	if h.Type != pduOpen || h.Flags&flagNetworkByteOrder == 0 {
		t.Fatalf("open: %+v", h)
	}
	if to := d.u8(); to != 5 {
		t.Fatalf("timeout %d", to)
	}
	m.respond(h, errNoError)
	var regs []string
	for range IFMIBTrees {
		h, d := m.recv()
		if h.Type != pduRegister || h.Session != 42 {
			t.Fatalf("register: %+v", h)
		}
		d.u8()
		if prio := d.u8(); prio != 1 {
			t.Fatalf("priority %d", prio)
		}
		d.u8()
		d.u8()
		o, _ := d.oid()
		regs = append(regs, o.String())
		m.respond(h, errNoError)
	}
	if !slices.Equal(regs, []string{"1.3.6.1.2.1.2.1", "1.3.6.1.2.1.2.2", "1.3.6.1.2.1.31.1.1"}) {
		t.Fatalf("registered %v", regs)
	}

	var e encoder
	e.oid(MustOID("1.3.6.1.2.1.2.2.1.2.1"), false)
	e.oid(OID{}, false)
	if v := m.ask(pduGet, e.b); len(v) != 1 || string(v[0].Value.Str) != "wan0" {
		t.Fatalf("get: %+v", v)
	}
	e = encoder{}
	e.oid(MustOID("1.3.6.1.2.1.31.1.1.1.6"), false)
	e.oid(MustOID("1.3.6.1.2.1.31.1.1.1.7"), false)
	if v := m.ask(pduGetNext, e.b); len(v) != 1 || v[0].Value.Type != TypeCounter64 || v[0].Value.Int != 1<<32+5 {
		t.Fatalf("getnext: %+v", v)
	}
	e = encoder{}
	e.u16(0)
	e.u16(10)
	e.oid(MustOID("1.3.6.1.2.1.2.2.1.2"), false)
	e.oid(MustOID("1.3.6.1.2.1.2.2.1.3"), false)
	if v := m.ask(pduGetBulk, e.b); len(v) != 3 || string(v[1].Value.Str) != "lan0" || v[2].Value.Type != TypeEndOfMibView {
		t.Fatalf("getbulk: %+v", v)
	}
	if reads != 1 {
		t.Fatalf("snapshot read %d times within MaxAge", reads)
	}
	// A set is refused.
	m.id++
	if _, err := c.Write(pdu(pduTestSet, 0, 42, m.id, m.id, nil)); err != nil {
		t.Fatal(err)
	}
	h, d = m.recv()
	d.u32()
	if code := d.u16(); h.Type != pduResponse || code != errNotWritable {
		t.Fatalf("testset: %d", code)
	}

	// The master goes away; the subagent reconnects.
	c.Close()
	c2, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	m2 := &master{t: t, c: c2}
	if h, _ := m2.recv(); h.Type != pduOpen {
		t.Fatalf("reconnect: %+v", h)
	}
	c2.Close()
}
