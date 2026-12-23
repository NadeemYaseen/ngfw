package pppoesrv

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// FuzzHandle feeds pppd's side of the RADIUS exchange (SEC-03, network-service checklist item
// 5): any datagram is dropped or answered with a well-formed reply, never a panic.
func FuzzHandle(f *testing.F) {
	cfg := testConfig()
	cfg.Network.PPPoEServer.NoticeAddress = "100.64.255.2"
	cfg.Network.PPPoEServer.Profiles[0].Quota = &appconfig.PPPoEQuota{DailyMB: 1, DailyMinutes: 10}
	s := New(Options{Config: func() *appconfig.Config { return cfg }, Secret: passwords, Dir: f.TempDir(),
		Probe: fakeProbe{ifindex: map[string]int{"gc-pppoes": 7}}, Alive: func(int) bool { return true },
		Kill: func(int) error { return nil }, Now: func() time.Time { return testNow }})
	auth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	f.Add(request(auth, attr{typ: attrUserName, value: []byte("alice")}, attr{typ: attrUserPassword, value: papEncode("Alice-1", auth, s.secret)},
		attr{typ: attrCallingStationID, value: []byte("02:00:00:00:00:01")}))
	f.Add(request(auth, attr{typ: attrUserName, value: []byte("dave")}, attr{typ: attrCHAPPassword, value: make([]byte, 17)},
		attr{typ: attrCHAPChallenge, value: make([]byte, 16)}))
	f.Add(request(auth, attr{typ: attrUserName, value: []byte("bob")}, attr{vendor: vendorMicrosoft, typ: msCHAPChallenge, value: make([]byte, 16)},
		attr{vendor: vendorMicrosoft, typ: msCHAP2Response, value: make([]byte, 50)}))
	acct := request(auth, attr{typ: attrAcctStatusType, value: []byte{0, 0, 0, 1}})
	acct[0] = codeAccountingRequest
	f.Add(acct)
	f.Fuzz(func(t *testing.T, b []byte) {
		out := s.Handle(b)
		if out == nil {
			return
		}
		if len(out) < 20 || int(binary.BigEndian.Uint16(out[2:4])) != len(out) || out[1] != b[1] {
			t.Fatalf("malformed reply %x to %x", out, b)
		}
		if _, err := parse(out); err != nil {
			t.Fatalf("reply does not parse: %v", err)
		}
	})
}

// FuzzDNSAnswer feeds the notice page's DNS responder, which any subscriber in notice mode
// reaches (ADR-0093 §4).
func FuzzDNSAnswer(f *testing.F) {
	f.Add([]byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1})
	f.Add([]byte{0, 1, 0x28, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 28, 0, 1})
	notice := netip.MustParseAddr("100.64.255.2")
	f.Fuzz(func(t *testing.T, q []byte) {
		a := dnsAnswer(q, notice)
		if a == nil {
			return
		}
		if len(a) < 12 || a[0] != q[0] || a[1] != q[1] || a[2]&0x80 == 0 || len(a) > len(q)+16 {
			t.Fatalf("answer %x to %x", a, q)
		}
	})
}
