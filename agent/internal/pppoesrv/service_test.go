package pppoesrv

import (
	"bytes"
	"crypto/md5" //nolint:gosec // test vectors of RFC 2865
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

var testNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func testConfig() *appconfig.Config {
	return &appconfig.Config{
		Identity: &appconfig.Identity{
			Groups: []appconfig.NetworkGroup{{Name: "subs"}, {Name: "staff"}},
			Users: []appconfig.NetworkUser{
				{Name: "alice", Password: "secret://nu-alice", Groups: []string{"subs"}},
				{Name: "bob", Password: "secret://nu-bob", Groups: []string{"subs"}, PPPoEProfile: "biz", PPPoEAddress: "100.65.0.10"},
				{Name: "carol", Password: "secret://nu-carol", Groups: []string{"staff"}},
				{Name: "dave", Password: "secret://nu-dave", Groups: []string{"subs"}, Expires: "2026-12-23T13:00:00Z"},
				{Name: "erin", Password: "secret://nu-erin", Groups: []string{"subs"}, Services: []string{"vpn"}},
			},
		},
		Network: appconfig.Network{PPPoEServer: &appconfig.PPPoEServer{Name: "subs", Interfaces: []string{"lan"}, Address: "100.64.255.1",
			DirectoryGroups: []string{"subs"}, DefaultProfile: "home", Auth: []string{"pap", "chap", "mschapv2"},
			Profiles: []appconfig.PPPoEProfile{{Name: "home", Pool: "100.64.0.0/29"}, {Name: "biz", Pool: "100.65.0.0/24", DNS: []string{"9.9.9.9"}}}}},
	}
}

type fakeProbe struct {
	ifindex map[string]int
	proc    string
}

func (p fakeProbe) IfIndex(name string) int       { return p.ifindex[name] }
func (p fakeProbe) ProcNetPPPoE() ([]byte, error) { return []byte(p.proc), nil }
func passwords(ref string) (string, error) {
	if v, ok := map[string]string{"secret://nu-alice": "Alice-1", "secret://nu-bob": "Bob-1", "secret://nu-carol": "Carol-1", "secret://nu-dave": "Dave-1", "secret://nu-erin": "Erin-1"}[ref]; ok {
		return v, nil
	}
	return "", fmt.Errorf("no secret %s", ref)
}

func newTest(t *testing.T, cfg *appconfig.Config) (*Service, *[]int) {
	t.Helper()
	var killed []int
	s := New(Options{Config: func() *appconfig.Config { return cfg }, Secret: passwords, Dir: t.TempDir(),
		Probe: fakeProbe{ifindex: map[string]int{"gc-pppoes": 7}}, Alive: func(int) bool { return true },
		Kill: func(pid int) error { killed = append(killed, pid); return nil }, Now: func() time.Time { return testNow }})
	return s, &killed
}

// request encodes an Access-Request.
func request(auth [16]byte, attrs ...attr) []byte {
	b := []byte{codeAccessRequest, 9, 0, 0}
	b = append(b, auth[:]...)
	for _, a := range attrs {
		if a.vendor == 0 {
			b = append(b, a.typ, byte(2+len(a.value)))
		} else {
			b = append(b, attrVendorSpecific, byte(8+len(a.value)))
			b = binary.BigEndian.AppendUint32(b, a.vendor)
			b = append(b, a.typ, byte(2+len(a.value)))
		}
		b = append(b, a.value...)
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

func papEncode(pw string, auth [16]byte, secret []byte) []byte {
	p := []byte(pw)
	for len(p)%16 != 0 || len(p) == 0 {
		p = append(p, 0)
	}
	out := make([]byte, len(p))
	prev := auth[:]
	for i := 0; i < len(p); i += 16 {
		h := md5.New() //nolint:gosec // RFC 2865
		h.Write(secret)
		h.Write(prev)
		x := h.Sum(nil)
		for j := 0; j < 16; j++ {
			out[i+j] = p[i+j] ^ x[j]
		}
		prev = out[i : i+16]
	}
	return out
}

func pap(s *Service, user, pw string) *packet {
	auth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	out := s.Handle(request(auth, attr{typ: attrUserName, value: []byte(user)}, attr{typ: attrUserPassword, value: papEncode(pw, auth, s.secret)},
		attr{typ: attrCallingStationID, value: []byte("02:00:00:00:00:01")}))
	p, err := parse(out)
	if err != nil {
		panic(err)
	}
	return p
}

func addrOf(t *testing.T, p *packet) netip.Addr {
	t.Helper()
	if p.code != codeAccessAccept {
		t.Fatalf("code %d, want accept", p.code)
	}
	v, ok := p.get(0, attrFramedIPAddress)
	if !ok || len(v) != 4 {
		t.Fatal("no Framed-IP-Address")
	}
	return netip.AddrFrom4([4]byte(v))
}

func TestAccessPAPAndAddresses(t *testing.T) {
	s, _ := newTest(t, testConfig())
	a := addrOf(t, pap(s, "alice", "Alice-1"))
	if !netip.MustParsePrefix("100.64.0.0/29").Contains(a) || a == netip.MustParseAddr("100.64.0.0") || a == netip.MustParseAddr("100.64.0.7") {
		t.Fatalf("alice got %s", a)
	}
	if b := addrOf(t, pap(s, "ALICE", "Alice-1")); b != a {
		t.Fatalf("alice redialling got %s, had %s", b, a)
	}
	p := pap(s, "bob", "Bob-1")
	if got := addrOf(t, p); got != netip.MustParseAddr("100.65.0.10") {
		t.Fatalf("bob's static address: %s", got)
	}
	if dns, _ := p.get(vendorMicrosoft, msPrimaryDNSServer); netip.AddrFrom4([4]byte(dns)).String() != "9.9.9.9" {
		t.Fatalf("bob's DNS %v", dns)
	}
	if _, ok := p.get(0, attrSessionTimeout); ok {
		t.Fatal("bob does not expire")
	}
	d := pap(s, "dave", "Dave-1")
	if v, ok := d.get(0, attrSessionTimeout); !ok || binary.BigEndian.Uint32(v) != 3600 {
		t.Fatalf("dave expires in an hour: %v", v)
	}
	for _, c := range []struct{ user, pw string }{{"alice", "wrong"}, {"carol", "Carol-1"}, {"erin", "Erin-1"}, {"nobody", "x"}} {
		if p := pap(s, c.user, c.pw); p.code != codeAccessReject {
			t.Errorf("%s accepted", c.user)
		}
	}
	// The pool /29 has 6 usable addresses; alice and dave hold two.
	cfg := testConfig()
	for i := 0; i < 4; i++ {
		cfg.Identity.Users = append(cfg.Identity.Users, appconfig.NetworkUser{Name: fmt.Sprintf("u%d", i), Password: "secret://nu-alice", Groups: []string{"subs"}})
	}
	cfg.Identity.Users = append(cfg.Identity.Users, appconfig.NetworkUser{Name: "late", Password: "secret://nu-alice", Groups: []string{"subs"}})
	s.Config = func() *appconfig.Config { return cfg }
	seen := map[netip.Addr]string{}
	for _, u := range []string{"alice", "dave", "u0", "u1", "u2", "u3"} {
		a := addrOf(t, pap(s, u, map[string]string{"dave": "Dave-1"}[u]+map[bool]string{true: "Alice-1"}[u != "dave"]))
		if other, dup := seen[a]; dup {
			t.Fatalf("%s and %s both got %s", u, other, a)
		}
		seen[a] = u
	}
	if p := pap(s, "late", "Alice-1"); p.code != codeAccessReject {
		t.Fatal("an exhausted pool still gave an address")
	}
}

func TestAccessCHAPAndMSCHAPv2(t *testing.T) {
	s, _ := newTest(t, testConfig())
	auth := [16]byte{9, 9, 9}
	challenge := []byte("0123456789abcdef")
	h := md5.New() //nolint:gosec // RFC 1994
	h.Write([]byte{5})
	h.Write([]byte("Alice-1"))
	h.Write(challenge)
	out, _ := parse(s.Handle(request(auth, attr{typ: attrUserName, value: []byte("alice")},
		attr{typ: attrCHAPPassword, value: append([]byte{5}, h.Sum(nil)...)}, attr{typ: attrCHAPChallenge, value: challenge})))
	addrOf(t, out)

	peer := []byte("fedcba9876543210")
	resp := make([]byte, 50)
	resp[0] = 3
	copy(resp[2:18], peer)
	copy(resp[26:], ntResponse(challenge, peer, "alice", "Alice-1"))
	out, _ = parse(s.Handle(request(auth, attr{typ: attrUserName, value: []byte("alice")},
		attr{typ: msCHAPChallenge, vendor: vendorMicrosoft, value: challenge}, attr{typ: msCHAP2Response, vendor: vendorMicrosoft, value: resp})))
	addrOf(t, out)
	ok, _ := out.get(vendorMicrosoft, msCHAP2Success)
	if len(ok) != 43 || ok[0] != 3 || !strings.HasPrefix(string(ok[1:]), "S=") {
		t.Fatalf("MS-CHAP2-Success %q", ok)
	}
	// PAP is off by default.
	cfg := testConfig()
	cfg.Network.PPPoEServer.Auth = nil
	s.Config = func() *appconfig.Config { return cfg }
	if p := pap(s, "alice", "Alice-1"); p.code != codeAccessReject {
		t.Fatal("PAP accepted while not offered")
	}
}

func TestAccountingAnswered(t *testing.T) {
	s, _ := newTest(t, testConfig())
	b := []byte{codeAccountingRequest, 4, 0, 0}
	b = append(b, make([]byte, 16)...)
	b = append(b, attrAcctStatusType, 6, 0, 0, 0, 1)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[4:20], (&packet{}).sign(b, s.secret))
	out, err := parse(s.Handle(b))
	if err != nil || out.code != codeAccountingResponse {
		t.Fatalf("accounting: %v %+v", err, out)
	}
	b[25] ^= 1 // forged
	if s.Handle(b) != nil {
		t.Fatal("an accounting request with a bad authenticator was answered")
	}
}

func writeSession(t *testing.T, s *Service, iface, user, mac, addr string, pid int, since int64) {
	t.Helper()
	body := fmt.Sprintf("USER=%s\nMACREMOTE=%s\nLOCAL=100.64.255.1\nREMOTE=%s\nDEVICE=gc-pppoes\nIFINDEX=7\nPID=%d\nSINCE=%d\n", user, mac, addr, pid, since)
	if err := os.WriteFile(filepath.Join(s.Dir, iface+".session"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshAndRevocation(t *testing.T) {
	cfg := testConfig()
	s, killed := newTest(t, cfg)
	a := addrOf(t, pap(s, "alice", "Alice-1"))
	s.Probe = fakeProbe{ifindex: map[string]int{"gc-pppoes": 7}, proc: "Id       Address              Device\n00000100 02:00:00:00:00:01 gc-pppoes\n00000200 02:00:00:00:00:02 gc-pppoes\n00000300 02:00:00:00:00:03 gc-pppoes\n"}
	writeSession(t, s, "ppp0", "alice", "02:00:00:00:00:01", a.String(), 101, 1000)
	writeSession(t, s, "ppp1", "bob", "02:00:00:00:00:02", "100.65.0.10", 102, 1001)
	if !s.Refresh() {
		t.Fatal("no change")
	}
	live := s.Sessions()
	if len(live) != 2 || live["ppp0"].ID != 1 || live["ppp1"].ID != 2 || live["ppp1"].Profile != "biz" {
		t.Fatalf("sessions %+v", live)
	}
	if s.Refresh() {
		t.Fatal("unchanged sessions reported as a change")
	}
	// Alice dials again from another device: the older session ends.
	writeSession(t, s, "ppp2", "alice", "02:00:00:00:00:03", a.String(), 103, 1002)
	s.Refresh()
	if len(*killed) != 1 || (*killed)[0] != 101 {
		t.Fatalf("killed %v, want alice's first pppd", *killed)
	}
	if _, ok := s.Sessions()["ppp2"]; !ok {
		t.Fatal("alice's new session is not live")
	}
	// Bob is disabled, and alice's password changes.
	cfg.Identity.Users[1].Disabled = true
	s.Secret = func(ref string) (string, error) {
		if ref == "secret://nu-alice" {
			return "Alice-2", nil
		}
		return passwords(ref)
	}
	*killed = nil
	s.Refresh()
	if len(*killed) != 3 { // ppp0 (still listed) again, ppp1 bob, ppp2 alice
		t.Fatalf("killed %v", *killed)
	}
	if len(s.Sessions()) != 0 {
		t.Fatalf("sessions left %v", s.Sessions())
	}
	if err := s.Disconnect("ppp9"); err != ErrNoSession {
		t.Fatalf("disconnect unknown: %v", err)
	}
}

func TestSecretKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pppoe-server.secret")
	a := New(Options{SecretFile: path}).RadiusSecret()
	if b := New(Options{SecretFile: path}).RadiusSecret(); a != b || len(a) != 32 {
		t.Fatalf("secret %q then %q", a, b)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("secret file: %v %v", fi, err)
	}
}

// TestReplyDigestWithRenderedSecret: replies verify with the secret as pppd's servers file gives
// it (the text RadiusSecret returns), as radiusclient's rc_check_reply checks them.
func TestReplyDigestWithRenderedSecret(t *testing.T) {
	s, _ := newTest(t, testConfig())
	secret := []byte(s.RadiusSecret())
	auth := [16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6}
	out := s.Handle(request(auth, attr{typ: attrUserName, value: []byte("alice")}, attr{typ: attrUserPassword, value: papEncode("Alice-1", auth, secret)}))
	if len(out) < 20 || out[0] != codeAccessAccept {
		t.Fatalf("reply %x", out)
	}
	h := md5.New() //nolint:gosec // RFC 2865
	h.Write(out[:4])
	h.Write(auth[:])
	h.Write(out[20:])
	h.Write(secret)
	if !bytes.Equal(h.Sum(nil), out[4:20]) {
		t.Fatal("the reply authenticator does not verify with the rendered secret")
	}
}
