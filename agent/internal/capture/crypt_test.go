package capture

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func checkPrefix(t *testing.T, base string, key *ecdh.PrivateKey, want []byte) {
	t.Helper()
	f, err := openPcap(base, key)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !f.enc || f.size != int64(len(want)) {
		t.Fatalf("size %d, want %d (enc %v)", f.size, len(want), f.enc)
	}
	if n, _, _ := pcapSize(base); n != int64(len(want)) {
		t.Fatalf("pcapSize %d, want %d", n, len(want))
	}
	got := make([]byte, len(want))
	if _, err := f.ReadAt(got, 0); err != nil && (!errors.Is(err, io.EOF) || len(want) != 0) {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("plaintext differs")
	}
	// Random reads across slot boundaries.
	for range 50 {
		if len(want) < 2 {
			break
		}
		off := mrand.IntN(len(want) - 1)
		n := 1 + mrand.IntN(min(len(want)-off, 3*encChunk))
		b := make([]byte, n)
		if _, err := f.ReadAt(b, int64(off)); err != nil {
			t.Fatalf("ReadAt(%d, %d): %v", off, n, err)
		}
		if !bytes.Equal(b, want[off:off+n]) {
			t.Fatalf("ReadAt(%d, %d) differs", off, n)
		}
	}
}

func TestEncryptedSegmentRoundTrip(t *testing.T) {
	key := testKey(t)
	base := filepath.Join(t.TempDir(), "1")
	f, err := os.OpenFile(base+".pcapng", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	w, err := newEncWriter(f, key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(0, 0)
	w.now = func() time.Time { return clock }
	marker := bytes.Repeat([]byte("SECRET-PAYLOAD!"), 10)
	var all []byte
	checkPrefix(t, base, key, nil)
	for i := range 40 {
		n := mrand.IntN(20000)
		if i%7 == 0 {
			n = 3 * encChunk // spans several slots
		}
		p := make([]byte, n)
		_, _ = rand.Read(p)
		copy(p, marker)
		if _, err := w.Write(p); err != nil {
			t.Fatal(err)
		}
		all = append(all, p...)
		clock = clock.Add(time.Second)
		if err := w.flush(false); err != nil {
			t.Fatal(err)
		}
		checkPrefix(t, base, key, all)
	}
	// Within encPartialEvery a growing last slot is not re-sealed; force does.
	if _, err := w.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	_ = w.flush(false)
	if n, _, _ := pcapSize(base); n != int64(len(all)) {
		t.Fatalf("re-sealed within the interval: %d", n)
	}
	_ = w.flush(true)
	all = append(all, "tail"...)
	checkPrefix(t, base, key, all)
	f.Close()

	raw, _ := os.ReadFile(base + ".pcapng")
	if bytes.Contains(raw, marker[:30]) || string(raw[:8]) != encMagic {
		t.Fatal("plaintext on disk")
	}
	// Another key, no key: refused.
	if _, err := openPcap(base, testKey(t)); !errors.Is(err, ErrEncrypted) {
		t.Fatalf("another key: %v", err)
	}
	if _, err := openPcap(base, nil); !errors.Is(err, ErrEncrypted) {
		t.Fatalf("no key: %v", err)
	}

	// A flipped byte in a full slot is an error; in the last slot, the end of what is readable.
	tamper := func(off int64) *pcapFile {
		b := append([]byte{}, raw...)
		b[off] ^= 1
		if err := os.WriteFile(base+".pcapng", b, 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := openPcap(base, key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Close() })
		return p
	}
	p := tamper(encHdrSize + 100)
	if _, err := p.ReadAt(make([]byte, 10), 0); err == nil || errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("tampered slot 0: %v", err)
	}
	p = tamper(int64(len(raw)) - 1)
	if _, err := p.ReadAt(make([]byte, 1), p.size-1); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("tampered last slot: %v", err)
	}
	p = tamper(30) // the header is authenticated with every slot
	if _, err := p.ReadAt(make([]byte, 1), 0); err == nil {
		t.Fatal("tampered header accepted")
	}

	// A crash tore the last slot: what it held is not readable, the rest is.
	if err := os.WriteFile(base+".pcapng", raw[:len(raw)-3], 0o600); err != nil {
		t.Fatal(err)
	}
	full := (int64(len(all)) / encChunk) * encChunk
	checkPrefix(t, base, key, all[:full])
}

func TestPlaintextSegmentStillReads(t *testing.T) {
	base := filepath.Join(t.TempDir(), "1")
	if err := os.WriteFile(base+".pcapng", []byte("\x0a\x0d\x0d\x0aplain"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := openPcap(base, testKey(t))
	if err != nil || p.enc || p.size != 9 {
		t.Fatalf("plaintext: %v %+v", err, p)
	}
	p.Close()
}

func TestCapdEncryptsSegments(t *testing.T) {
	key := testKey(t)
	f := newFixture(t, 1, 64<<10)
	if _, err := WriteConfig(f.dir, Config{Profiles: map[string]ProfileConfig{"0": {Name: "web"}}, EncryptTo: EncodePublic(key.PublicKey())}); err != nil {
		t.Fatal(err)
	}
	f.c.cfgMod = time.Time{}
	f.c.loadConfig()
	pkt := ipv4Packet("10.0.0.2", "198.51.100.7", 40000, 443, 200)
	copy(pkt[40:], "VERY-PRIVATE-PAYLOAD")
	ts := uint64(f.now.UnixNano())
	for i := range 3 {
		f.p.put(f.shm, 0, Record{Origlen: uint32(len(pkt)), SwIfIndex: 1, TsNs: ts + uint64(i), SessionID: 7, Trigger: TriggerPolicy, Data: pkt})
	}
	if n := f.c.pass(f.now); n != 3 {
		t.Fatalf("pass read %d", n)
	}
	if !f.c.st.Encrypting || f.c.seg.enc == nil {
		t.Fatal("segment not encrypted")
	}
	// Readable while open (the first flush seals the last slot at once).
	s := NewStore(f.dir)
	s.Key = key
	var buf bytes.Buffer
	if n, err := s.WritePcap(&buf, 7); err != nil || n != 3 {
		t.Fatalf("open segment pcap: %d, %v", n, err)
	}
	base := f.c.seg.base
	f.c.seg.flush()
	f.c.seg = nil // crash: capd recovers the summary without any key
	c2 := &Capd{Dir: f.dir, ShmPath: f.shm, Now: f.c.Now}
	c2.defaults()
	c2.recover()
	sum, closed, err := NewStore(f.dir).summary(base)
	if err != nil || !closed || len(sum.Sessions) != 1 || sum.Sessions[0].Packets != 3 {
		t.Fatalf("recovered summary %+v %v", sum, err)
	}
	buf.Reset()
	if n, err := s.WritePcap(&buf, 7); err != nil || n != 3 || !bytes.Contains(buf.Bytes(), []byte("VERY-PRIVATE-PAYLOAD")) {
		t.Fatalf("pcap: %d, %v", n, err)
	}
	raw, _ := os.ReadFile(base + ".pcapng")
	if bytes.Contains(raw, []byte("VERY-PRIVATE")) || bytes.Contains(raw, []byte("Gencore NGFW capd")) {
		t.Fatal("packet data or the pcapng header in the clear")
	}
	if _, err := NewStore(f.dir).WritePcap(&buf, 7); !errors.Is(err, ErrEncrypted) {
		t.Fatalf("store without the key: %v", err)
	}

	// Turning encryption off closes the encrypted segment; the next is plaintext.
	f.now = f.now.Add(time.Second) // segments are named by their start
	f.p.put(f.shm, 0, Record{Origlen: uint32(len(pkt)), SwIfIndex: 1, TsNs: ts + 10, SessionID: 8, Data: pkt})
	f.c.pass(f.now)
	if _, err := WriteConfig(f.dir, Config{Profiles: map[string]ProfileConfig{"0": {Name: "web"}}}); err != nil {
		t.Fatal(err)
	}
	f.c.cfgMod = time.Time{}
	f.c.loadConfig()
	if f.c.seg != nil || f.c.st.Encrypting {
		t.Fatal("encrypted segment kept open after encryption was turned off")
	}
	f.now = f.now.Add(time.Second)
	f.p.put(f.shm, 0, Record{Origlen: uint32(len(pkt)), SwIfIndex: 1, TsNs: ts + 20, SessionID: 9, Data: pkt})
	f.c.pass(f.now)
	if f.c.seg == nil || f.c.seg.enc != nil {
		t.Fatal("next segment not plaintext")
	}
}

func TestCapdRefusesPlaintextWhenKeyUnusable(t *testing.T) {
	f := newFixture(t, 1, 64<<10)
	if _, err := WriteConfig(f.dir, Config{EncryptTo: "not base64!"}); err != nil {
		t.Fatal(err)
	}
	f.c.cfgMod = time.Time{}
	f.c.loadConfig()
	pkt := ipv4Packet("10.0.0.2", "10.0.0.3", 1, 2, 100)
	f.p.put(f.shm, 0, Record{Origlen: uint32(len(pkt)), SessionID: 3, Data: pkt})
	f.c.pass(f.now)
	if f.c.seg != nil || f.c.st.NotEncrypted != 1 || f.c.st.Error == "" {
		t.Fatalf("status %+v", f.c.st)
	}
}

func TestPublicKeyEncoding(t *testing.T) {
	k := testKey(t)
	p, err := ParsePublic(EncodePublic(k.PublicKey()))
	if err != nil || !p.Equal(k.PublicKey()) {
		t.Fatal(err)
	}
	if _, err := ParsePublic("AAAA"); err == nil {
		t.Fatal("short key accepted")
	}
	seed := bytes.Repeat([]byte{7}, 32)
	a, _ := KeyFromSeed(seed)
	b, _ := KeyFromSeed(seed)
	if !a.Equal(b) {
		t.Fatal("seed not deterministic")
	}
}
