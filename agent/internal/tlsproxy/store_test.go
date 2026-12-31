package tlsproxy

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"
)

type memStore struct {
	mu sync.Mutex
	m  map[string]string
}

func (s *memStore) Get(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.m[id]; ok {
		return v, nil
	}
	return "", errors.New("not found")
}

func (s *memStore) Set(id, v string) error { s.mu.Lock(); s.m[id] = v; s.mu.Unlock(); return nil }

func TestStoredCA(t *testing.T) {
	s := &memStore{m: map[string]string{}}
	// Two first uses at once make one CA.
	var wg sync.WaitGroup
	got := make([]string, 8)
	for i := range got {
		wg.Go(func() { got[i], _, _ = StoredCA(s, "fw", time.Now()) })
	}
	wg.Wait()
	for _, c := range got {
		if c == "" || c != got[0] {
			t.Fatal("concurrent first uses made different CAs")
		}
	}
	c1, k1, _ := StoredCA(s, "fw", time.Now())
	if c1 != got[0] || k1 == "" {
		t.Fatal("the stored CA was replaced")
	}
	// An enterprise sub-CA with its chain replaces it; the chain is kept and sent.
	root, _ := NewCA("enterprise root", time.Now())
	subKey, _ := NewCA("tmp", time.Now()) // only for its key
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "enterprise inspection"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(nil, tmpl, root.Cert, subKey.Key.Public(), root.Key)
	if err != nil {
		t.Fatal(err)
	}
	sub := &CA{Cert: nil, Key: subKey.Key, DER: der, Chain: [][]byte{root.DER}}
	sc, sk, err := sub.PEM()
	if err != nil {
		t.Fatal(err)
	}
	if err := ImportCA(s, string(sc), string(sk)); err != nil {
		t.Fatal(err)
	}
	c, k, _ := StoredCA(s, "fw", time.Now())
	if c != string(sc) {
		t.Fatal("the imported CA is not used, or its chain was lost")
	}
	ca, err := LoadCA([]byte(c), []byte(k))
	if err != nil || len(ca.Chain) != 1 {
		t.Fatalf("chain %v %v", ca, err)
	}
	m, _ := NewMinter(ca, time.Now)
	leaf, err := m.Leaf("site.example", nil)
	if err != nil || len(leaf.Certificate) != 3 {
		t.Fatalf("minted chain: %v %v", leaf, err)
	}
	if err := ImportCA(s, c1, string(sk)); err == nil {
		t.Fatal("a certificate with another CA's key was accepted")
	}
}
