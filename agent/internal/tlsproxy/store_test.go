package tlsproxy

import (
	"errors"
	"testing"
	"time"
)

type memStore map[string]string

func (m memStore) Get(id string) (string, error) {
	if v, ok := m[id]; ok {
		return v, nil
	}
	return "", errors.New("not found")
}

func (m memStore) Set(id, v string) error { m[id] = v; return nil }

func TestStoredCA(t *testing.T) {
	s := memStore{}
	c1, k1, err := StoredCA(s, "fw", time.Now())
	if err != nil || c1 == "" || k1 == "" {
		t.Fatal(err)
	}
	// Kept: the clients installed it.
	if c2, k2, _ := StoredCA(s, "fw", time.Now()); c2 != c1 || k2 != k1 {
		t.Fatal("the stored CA was replaced")
	}
	// An enterprise CA replaces it; a leaf or a mismatched key is refused.
	ent, _ := NewCA("enterprise", time.Now())
	ec, ek, _ := ent.PEM()
	if err := ImportCA(s, string(ec), string(ek)); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := StoredCA(s, "fw", time.Now()); c != string(ec) {
		t.Fatal("the imported CA is not used")
	}
	if err := ImportCA(s, c1, string(ek)); err == nil {
		t.Fatal("a certificate with another CA's key was accepted")
	}
}
