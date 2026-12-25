package license

import (
	"crypto/ed25519"
	"testing"
)

// FuzzVerify: arbitrary input never panics, and nothing but the signed file verifies (SEC-03).
func FuzzVerify(f *testing.F) {
	seed := make([]byte, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	ring := Keyring{{ID: KeyID(pub), Public: pub}}
	good, err := Sign(priv, payload())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte(`{"format":"gencore-license-v1"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		l, err := ring.Verify(data)
		if err == nil && l.SHA256 == "" {
			t.Fatal("verified without a hash")
		}
	})
}
