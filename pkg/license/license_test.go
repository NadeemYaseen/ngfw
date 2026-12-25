package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

func newKey(t *testing.T) (ed25519.PrivateKey, Key) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, Key{ID: KeyID(pub), Public: pub}
}

func payload() Payload {
	return Payload{ID: "GC-2027-0001", Customer: "Example Ltd", Kind: KindAppliance, Tier: TierVirtual, Appliances: 1,
		Features: []string{FeatureIPSUpdates, FeatureThreatIntel, FeatureGeoIPUpdates, FeatureSupport},
		IssuedAt: t0, NotBefore: t0, ExpiresAt: t0.AddDate(1, 0, 0), GraceDays: 30}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	priv, key := newKey(t)
	file, err := Sign(priv, payload())
	if err != nil {
		t.Fatal(err)
	}
	l, err := Keyring{key}.Verify(file)
	if err != nil {
		t.Fatal(err)
	}
	if l.ID != "GC-2027-0001" || l.KeyID != key.ID || l.DevKey || len(l.SHA256) != 64 || !l.Has(FeatureIPSUpdates) || l.Has(FeatureCentral) {
		t.Fatalf("verified: %+v", l)
	}
	if !l.BoundTo("6f1c2a3e-1b2c-4d5e-8f90-123456789abc") {
		t.Fatal("unbound licence must fit any device")
	}
}

func TestTamperedPayloadOrSignature(t *testing.T) {
	priv, key := newKey(t)
	file, _ := Sign(priv, payload())
	var f File
	if err := json.Unmarshal(file, &f); err != nil {
		t.Fatal(err)
	}
	// Change the payload: three more years.
	body, _ := base64.StdEncoding.DecodeString(f.Payload)
	changed := strings.Replace(string(body), `"expires_at":"2028-`, `"expires_at":"2031-`, 1)
	if changed == string(body) {
		t.Fatalf("test did not change the payload: %s", body)
	}
	g := f
	g.Payload = base64.StdEncoding.EncodeToString([]byte(changed))
	b, _ := json.Marshal(g)
	if _, err := (Keyring{key}).Verify(b); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered payload: %v", err)
	}
	// Flip one bit of the signature.
	sig, _ := base64.StdEncoding.DecodeString(f.Signature)
	sig[10] ^= 1
	g = f
	g.Signature = base64.StdEncoding.EncodeToString(sig)
	b, _ = json.Marshal(g)
	if _, err := (Keyring{key}).Verify(b); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered signature: %v", err)
	}
	// Garbage and other formats.
	for _, bad := range []string{"", "{}", `{"format":"x"}`, "not json", `{"format":"gencore-license-v1","key_id":"` + key.ID + `","payload":"!!","signature":"!!"}`} {
		if _, err := (Keyring{key}).Verify([]byte(bad)); !errors.Is(err, ErrFormat) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := (Keyring{key}).Verify(make([]byte, MaxFileSize+1)); !errors.Is(err, ErrFormat) {
		t.Fatalf("oversized: %v", err)
	}
}

func TestWrongKey(t *testing.T) {
	priv, _ := newKey(t)
	_, other := newKey(t)
	file, _ := Sign(priv, payload())
	if _, err := (Keyring{other}).Verify(file); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key: %v", err)
	}
	// Same key id claimed with another key: the signature fails.
	var f File
	_ = json.Unmarshal(file, &f)
	impostor := Key{ID: f.KeyID, Public: other.Public}
	if _, err := (Keyring{impostor}).Verify(file); !errors.Is(err, ErrSignature) {
		t.Fatalf("impostor key: %v", err)
	}
	if _, err := (Keyring{}).Verify(file); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("empty keyring: %v", err)
	}
}

func TestDevKeySignsOnlyDevLicences(t *testing.T) {
	priv, key := newKey(t)
	key.Dev = true
	file, _ := Sign(priv, payload())
	if _, err := (Keyring{key}).Verify(file); !errors.Is(err, ErrInvalid) {
		t.Fatalf("production licence from a dev key: %v", err)
	}
	p := payload()
	p.Dev = true
	file, _ = Sign(priv, p)
	l, err := Keyring{key}.Verify(file)
	if err != nil || !l.DevKey {
		t.Fatalf("dev licence: %+v %v", l, err)
	}
	if st := Evaluate(l, t0); !strings.Contains(strings.Join(st.Warnings, " "), "development licence") {
		t.Fatalf("dev warning missing: %v", st.Warnings)
	}
}

func TestPayloadValidation(t *testing.T) {
	priv, _ := newKey(t)
	cases := map[string]func(*Payload){
		"id":          func(p *Payload) { p.ID = "bad id" },
		"customer":    func(p *Payload) { p.Customer = " " },
		"kind":        func(p *Payload) { p.Kind = "site" },
		"tier":        func(p *Payload) { p.Tier = "gold" },
		"appliance>1": func(p *Payload) { p.Appliances = 2 },
		"bindings": func(p *Payload) {
			p.DeviceIDs = []string{"6f1c2a3e-1b2c-4d5e-8f90-123456789abc", "6f1c2a3e-1b2c-4d5e-8f90-123456789abd"}
		},
		"device id":     func(p *Payload) { p.DeviceIDs = []string{"NOT-A-UUID"} },
		"feature":       func(p *Payload) { p.Features = []string{"teleport"} },
		"feature twice": func(p *Payload) { p.Features = []string{FeatureSupport, FeatureSupport} },
		"term":          func(p *Payload) { p.ExpiresAt = p.NotBefore },
		"grace":         func(p *Payload) { p.GraceDays = 91 },
	}
	for name, mod := range cases {
		p := payload()
		mod(&p)
		if _, err := Sign(priv, p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	p := payload()
	p.Kind, p.Appliances = KindFleet, 25
	if _, err := Sign(priv, p); err != nil {
		t.Fatalf("fleet: %v", err)
	}
}

func TestStatesExpiryAndGrace(t *testing.T) {
	priv, key := newKey(t)
	file, _ := Sign(priv, payload())
	l, err := Keyring{key}.Verify(file)
	if err != nil {
		t.Fatal(err)
	}
	exp := l.ExpiresAt
	cases := []struct {
		at      time.Time
		state   State
		allowed bool
	}{
		{t0.Add(-time.Hour), StateNotYetValid, false},
		{t0, StateValid, true},
		{exp.AddDate(0, 0, -61), StateValid, true},
		{exp.AddDate(0, 0, -59), StateExpiring, true},
		{exp.Add(-time.Second), StateExpiring, true},
		{exp, StateGrace, true},
		{exp.AddDate(0, 0, 29), StateGrace, true},
		{exp.AddDate(0, 0, 30), StateExpired, false},
		{exp.AddDate(5, 0, 0), StateExpired, false},
	}
	for _, c := range cases {
		if got := l.StateAt(c.at); got != c.state {
			t.Errorf("%s: state %s, want %s", c.at, got, c.state)
		}
		if ok, why := Allows(l, c.at, FeatureIPSUpdates); ok != c.allowed {
			t.Errorf("%s: allowed %v (%s)", c.at, ok, why)
		}
		st := Evaluate(l, c.at)
		if st.State != c.state || (c.state != StateValid && len(st.Warnings) == 0) {
			t.Errorf("%s: status %+v", c.at, st)
		}
	}
	// A feature the licence lacks is refused even while valid.
	if ok, why := Allows(l, t0, FeatureCentral); ok || !strings.Contains(why, "does not include central") {
		t.Fatalf("missing feature: %v %s", ok, why)
	}
	// Grace: days left counts down; expiry days are negative afterwards.
	st := Evaluate(l, exp.AddDate(0, 0, 10))
	if *st.GraceDaysLeft != 20 || *st.DaysLeft != -10 {
		t.Fatalf("grace figures: %+v", st)
	}
	// Zero grace: expired the moment the term ends.
	p := payload()
	p.GraceDays = 0
	file, _ = Sign(priv, p)
	l0, _ := Keyring{key}.Verify(file)
	if l0.StateAt(l0.ExpiresAt) != StateExpired {
		t.Fatal("zero grace")
	}
	// No licence: everything allowed, with a warning.
	if ok, _ := Allows(nil, t0, FeatureIPSUpdates); !ok {
		t.Fatal("unlicensed must not be enforced")
	}
	if st := Evaluate(nil, t0); st.State != StateUnlicensed || len(st.Warnings) != 1 || st.DaysLeft != nil {
		t.Fatalf("unlicensed: %+v", st)
	}
}

func TestClassFeature(t *testing.T) {
	for class, want := range map[string]string{"rulesets": FeatureIPSUpdates, "feeds": FeatureThreatIntel, "geoip": FeatureGeoIPUpdates, "os": ""} {
		if got := ClassFeature(class); got != want {
			t.Errorf("%s: %q", class, got)
		}
	}
}

func TestKeyFiles(t *testing.T) {
	priv, key := newKey(t)
	back, err := ParsePrivateKey([]byte(EncodePrivateKey(priv)))
	if err != nil || !back.Equal(priv) {
		t.Fatalf("private key round trip: %v", err)
	}
	if _, err := ParsePrivateKey([]byte("short")); err == nil {
		t.Fatal("bad private key accepted")
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "dev.pub")
	if err := os.WriteFile(f, []byte("# dev key\n\n"+EncodePublicKey(key.Public)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ring, err := TrustedKeys(f, false)
	if err != nil || len(ring) != len(ProductionKeys())+1 || !ring[len(ring)-1].Dev || ring[len(ring)-1].ID != key.ID {
		t.Fatalf("trusted keys: %+v %v", ring, err)
	}
	if _, err := TrustedKeys(filepath.Join(dir, "missing"), false); err == nil {
		t.Fatal("missing dev key file accepted")
	}
	if err := os.WriteFile(f, []byte("AAAA\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := TrustedKeys(f, true); err == nil {
		t.Fatal("bad public key accepted")
	}
	if ring, err := TrustedKeys("", false); err != nil || len(ring) != len(ProductionKeys()) {
		t.Fatalf("no dev file: %v %v", ring, err)
	}
}
